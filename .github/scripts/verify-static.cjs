#!/usr/bin/env node
"use strict";
// CI static checks shared by ZTEClash and RustClash:
//   1. Cargo.toml / Cargo.lock / plugin manifest versions are valid SemVer and identical.
//   2. Every hard-coded "<Project> x.y.z" string in src/ and assets/ matches Cargo.toml.
//   3. Every element ID referenced by assets/app.js exists, and index.html has no duplicate IDs.
//   4. Local files referenced by index.html exist.
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "../..");
const read = (p) => fs.readFileSync(path.join(root, p), "utf8").replace(/\r\n/g, "\n");
const exists = (p) => fs.existsSync(path.join(root, p));
const errors = [];
const notes = [];
const fail = (file, msg) => errors.push({ file, msg });

const SEMVER = "\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?";

// ---- 1. Versions ----------------------------------------------------------
const cargo = read("Cargo.toml");
const pkgName = /^name\s*=\s*"([^"]+)"/m.exec(cargo)?.[1];
const version = /^version\s*=\s*"([^"]+)"/m.exec(cargo)?.[1];
if (!pkgName || !version) {
  fail("Cargo.toml", "无法读取 [package] name / version");
} else if (!new RegExp(`^${SEMVER}$`).test(version)) {
  fail("Cargo.toml", `版本号 ${version} 不符合 SemVer（MAJOR.MINOR.PATCH[-prerelease]）`);
}
const display = { zteclash: "ZTEClash", rustclash: "RustClash" }[pkgName] || pkgName;

const lock = read("Cargo.lock");
const lockVer = new RegExp(`\\[\\[package\\]\\]\\nname = "${pkgName}"\\nversion = "([^"]+)"`).exec(lock)?.[1];
if (lockVer !== version) {
  fail("Cargo.lock", `${pkgName} 版本为 ${lockVer}，与 Cargo.toml 的 ${version} 不一致（请执行 cargo check 同步）`);
}

if (exists("package/manifest.json")) {
  let m = null;
  try {
    m = JSON.parse(read("package/manifest.json"));
  } catch (e) {
    fail("package/manifest.json", "JSON 解析失败: " + e.message);
  }
  if (m) {
    if (m.version !== version) fail("package/manifest.json", `version ${m.version} 与 Cargo.toml ${version} 不一致`);
    if (!Number.isInteger(m.revision) || m.revision < 1) fail("package/manifest.json", "revision 必须为正整数");
    if (m.id !== pkgName) fail("package/manifest.json", `id ${m.id} 应为 ${pkgName}`);
    if (m.entry !== `bin/${pkgName}`) fail("package/manifest.json", `entry ${m.entry} 应为 bin/${pkgName}`);
    if (m.icon && !exists(m.icon)) fail("package/manifest.json", `icon ${m.icon} 不存在`);
    notes.push(`插件清单 version=${m.version} revision=${m.revision}`);
  }
}

// ---- 2. Hard-coded version strings ----------------------------------------
function walk(dir, ext, out = []) {
  for (const entry of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
    const p = path.posix.join(dir, entry.name);
    if (entry.isDirectory()) walk(p, ext, out);
    else if (p.endsWith(ext)) out.push(p);
  }
  return out;
}
const versionRules = [
  { files: walk("src", ".rs"), re: new RegExp(`\\b${display} v?(${SEMVER})`, "g") },
  { files: ["src/web.rs"], re: new RegExp(`"version":\\s*"(${SEMVER})"`, "g") },
  { files: ["src/web.rs"], re: new RegExp(`版本: (${SEMVER})`, "g") },
  { files: ["assets/index.html"], re: new RegExp(`id="coreVer">v(${SEMVER})<`, "g"), required: true },
  { files: ["assets/app.js"], re: new RegExp(`state\\.version \\|\\| "(${SEMVER})"`, "g"), required: true },
];
let versionHits = 0;
for (const rule of versionRules) {
  let found = 0;
  for (const file of rule.files) {
    if (!exists(file)) continue;
    const lines = read(file).split("\n");
    lines.forEach((line, i) => {
      for (const m of line.matchAll(rule.re)) {
        found++;
        versionHits++;
        if (m[1] !== version) fail(`${file}:${i + 1}`, `硬编码版本 ${m[1]} 与 Cargo.toml ${version} 不一致`);
      }
    });
  }
  if (rule.required && !found) fail(rule.files.join(", "), `未找到版本标记 ${rule.re.source}`);
}
notes.push(`已核对 ${versionHits} 处硬编码版本号`);

// ---- 3. Front-end DOM bindings --------------------------------------------
const html = read("assets/index.html");
const js = read("assets/app.js");
const htmlIds = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
const seen = new Set();
for (const id of htmlIds) {
  if (seen.has(id)) fail("assets/index.html", `重复的元素 ID: ${id}`);
  seen.add(id);
}
const declared = new Set([...htmlIds, ...[...js.matchAll(/\bid="([A-Za-z0-9_-]+)"/g)].map((m) => m[1])]);
const used = new Set([
  ...[...js.matchAll(/\$\("([A-Za-z0-9_-]+)"\)/g)].map((m) => m[1]),
  ...[...js.matchAll(/getElementById\("([A-Za-z0-9_-]+)"\)/g)].map((m) => m[1]),
]);
for (const id of used) {
  if (!declared.has(id)) fail("assets/app.js", `引用了不存在的元素 ID: #${id}`);
}
notes.push(`前端绑定 ${used.size} 个元素 ID，页面声明 ${htmlIds.length} 个`);

// ---- 4. Local asset references -------------------------------------------
for (const m of html.matchAll(/(?:src|href)="\.\/([^"?#]+)"/g)) {
  if (!exists(path.posix.join("assets", m[1]))) fail("assets/index.html", `引用的本地资源不存在: ./${m[1]}`);
}

// ---- Report ----------------------------------------------------------------
const summary = [
  `### ${display} 静态检查`,
  "",
  `- 版本：\`${version}\``,
  ...notes.map((n) => `- ${n}`),
  errors.length ? `- ❌ 发现 ${errors.length} 个问题` : "- ✅ 全部通过",
  "",
];
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join("\n") + "\n");
for (const n of notes) console.log("✓ " + n);
for (const e of errors) {
  const [file, line] = e.file.split(":");
  if (process.env.GITHUB_ACTIONS) console.log(`::error file=${file}${line ? `,line=${line}` : ""}::${e.msg}`);
  else console.error(`✗ ${e.file}: ${e.msg}`);
}
if (errors.length) process.exit(1);
console.log(`✓ ${display} ${version} 静态检查全部通过`);
