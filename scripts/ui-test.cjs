"use strict";
const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(root, "assets", "index.html"), "utf8");
const js = fs.readFileSync(path.join(root, "assets", "app.js"), "utf8");
const css = fs.readFileSync(path.join(root, "assets", "style.css"), "utf8");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "package", "manifest.json"), "utf8"));

// 1. Strict CSP check (no inline <script> body, no inline onclick/onchange/oninput)
if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
  throw new Error("CSP violation: inline <script> detected in index.html");
}
if (/\son[a-z]+\s*=/i.test(html)) {
  throw new Error("CSP violation: inline event handler attribute detected in index.html");
}

// 2. Verify all static $("id") references in app.js exist in index.html (excluding dynamic preview IDs)
const dynamicIds = new Set(["impGroups", "impRules", "impSkipVerify", "btnCommitSub"]);
const missing = [];
for (const m of js.matchAll(/\$\("([A-Za-z0-9_-]+)"\)/g)) {
  const id = m[1];
  if (dynamicIds.has(id)) continue;
  if (!html.includes(`id="${id}"`)) {
    missing.push(id);
  }
}
if (missing.length) {
  throw new Error("Missing DOM IDs in index.html: " + [...new Set(missing)].join(", "));
}
if (/fetch\(\s*["'`]\/(?!api\/v1\/rpkg-sdk\/)/.test(js)) {
  throw new Error("Reverse-proxy violation: absolute fetch('/...') found in app.js; use relative './api/...'");
}

// 3. Verify ZTEPlus SDK hooks present
if (!html.includes("/api/v1/rpkg-sdk/theme.css") || !html.includes("/api/v1/rpkg-sdk/bridge.js")) {
  throw new Error("Missing ZTEPlus RPKG SDK theme.css / bridge.js links");
}

// 4. Verify RPKG v1.2 manifest invariants
if (!/^[a-z0-9][a-z0-9-]{1,31}$/.test(manifest.id)) {
  throw new Error("Invalid manifest.id: " + manifest.id);
}
if (manifest.network.redirect_cidrs.length > 16) {
  throw new Error("redirect_cidrs exceeds 16 limit");
}
if (manifest.web_ui.device_action.label.length > 32) {
  throw new Error("device_action.label exceeds 32 chars");
}

console.log(
  `UI & CSP audit PASS: index.html=${html.length}B, style.css=${css.length}B, app.js=${js.length}B, total UI=${html.length + css.length + js.length}B`
);
