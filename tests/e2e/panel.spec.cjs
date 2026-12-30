const { test: base, expect } = require("playwright/test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");

const delay = require("node:timers/promises").setTimeout;
const manifest = require("../../package/manifest.json");
const startSandbox = require("./sandbox.cjs");

function exchange(port, request, size) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => socket.write(request));
    socket.setTimeout(5000, () => socket.destroy(Error("Socket timeout")));
    socket.on("error", reject);
    socket.on("end", () => reject(Error("Incomplete reply")));
    let data = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (size ? data.length >= size : data.length >= 2 && data.length >= data.readUInt16BE(0) + 2) {
        socket.destroy();
        resolve(data);
      }
    });
  });
}

const test = base.extend({
  sandbox: async ({}, use, info) => startSandbox(use, info),
  panel: async ({ page, sandbox }, use) => {
    const { root, dir, dnsPort } = sandbox;
    async function dns(host, ttl = false) {
      const q = Buffer.concat([
        Buffer.from("123401000001000000000000", "hex"),
        ...host.split(".").map((l) => Buffer.from(String.fromCharCode(l.length) + l)),
        Buffer.from([0, 0, 1, 0, 1]),
      ]);
      const a = await exchange(dnsPort, Buffer.concat([Buffer.from([0, q.length]), q]));
      assert.equal(a.readUInt16BE(8), 1);
      if (ttl) return [[...a.slice(-4)].join("."), a.readUInt32BE(a.length - 10)];
      return [...a.slice(-4)].join(".");
    }
    const api = async (k, d) => {
      const r = await fetch(root + "api/" + k, { method: d ? "POST" : "GET", body: JSON.stringify(d) });
      const j = await r.json();
      assert.ok(r.ok, k + ":" + j.error);
      return j;
    };
    const disk = () => JSON.parse(fs.readFileSync(dir + "/config.json", "utf8"));
    const errors = [];
    page.on("pageerror", (err) => errors.push(err.message));
    const responses = [];
    const expectedErrors = {
      "api/toggle": ["请先导入并启用订阅节点后再启用分流"],
      "api/quick": ["测试保存失败"],
      // Editing the group while the previous check is in flight cancels that check.
      "api/groups/test": ["配置已更新，已取消旧测速", "该策略组正在测速"],
    };
    page.on("response", (r) => {
      const endpoint = r.url().slice(root.length);
      if (!endpoint.startsWith("api/") || r.status() < 400) return;
      responses.push(
        r
          .json()
          .catch(() => ({}))
          .then(({ error }) => {
            if (r.status() !== 400 || !expectedErrors[endpoint]?.includes(error)) {
              errors.push(r.status() + " " + endpoint + " " + error);
            }
          }),
      );
    });
    page.on("dialog", (d) => d.accept());
    await page.route("**/api/v1/rpkg-sdk/*", (r) =>
      r.fulfill({
        contentType: r.request().url().endsWith(".js") ? "text/javascript" : "text/css",
        body: "",
      }),
    );
    const go = async () => {
      await page.goto(root);
      await page.waitForFunction(() => document.querySelector("#areaHint").textContent.length > 0);
    };
    const click = (s) => page.locator(s).first().click(),
      tab = (t) => click("[data-tab=" + t + "]"),
      sub = (t) => click("[data-sub=" + t + "]"),
      fill = (id, v) => page.fill("#" + id, v);
    const idle = () => page.waitForSelector('#areaBypassSeg[aria-busy="false"]', { state: "attached" });
    const action = async (s, k = "status") => {
      const [r] = await Promise.all([page.waitForResponse((r) => r.url() === root + "api/" + k), click(s)]);
      assert.equal(r.status(), 200, k);
      await r.finished();
      await page.evaluate(
        () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
      );
    };
    const checked = async (s) => assert.equal(await page.getAttribute(s, "aria-pressed"), "true", s);
    const home = async (s, mode, preset) => {
      await click(s);
      await idle();
      await checked("[data-mode=" + mode + "]");
      if (mode === "rule") await checked("[data-area=" + preset + "]");
      else {
        assert.equal(await page.locator('[data-area][aria-pressed="true"]').count(), 0);
        assert.ok(
          (await page.textContent("#areaHint")).includes(
            await page.textContent("[data-area=" + preset + "]"),
          ),
        );
      }
      const a = await api("status");
      assert.equal(a.mode, mode);
      assert.equal(a.rules.preset, preset);
      assert.equal(disk().mode, mode);
      assert.equal(disk().rules.preset, preset);
      assert.equal(await page.inputValue("#rulePreset"), preset);
      assert.equal(await page.innerText("#ovExit"), a.active_exit);
      if (!a.enabled || mode === "direct") assert.equal(a.active_exit, "DIRECT");
    };
    const verify = async (values, mapped = values) => {
      for (const [i, target] of ["www.baidu.com", "www.google.com", "unlisted-demo.example.org"].entries()) {
        const r = await api("rules/check", { target });
        assert.equal(r.is_proxy, !!values[i], target + " " + r.rule);
        const ip = await dns(target);
        if (mapped[i]) assert.match(ip, /^198\.(18|19)\./);
        else assert.equal(ip, "192.0.2.17");
      }
    };
    await go();
    const loadSubscription = async () => {
      await tab("subscribe");
      await fill("subTitle", "回归测试");
      await click("details:has(#subContent) summary");
      await fill(
        "subContent",
        "proxies:\n  - { name: DemoA, type: socks5, server: a.example.org, port: 443 }\n  - { name: DemoB, type: http, server: b.example.org, port: 8080 }\n  - { name: DemoC, type: anytls, password: test-only, server: c.example.org, port: 443 }\n",
      );
      await click("#btnPreviewSub");
      await action("#btnCommitSub");
      assert.equal((await api("status")).nodes.length, 3);
      await page.locator("#swCore").evaluate((e) => e.click());
      await idle();
      assert.equal(disk().enabled, true);

      await expect(page.locator("#swCore")).toBeChecked();
    };
    await use({
      api,
      disk,
      dns,
      go,
      click,
      tab,
      sub,
      fill,
      idle,
      action,
      checked,
      home,
      verify,
      loadSubscription,
    });
    await Promise.all(responses);
    assert.deepEqual(errors, []);
  },
});

test("首页布局、空配置回滚和宿主接口", async ({ page, panel, sandbox }) => {
  const { home, disk, dns, idle } = panel;
  const { root } = sandbox;
  const expectedLabels = ["绕过大陆", "仅代理列表", "关闭绕过", "自定义"];
  assert.deepEqual(await page.locator("[data-area]").allTextContents(), expectedLabels);
  assert.deepEqual(
    await page
      .locator("#rulePreset option")
      .evaluateAll((arr) => arr.map((o) => o.textContent.split("（")[0])),
    expectedLabels,
  );
  assert.ok(await page.locator("[data-area]").evaluateAll((nodes) => nodes.every((b) => b.title.length > 5)));
  for (const width of [320, 360, 375, 414, 480, 640, 641, 768, 900, 901, 1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    const info = await page.locator("#areaBypassSeg").evaluate((el) => {
      const rect = el.getBoundingClientRect(),
        buttons = [...el.children];
      return {
        width: rect.width,
        rows: new Set(buttons.map((b) => b.getBoundingClientRect().top)).size,
        fits:
          rect.right <= innerWidth + 1 &&
          rect.left >= 0 &&
          el.scrollWidth <= el.clientWidth + 1 &&
          buttons.every((b) => b.scrollWidth <= b.clientWidth + 1 && b.getBoundingClientRect().height >= 34),
      };
    });
    assert.ok(info.fits, width + " " + JSON.stringify(info));
    assert.equal(info.rows, info.width >= 360 ? 1 : 2);
  }

  await page.locator("#swCore").evaluate((e) => e.click());
  await idle();
  assert.equal(await page.isChecked("#swCore"), false);

  await home("[data-area=bypass_cn]", "rule", "bypass_cn");
  assert.equal(disk().enabled, false);
  await expect(page.locator("#stListeners")).toContainText("DNS UDP 正常 · DNS TCP 正常");
  assert.equal(await dns("www.google.com"), "192.0.2.17");
  await home("[data-area=community]", "rule", "community");
  for (const path of ["health", "proxy.pac", "version", "proxies", "connections", "configs", "rules"]) {
    const res = await fetch(root + path);
    assert.equal(res.status, 200, path);
    await res.text();
  }

  assert.equal((await panel.api("status")).version, manifest.version);
});

test("Play 与 Google 的 DNS 映射、暂停计时、20 次模式切换和分流预设", async ({ page, panel }) => {
  const { loadSubscription, api, home, dns, click, idle, go, verify } = panel;
  await loadSubscription();
  const core = () => page.innerText("#coreUptime"),
    toggle = async () => {
      await page.locator("#swCore").evaluate((e) => e.click());
      await idle();
    };
  const doms = [
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "android.clients.google.com",
    "play-lh.googleusercontent.com",
    "play.google.com",
    "google.com",
  ];
  const fakeAnswers = await Promise.all(doms.map((d) => dns(d)));
  for (const [i, ip] of fakeAnswers.entries()) assert.match(ip, /^198\.18\./, doms[i]);
  await expect.poll(async () => (await api("metrics")).core_uptime).toBeGreaterThanOrEqual(2);
  const initial = (await api("metrics")).core_uptime;
  assert.ok(initial >= 2);
  await click("[data-area=bypass_cn]");
  await idle();
  assert.ok((await api("overview")).core_uptime >= initial);
  await toggle();
  assert.equal(await core(), "已停止计时");
  assert.equal((await api("metrics")).core_uptime, 0);
  for (const d of doms) {
    const [ip, ttl] = await dns(d, true);
    assert.equal(ip, "192.0.2.17");
    assert.equal(ttl, 1);
  }
  assert.equal((await dns("www.baidu.com", true))[1], 5);
  await delay(2150);
  assert.equal(await core(), "已停止计时");
  assert.equal((await api("metrics")).core_uptime, 0);
  await go();
  assert.equal(await core(), "已停止计时");
  await toggle();
  assert.equal(await core(), "本次运行 0s");
  assert.equal((await api("metrics")).core_uptime, 0);
  for (const [i, d] of doms.entries()) assert.equal(await dns(d), fakeAnswers[i]);
  await expect(page.locator("#coreUptime")).toHaveText(/本次运行 [1-9]/);
  await expect.poll(async () => (await api("status")).core_uptime).toBeGreaterThanOrEqual(2);
  await home("[data-area=community]", "rule", "community");

  await home("[data-mode=direct]", "direct", "community");
  await verify([0, 0, 0], [0, 1, 0]);
  for (const [i, d] of doms.entries()) {
    assert.equal(await dns(d), fakeAnswers[i]);
    const diag = await api("diag/dns", { domain: d });
    assert.equal(diag.is_proxy, false);
    assert.equal(diag.will_fake_ip, true);
    assert.equal(diag.target, "DIRECT");
  }
  assert.equal((await dns("www.baidu.com", true))[1], 1);
  await home("[data-mode=rule]", "rule", "community");
  for (const [i, d] of doms.entries()) assert.equal(await dns(d), fakeAnswers[i]);
  for (let i = 0; i < 20; i++) {
    const mode = i % 2 === 0 ? "direct" : "rule";
    const change = await api("mode", { mode });
    assert.equal(change.mode, mode);
    const ips = await Promise.all(doms.map((d) => dns(d)));
    assert.deepEqual(ips, fakeAnswers);
    const decision = await api("rules/check", { target: doms[0] });
    assert.equal(decision.is_proxy, mode === "rule");
  }

  await home("[data-area=bypass_cn]", "rule", "bypass_cn");
  await verify([0, 1, 1]);
  await home("[data-mode=global]", "global", "bypass_cn");
  await verify([1, 1, 1]);
  await home("[data-area=community]", "rule", "community");
  await verify([0, 1, 0]);
  await home("[data-area=global]", "rule", "global");
  await verify([1, 1, 1]);
  await home("[data-area=custom]", "rule", "custom");
  await verify([0, 0, 0]);
  await home("[data-mode=direct]", "direct", "custom");
  await home("[data-mode=rule]", "rule", "custom");
});

test("首页乱序响应、连续点击、写入失败、外部更新与进程重启", async ({ page, panel, sandbox }) => {
  const { loadSubscription, click, home, checked, go, api, idle, verify, dns } = panel;
  const { root, restart } = sandbox;
  await loadSubscription();
  await home("[data-area=custom]", "rule", "custom");
  let release, signal;
  const held = new Promise((r) => (release = r)),
    captured = new Promise((r) => (signal = r));
  await page.route(
    "**/api/status",
    async (route) => {
      const response = await route.fetch();
      signal();
      await held;
      await route.fulfill({ response });
    },
    { times: 1 },
  );
  await click("#btnQuickReload");
  await captured;
  await home("[data-area=community]", "rule", "community");
  release();
  await delay(260);
  await checked("[data-area=community]");
  await home("[data-area=custom]", "rule", "custom");
  await page.route(
    "**/api/mode",
    async (r) => {
      await delay(460);
      await r.continue();
    },
    { times: 1 },
  );
  await click("[data-mode=direct]");
  await checked("[data-mode=direct]");
  assert.equal(await page.getAttribute("#areaBypassSeg", "aria-busy"), "true");
  await click("[data-area=community]");
  await click("[data-mode=global]");
  await home("[data-area=bypass_cn]", "rule", "bypass_cn");
  await page.route("**/api/quick", (r) => r.fulfill({ status: 400, json: { error: "测试保存失败" } }), {
    times: 1,
  });
  await home("[data-area=community]", "rule", "bypass_cn");
  assert.match(await page.innerText("#toast"), /测试保存失败/);
  assert.equal(
    (await fetch(root + "configs", { method: "PATCH", body: JSON.stringify({ mode: "direct" }) })).status,
    204,
  );
  await page.waitForSelector('[data-mode=direct][aria-pressed="true"]');
  await home("[data-mode=rule]", "rule", "bypass_cn");
  await restart();
  assert.equal((await api("status")).rules.preset, "bypass_cn");
  await go();
  await checked("[data-area=bypass_cn]");
  await click("[data-op=redir]");
  await idle();
  await expect(page.locator("#stListeners")).toContainText("DNS UDP 正常 · DNS TCP 正常");
  assert.equal(await dns("www.google.com"), "192.0.2.17");
  await click("[data-op=fakeip]");
  await idle();
  await verify([0, 1, 1]);
  for (const [q, input] of [
    ["qSniff", "sniffEnabled"],
    ["qDirectGames", "ruleDirectGames"],
    ["qFilterV6", "dnsFilterV6"],
  ]) {
    const old = await page.isChecked("#" + q);
    for (const v of [!old, old]) {
      await click("#" + q);
      await idle();
      assert.equal(await page.isChecked("#" + input), v);
    }
  }
});

test("订阅选优、节点池、策略组改名、定时复测和草稿保留", async ({ page, panel }) => {
  const { loadSubscription, click, action, disk, fill, api } = panel;
  await loadSubscription();
  await click("#btnOpenPanel");
  await click("#btnAddGroup");
  await fill("geName", "Lab");
  await fill("geMembers", "DemoA,DemoB");
  await action("#btnSaveGroup");
  assert.ok(disk().groups.some((g) => g.name === "Lab"));

  await click("#btnAddGroup");
  await fill("geName", "游玩优选");
  await page.selectOption("#geType", "url-test");
  await page.selectOption("#geScope", "source");
  await page.selectOption("#geSource", disk().sources[0].id);
  await fill("geFilter", "Demo");
  await fill("geExclude", "C$");
  await fill("geInt", "2");
  await fill("geTol", "0");
  await page.check("#geDefault");
  await action("#btnSaveGroup");
  assert.equal(disk().default_group, "游玩优选");
  const auto = () => disk().groups.find((g) => g.name === "游玩优选");
  assert.equal(auto().source_id, disk().sources[0].id);
  assert.equal(auto().tolerance, 0);
  assert.deepEqual((await api("status")).groups.find((g) => g.name === "游玩优选").all, ["DemoA", "DemoB"]);
  await click("#btnAddGroup");
  await fill("geName", "两节点");
  await page.selectOption("#geType", "url-test");
  await page.selectOption("#geScope", "pool");
  await page.locator('#geChoices input[value="DemoC"]').check();
  await page.locator('#geChoices input[value="DemoA"]').check();
  await fill("geSearch", "DemoB");
  assert.equal(await page.locator("#geChoices input").count(), 1);
  await page.check("#geLazy");
  await page.setViewportSize({ width: 375, height: 830 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  await action("#btnSaveGroup");
  await page.setViewportSize({ width: 1440, height: 1000 });
  assert.deepEqual(disk().groups.find((g) => g.name === "两节点").proxies, ["DemoC", "DemoA"]);
  assert.equal(auto().source_id, disk().sources[0].id);
  assert.equal(auto().filter, "Demo");
  assert.equal(auto().exclude_filter, "C$");
  assert.equal(disk().groups.find((g) => g.name === "AUTO").include_all, true);
  const autoCard = page.locator(".grp-card").filter({ hasText: "游玩优选" }).first();
  await autoCard.locator("[data-act=edit]").click();
  assert.equal(await page.inputValue("#geScope"), "source");
  assert.equal(await page.inputValue("#geTol"), "0");
  assert.equal(await page.inputValue("#geInt"), "2");

  await api("devices/save", { devices: [{ key: "192.168.1.234", target: "游玩优选" }] });
  await fill("geName", "临时重命名");
  await action("#btnSaveGroup");
  assert.equal(disk().devices[0].target, "临时重命名");
  assert.equal(disk().default_group, "临时重命名");
  await page
    .locator(".grp-card")
    .filter({ hasText: "临时重命名" })
    .first()
    .locator("[data-act=edit]")
    .click();
  await fill("geName", "游玩优选");
  await action("#btnSaveGroup");
  assert.equal(disk().devices[0].target, "游玩优选");
  assert.equal(disk().default_group, "游玩优选");
  await api("devices/save", { devices: [] });

  await autoCard.locator("[data-act=edit]").click();
  await fill("geName", "未保存草稿");
  await page.waitForFunction(
    () =>
      Array.from(document.querySelectorAll(".grp-status")).some((el) => el.textContent.includes("全部失败")),
    {},
    { timeout: 8000 },
  );
  assert.equal(await page.inputValue("#geName"), "未保存草稿");
  await click("#btnCancelGroup");
  const firstCheck = (await api("status")).groups.find((g) => g.name === "游玩优选").last_check;

  await expect
    .poll(async () => (await api("status")).groups.find((g) => g.name === "游玩优选").last_check)
    .toBeGreaterThan(firstCheck);
});

test("面板诊断、节点选择、证书绑定和连接管理", async ({ page, panel }) => {
  const { loadSubscription, click, action, disk, sub } = panel;
  await loadSubscription();
  await click("#btnConfigSummary");
  await click("#btnCloseSummary");
  await click("#btnViewChart");
  await click("#btnViewCards");
  for (const [kind, data] of Object.entries({
    ip: { direct: { ok: true, ip: "192.0.2.2" }, proxy: { ok: true, ip: "192.0.2.3" } },
    site: { sites: [{ name: "Demo", ok: true, ms: 28 }] },
    stream: { items: [{ name: "Demo", level: "ok", status: "可用" }] },
  })) {
    await page.route("**/api/" + kind + "check", (r) => r.fulfill({ json: data }), { times: 1 });
    await click("[data-chk=" + kind + "]");
    await action("#btnRunCheck", kind + "check");
  }
  await action("#btnQuickKillConns", "connections/close");
  await action("#btnQuickFlushDns", "dns/flush");
  await action("#btnQuickReload");
  await click("#btnOpenPanel");
  await action("[data-fav]:visible");
  assert.ok(disk().favorites.length);
  await page.route("**/api/nodes/probe", (r) => r.fulfill({ json: { millis: 42 } }));
  await page.route("**/api/groups/test", (r) =>
    r.fulfill({ json: { results: { DemoC: 42 }, selected: "DemoC" } }),
  );
  await action("[data-probe]:visible", "nodes/probe");
  await action("[data-act=test]:visible");
  await click("[data-cert]:visible");
  await page.check("#cpSkipConsent");
  await action("#btnEnableSkip");
  await click("[data-cert]:visible");
  await action("#btnRestoreSkip");
  await click("[data-cert]:visible");
  const pem = execFileSync(process.env.OPENSSL || "openssl", [
    "req",
    "-new",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    "/dev/null",
    "-days",
    "2",
    "-subj",
    "/CN=ci.example.org",
    "-addext",
    "basicConstraints=critical,CA:FALSE",
  ]);
  await page.setInputFiles("#cpPemFile", {
    name: "demo.pem",
    mimeType: "text/plain",
    buffer: Buffer.from(pem),
  });
  await page.waitForFunction(() => document.querySelector("#cpFp").value.length >= 64);
  await action("#btnTrialPin", "nodes/probe");
  await action("#btnSavePin");
  assert.ok(disk().sources[0].pins.DemoC);
  await click("[data-cert]:visible");
  await action("#btnClearPin");
  assert.ok(!disk().sources[0].pins.DemoC);
  await action(".ncard:visible .ncard-title:visible");
  await click("#btnClearDelay");
  await sub("p-conns");
  await action("#btnCloseAllConns", "connections/close");
  await sub("p-groups");
});

test("混合代理认证、密码轮换、备用 DNS、设备与规则诊断", async ({ page, panel, sandbox }) => {
  const { loadSubscription, click, action, tab, sub, disk, fill } = panel;
  const { mixed, upstream } = sandbox;
  await loadSubscription();
  await tab("settings");
  await action("#btnSaveModeSet");
  await fill("mixPort", String(mixed));
  await page.selectOption("#mixScope", "lan");
  await page.check("#mixEnabled");
  await page.check("#mixAuth");
  await action("#btnSaveMixed");
  assert.deepEqual([...(await exchange(mixed, Buffer.from([5, 1, 2]), 2))], [5, 2]);
  assert.match(
    String(
      await exchange(mixed, "CONNECT demo.example.org:443 HTTP/1.1\r\nHost: demo.example.org\r\n\r\n", 12),
    ),
    /407/,
  );
  const pw = disk().mixed.password_sha256;
  await action("#btnRotatePass");
  assert.notEqual(pw, disk().mixed.password_sha256);
  await page.uncheck("#mixEnabled");
  await action("#btnSaveMixed");
  await sub("s-traffic");
  await click("#btnFillCommonPorts");
  await action("#btnSaveTraffic");
  await sub("s-dns");
  await action("#btnFlushDns", "dns/flush");
  await fill("dnsFallbacks", "udp://" + upstream);
  await action("#btnSaveDns");
  assert.deepEqual(disk().dns.fallback_upstreams, ["udp://" + upstream]);
  assert.equal(await page.inputValue("#dnsFallbacks"), "udp://" + upstream);
  await sub("s-ac");
  await fill("devKey", "192.168.1.99");
  await fill("devLabel", "lab");
  await page.selectOption("#devTarget", "DIRECT");
  await click("#btnAddDevice");
  await action("#btnSaveDevices");
  assert.equal(disk().devices.length, 1);
  await sub("s-debug");
  await fill("chkTarget", "www.google.com");
  await action("#btnCheckRule", "rules/check");
  await fill("diagDnsDomain", "www.google.com");
  await action("#btnDiagDns", "diag/dns");
});

test("覆写规则、移动布局、配置导入导出、日志和重置", async ({ page, panel, sandbox }, info) => {
  const { loadSubscription, click, action, api, tab, sub, disk, fill, home } = panel;
  const { root } = sandbox;
  await loadSubscription();
  await tab("overwrite");
  await action("#btnSaveOwGeneral");
  await sub("o-meta");
  await action("#btnSaveMeta");
  await sub("o-rules");
  await fill("ruleCustomText", "DOMAIN-SUFFIX,example.org,DIRECT");
  await action("#btnSaveRules");
  assert.equal((await api("rules/check", { target: "unlisted-demo.example.org" })).target, "DIRECT");

  await fill("rpName", "LocalTest");
  await fill("rpUrl", "https://example.org/demo.yaml");
  await click("#btnAddProvider");
  await action("#btnSaveRules");
  assert.equal(disk().rules.providers.length, 1);
  await page.route("**/api/rules/provider/refresh", (r) => r.fulfill({ json: { count: 1 } }), { times: 1 });
  await action("#providersList [data-rf]");
  await click("#providersList [data-rm]");
  await action("#btnSaveRules");
  assert.equal(disk().rules.providers.length, 0);
  await fill("ruleExtraProxy", "keep-this-draft.org");
  await tab("overview");
  await home("[data-area=community]", "rule", "community");
  assert.equal(await page.inputValue("#ruleExtraProxy"), "keep-this-draft.org");
  await page.setViewportSize({ width: 375, height: 812 });
  await home("[data-area=bypass_cn]", "rule", "bypass_cn");
  assert.ok(
    await page
      .locator("#areaBypassSeg")
      .evaluate((e) => e.getBoundingClientRect().right <= innerWidth && e.scrollWidth <= e.clientWidth + 1),
  );

  await page.locator("#areaBypassSeg").evaluate((e) => e.scrollIntoView({ block: "center" }));
  await delay(260);
  await info.attach("移动首页", { body: await page.screenshot(), contentType: "image/png" });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await tab("config");
  await action("#btnCfgLoad", "config/raw");
  assert.equal(JSON.parse(await page.inputValue("#cfgRawEditor")).mode, "rule");
  for (const b of ["#btnCfgExportYaml", "#btnCfgDownload"]) {
    const [d] = await Promise.all([page.waitForEvent("download"), click(b)]);
    assert.equal(await d.failure(), null);
    if (b.endsWith("Download")) await page.setInputFiles("#cfgUploadFile", await d.path());
  }
  await action("#btnCfgSave");
  await tab("logs");
  await action("#btnDetailLog", "events/detail");
  await action("#btnExportReport", "support");
  assert.ok((await page.inputValue("#reportText")).includes(manifest.version));
  await click("#btnHideReport");
  await Promise.all([page.waitForEvent("download"), click("#btnDownloadLog")]);
  await action("#btnClearLog", "events/clear");
  await tab("subscribe");
  await Promise.all([
    page.waitForResponse((r) => r.url() === root + "api/status"),
    page.selectOption("[data-iv]", "6"),
  ]);
  assert.equal(disk().sources[0].interval_hours, 6);
  await click("details:has(#bulkPinLines) summary");
  await fill("bulkPinLines", "12".repeat(32) + " DemoC");
  await action("#btnBulkPin");
  assert.ok(disk().sources[0].pins.DemoC);
  await action("[data-del]");
  assert.equal(disk().sources.length, 0);
  await tab("config");
  await action("#btnCfgReset");
  assert.equal(disk().enabled, false);
  assert.equal(disk().rules.preset, "community");
});
