"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  // Strictly relative API calls ("./api/...") for ZTEPlus reverse-proxy compatibility
  async function api(endpoint, body) {
    const url = "./api/" + endpoint.replace(/^\/+/, "");
    const opts =
      body !== undefined
        ? {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          }
        : { method: "GET" };
    const resp = await fetch(url, { ...opts, cache: "no-store" });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text.slice(0, 140) || "响应解析失败" };
    }
    if (!resp.ok) throw new Error(data.error || `请求失败 (${resp.status})`);
    return data;
  }

  let state = null;
  let activeTab = "overview";
  let activeSub = { panel: "p-groups", settings: "s-mode", overwrite: "o-general" };
  let activeCheckTab = "ip";
  let statsView = "cards";
  let lastEventId = 0;
  let allEvents = [];
  let logFilter = "";
  let previewTicket = null;
  let certTarget = null;
  let editingGroupIdx = -1;
  let editingSubId = null;
  let devicesDraft = [];
  let providersDraft = [];
  let openGroups = new Set();
  let didInitOpenGroups = false;

  const APP_CATS = [
    { id: "ai", label: "AI 服务" },
    { id: "games", label: "游戏平台" },
    { id: "media", label: "影音娱乐" },
    { id: "social", label: "社交消息" },
    { id: "dev", label: "开发工具" },
    { id: "google", label: "Google" },
  ];

  const DEFAULT_COMMON_PORTS = "21,22,23,53,80,123,143,194,443,465,587,853,993,995,998,2052,2053,2082,2083,2086,2095,2096,5222,5228,5229,5230,8080,8443,8880,8888,8889";

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
    if (n < 1073741824) return (n / 1048576).toFixed(2) + " MiB";
    return (n / 1073741824).toFixed(2) + " GiB";
  }

  function fmtDur(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${s}s` : `${s}s`;
  }

  function toast(msg, kind = "ok") {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast " + kind;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 4200);
    if (window.ZTEPlusSDK && typeof window.ZTEPlusSDK.toast === "function") {
      try { window.ZTEPlusSDK.toast(msg, kind === "err" ? "error" : "info"); } catch (_) {}
    }
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`已复制${label}: ${text}`);
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(`已复制${label}: ${text}`);
    }
  }

  function delayPill(ms) {
    if (ms === undefined || ms === null) return `<span class="badge">测速</span>`;
    if (ms < 0) return `<span class="badge red">超时</span>`;
    const cls = ms < 160 ? "green" : ms < 380 ? "amber" : "red";
    return `<span class="badge ${cls}">${ms} ms</span>`;
  }

  function switchTab(tab) {
    activeTab = tab;
    $("mainTabs").querySelectorAll("button[data-tab]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b.dataset.tab === tab));
    });
    document.querySelectorAll("section[id^='tab-']").forEach((s) => {
      s.hidden = s.id !== "tab-" + tab;
    });
    if (tab === "panel" && activeSub.panel === "p-conns") pollMetrics(true);
    if (tab === "logs") pollMetrics(true);
    if (tab === "config" && !$("cfgRawEditor").value) loadRawConfig();
  }

  function switchSub(group, subId) {
    activeSub[group] = subId;
    const map = { panel: "panelSubTabs", settings: "setSubTabs", overwrite: "owSubTabs" };
    const nav = $(map[group]);
    nav.querySelectorAll("button[data-sub]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b.dataset.sub === subId));
      const el = $("sub-" + b.dataset.sub);
      if (el) el.hidden = b.dataset.sub !== subId;
    });
    if (subId === "p-conns") pollMetrics(true);
  }

  function switchCheckPane(pane) {
    activeCheckTab = pane;
    $("ovCheckTabs").querySelectorAll("button[data-chk]").forEach((b) => {
      const on = b.dataset.chk === pane;
      b.setAttribute("aria-pressed", String(on));
      b.className = on ? "oc-btn oc-btn-soft sm" : "oc-btn sm";
    });
    ["ip", "site", "stream"].forEach((k) => {
      $("chkPane-" + k).hidden = k !== pane;
    });
  }

  function targetOptions(selected) {
    const opts = [
      `<option value="">跟随默认</option>`,
      `<option value="DIRECT"${selected === "DIRECT" ? " selected" : ""}>DIRECT (直连)</option>`,
      `<option value="REJECT"${selected === "REJECT" ? " selected" : ""}>REJECT (拦截)</option>`,
    ];
    for (const g of state?.groups || []) {
      opts.push(`<option value="${esc(g.name)}"${selected === g.name ? " selected" : ""}>[组] ${esc(g.name)}</option>`);
    }
    for (const n of state?.nodes || []) {
      opts.push(`<option value="${esc(n.name)}"${selected === n.name ? " selected" : ""}>[节点] ${esc(n.name)}</option>`);
    }
    return opts.join("");
  }

  // Keep confirmed state separate from queued clicks. Earlier replies must never
  // paint over a later choice, even if the router is still writing the config.
  const pending = [];
  let overviewEpoch = 0;
  let statusRequest = 0;
  const presetHelp = {
    bypass_cn: "大陆域名直连，其余域名走代理",
    community: "只代理内置列表中的域名，其余直连",
    global: "域名默认走代理，仍遵循自定义规则",
    custom: "按自定义规则分流，未命中时直连",
  };

  function paintControls() {
    if (!state) return;
    const v = Object.assign({
      mode: state.mode, enabled: state.enabled, preset: state.rules.preset,
      fake_ip: state.dns.fake_ip, filter_ipv6: state.dns.filter_ipv6,
      sniff_enabled: state.sniff.enabled, direct_games: state.rules.direct_games,
    }, ...pending.map((item) => item.body));
    $("swCore").checked = v.enabled;
    $("qSniff").checked = v.sniff_enabled;
    $("qFilterV6").checked = v.filter_ipv6;
    $("qDirectGames").checked = v.direct_games;
    for (const [id, key, value] of [
      ["opModeSeg", "op", v.fake_ip ? "fakeip" : "redir"],
      ["proxyModeSeg", "mode", v.mode],
      ["areaBypassSeg", "area", v.mode === "rule" ? v.preset : null],
    ]) {
      for (const b of $(id).querySelectorAll("button")) {
        b.setAttribute("aria-pressed", String(b.dataset[key] === value));
      }
    }
    const hasMatch = state.rules.custom_rules?.some((r) => r.kind?.toUpperCase() === "MATCH");
    const preset = Array.from($("areaBypassSeg").children).find((b) => b.dataset.area === v.preset);
    const note = v.mode !== "rule" ? "切回规则模式将沿用「" + (preset?.textContent || "已保存的预设") + "」"
      : hasMatch ? "自定义 MATCH 优先，预设可能不会命中"
      : v.preset === "community" && !state.rules.builtin_proxy_list ? "内置代理列表已停用，可在「规则设置」中开启"
      : presetHelp[v.preset];
    $("areaHint").textContent = (pending.length ? "保存中… " : !v.enabled ? "核心启动后生效。" : "") + note;
    $("areaBypassSeg").setAttribute("aria-busy", String(pending.length > 0));
  }

  function acceptOverview(data) {
    if (!data.ok || !data.mode || !data.preset) throw new Error("未收到分流状态，请检查核心版本");
    // Only synchronize changed settings, leaving unrelated form drafts intact.
    for (const [obj, key, field, id] of [
      [state.rules, "preset", "preset", "rulePreset"],
      [state.rules, "direct_games", "direct_games", "ruleDirectGames"],
      [state.sniff, "enabled", "sniff_enabled", "sniffEnabled"],
      [state.dns, "fake_ip", "fake_ip", "dnsFakeIp"],
      [state.dns, "filter_ipv6", "filter_ipv6", "dnsFilterV6"],
    ]) {
      if (obj[key] === data[field]) continue;
      obj[key] = data[field];
      $(id)[field === "preset" ? "value" : "checked"] = data[field];
    }
    for (const k of ["enabled", "mode", "serial", "core_uptime", "active_exit", "active_chain"]) state[k] = data[k];
    if (data.selections) {
      const byName = new Map(data.selections.map(g => [g.name, g]));
      for (const group of state.groups) Object.assign(group, byName.get(group.name));
      renderProxiesWall();
    }
    renderOverview();
  }

  async function syncOverview() {
    const epoch = overviewEpoch;
    const data = await api("overview");
    if (epoch === overviewEpoch && !pending.length) {
      overviewEpoch++;
      acceptOverview(data);
    }
  }

  async function changeOverview(endpoint, body, message) {
    if (!state) return toast("正在载入配置，请稍后重试", "err");
    pending.push({ endpoint, body, message });
    overviewEpoch++;
    paintControls();
    if (pending.length > 1) return;
    while (pending.length) {
      const item = pending[0];
      try {
        acceptOverview(await api(item.endpoint, item.body));
        if (pending.length === 1) toast(state.enabled || item.endpoint === "toggle" ? item.message : "已保存，启动核心后生效");
      } catch (err) {
        toast(err.message, "err");
      } finally {
        pending.shift();
        overviewEpoch++;
        paintControls();
      }
    }
  }

  function renderCoreUptime() {
    $("coreUptime").textContent = state.enabled ? "本次运行 " + fmtDur(state.core_uptime) : "已停止计时";
  }

  function renderOverview() {
    if (!state) return;
    $("coreVer").textContent = "v" + (state.version || "1.1.0");
    $("hdrMeta").textContent = `${state.profile}档 (${state.slot_capacity} 槽) · 上游 DNS ${state.upstream_dns} · CA ${state.roots_loaded ? "已加载" : "内置"}`;
    const modeZh = state.mode === "global" ? "全局模式" : state.mode === "direct" ? "直连模式" : "规则模式";
    $("annText").textContent = state.enabled
      ? `ZTEClash 运行中 · ${state.dns.fake_ip ? "Fake-IP" : "Redir-Host"} · ${modeZh}`
      : "ZTEClash 未运行（当前全屋直连）";
    $("annChain").textContent = (state.active_chain || ["DIRECT"]).join(" → ");

    paintControls();
    renderCoreUptime();
    $("coreStatus").textContent = state.enabled ? "运行中" : "未运行";
    $("coreStatus").className = "oc-state " + (state.enabled ? "on" : "off");

    $("ovNodeCnt").textContent = `${(state.nodes || []).length} 节点`;
    $("ovExit").textContent = state.active_exit || "DIRECT";
    $("ovExit").title = state.active_exit || "DIRECT";
    $("ovExit").className = "badge " + (state.active_exit && state.active_exit !== "DIRECT" && state.active_exit !== "REJECT" ? "green" : "");
    $("ipProxyExit").textContent = state.active_exit || "DIRECT";
    $("qMixed").checked = !!state.mixed.enabled;
    $("ovMixAddr").textContent = state.mixed.enabled
      ? `${state.lan_ip}:${state.mixed.port}`
      : `未启用 :${state.mixed.port}`;
    const apiEl = $("ovApiHint");
    if (apiEl) {
      const apiBase = new URL("./", location.href).href.replace(/\/$/, "");
      apiEl.textContent = apiBase.replace(/^https?:\/\//, "");
      apiEl.title = apiBase;
    }
    renderOvNodeSelect();

    const sel = $("ovSubSelect");
    const srcs = state.sources || [];
    const enabledSrcs = srcs.filter((s) => s.enabled !== false);
    const activeId = state.active_source_id || "";
    const badge = $("ovSubBadge");
    if (!srcs.length) {
      sel.innerHTML = `<option value="">未选择订阅</option>`;
      badge.hidden = true;
      $("btnSubRefresh").hidden = true;
      $("ovQuotaFill").style.width = "0%";
      $("ovQuotaText").textContent = "尚未导入配置文件，请前往「配置订阅」添加。";
    } else {
      const opts = [];
      if (enabledSrcs.length > 1) {
        opts.push(`<option value="">${!activeId ? "★ " : ""}全部订阅（合并 ${enabledSrcs.reduce((a, b) => a + b.node_count, 0)} 节点）</option>`);
      }
      for (const s of enabledSrcs) {
        const mark = activeId === s.id ? "★ " : "";
        opts.push(`<option value="${esc(s.id)}">${mark}${esc(s.title)} (${s.node_count} 节点)</option>`);
      }
      if (!enabledSrcs.length) {
        opts.push(`<option value="">所有订阅均已停用</option>`);
      }
      sel.innerHTML = opts.join("");
      if (activeId && enabledSrcs.some((s) => s.id === activeId)) {
        sel.value = activeId;
        badge.hidden = false;
        badge.className = "badge green";
        badge.textContent = "当前生效";
      } else if (enabledSrcs.length > 1) {
        sel.value = "";
        badge.hidden = false;
        badge.className = "badge blue";
        badge.textContent = "全部合并";
      } else if (enabledSrcs.length === 1) {
        sel.value = enabledSrcs[0].id;
        badge.hidden = false;
        badge.className = "badge green";
        badge.textContent = "当前生效";
      } else {
        badge.hidden = true;
      }
      renderOvSubQuota();
    }
  }

  function renderOvNodeSelect() {
    const sel = $("ovNodeSelect");
    const hint = $("ovNodeHint");
    const delayBox = $("ovExitDelay");
    if (!sel || !state) return;

    const groups = state.groups || [];
    const nodes = state.nodes || [];
    const lats = state._latencies || {};
    const nodeMap = new Map(nodes.map((n) => [n.name, n]));
    const defGrp = groups.find((g) => g.name === state.default_group) || groups[0];
    const fmtLat = (name) => {
      const ms = lats[name] ?? nodeMap.get(name)?.latency;
      if (ms === undefined || ms === null) return "";
      return ms < 0 ? " [超时]" : ` (${ms} ms)`;
    };

    const exitLat = lats[state.active_exit] ?? nodeMap.get(state.active_exit)?.latency;
    if (delayBox) {
      delayBox.innerHTML =
        state.active_exit && state.active_exit !== "DIRECT" && state.active_exit !== "REJECT" && exitLat !== undefined && exitLat !== null
          ? delayPill(exitLat)
          : "";
    }

    if (!groups.length || (!nodes.length && !groups.some((g) => g.all && g.all.length))) {
      sel.innerHTML = `<option value="">DIRECT（尚未导入节点）</option>`;
      sel.disabled = true;
      if (hint) hint.textContent = "请先前往「配置订阅」导入节点后即可在此快速切换";
      return;
    }

    sel.disabled = false;
    const isSelectDef = defGrp && defGrp.type === "select";
    const currentChoice = isSelectDef ? (defGrp.now || "DIRECT") : (defGrp ? defGrp.name : "");
    const activeSrcId = state.active_source_id || "";
    const activeSrc = (state.sources || []).find((s) => s.id === activeSrcId && s.enabled !== false);
    const enabledSrcCount = (state.sources || []).filter((s) => s.enabled !== false).length;

    const parts = [];
    // 1. Strategy groups & built-ins
    const grpOpts = [];
    for (const g of groups) {
      if (isSelectDef && g.name === defGrp.name) continue;
      const val = isSelectDef ? g.name : `group::${g.name}`;
      const tag = g.config?.managed_active_sub ? "[跟随订阅]" :
        g.type === "url-test" ? "[自动选优]" :
        g.type === "fallback" ? "[故障切换]" :
        g.type === "load-balance" ? "[负载均衡]" : "[策略组]";
      const nowTxt = g.now ? ` → ${g.now}${fmtLat(g.now)}` : "";
      grpOpts.push(`<option value="${esc(val)}">${esc(g.name)} ${tag}${esc(nowTxt)}</option>`);
    }
    if (isSelectDef) {
      grpOpts.push(`<option value="DIRECT">DIRECT (直连)</option>`);
    }
    if (grpOpts.length) {
      parts.push(`<optgroup label="策略组 / 自动选优">${grpOpts.join("")}</optgroup>`);
    }

    // 2. Concrete nodes (active subscription prioritized)
    const primaryNodes = activeSrc ? nodes.filter((n) => n.source_id === activeSrc.id) : nodes;
    const otherNodes = activeSrc ? nodes.filter((n) => n.source_id !== activeSrc.id) : [];

    if (primaryNodes.length) {
      const lbl = activeSrc
        ? `当前订阅节点 · ${activeSrc.title} (${primaryNodes.length})`
        : `可用节点 (${primaryNodes.length})`;
      const opts = primaryNodes.map((n) => {
        const subTag = !activeSrc && enabledSrcCount > 1 && n.source_title ? `[${n.source_title}] ` : "";
        const val = isSelectDef ? n.name : `node::${n.name}`;
        return `<option value="${esc(val)}">${esc(subTag + n.name)}${esc(fmtLat(n.name))}</option>`;
      });
      parts.push(`<optgroup label="${esc(lbl)}">${opts.join("")}</optgroup>`);
    }
    if (otherNodes.length) {
      const opts = otherNodes.map((n) => {
        const subTag = n.source_title ? `[${n.source_title}] ` : "";
        const val = isSelectDef ? n.name : `node::${n.name}`;
        return `<option value="${esc(val)}">${esc(subTag + n.name)}${esc(fmtLat(n.name))}</option>`;
      });
      parts.push(`<optgroup label="其他已启用订阅节点 (${otherNodes.length})">${opts.join("")}</optgroup>`);
    }

    sel.innerHTML = parts.join("");
    const wantVal = isSelectDef ? currentChoice : `group::${currentChoice}`;
    if (Array.from(sel.options).some((o) => o.value === wantVal)) {
      sel.value = wantVal;
    } else if (currentChoice) {
      const extra = document.createElement("option");
      extra.value = wantVal;
      extra.textContent = currentChoice;
      sel.insertBefore(extra, sel.firstChild);
      sel.value = wantVal;
    }

    if (hint) {
      if (!state.enabled) {
        hint.textContent = `主组 ${defGrp.name} 已预选「${currentChoice}」（启动核心后生效）`;
      } else if (state.mode === "direct") {
        hint.textContent = `当前直连模式；切回规则/全局模式后将使用「${currentChoice}」`;
      } else {
        hint.textContent = `主组 ${defGrp.name} · 链路 ${(state.active_chain || ["DIRECT"]).join(" → ")}`;
      }
    }
  }

  function renderOvSubQuota() {
    const srcs = state?.sources || [];
    const enabledSrcs = srcs.filter((x) => x.enabled !== false);
    const chosenId = $("ovSubSelect").value;
    if (!chosenId && enabledSrcs.length > 1) {
      const remoteCnt = enabledSrcs.filter((x) => x.has_url).length;
      $("btnSubRefresh").hidden = remoteCnt === 0;
      $("btnSubRefresh").title = "更新全部订阅";
      const totalNodes = enabledSrcs.reduce((a, b) => a + (b.node_count || 0), 0);
      $("ovQuotaFill").style.width = "100%";
      $("ovQuotaBar").className = "oc-progress";
      $("ovQuotaText").textContent = `已合并 ${enabledSrcs.length} 个订阅 · 共 ${totalNodes} 个可用节点（切换下拉菜单可切到单个订阅）`;
      return;
    }
    const s = enabledSrcs.find((x) => x.id === chosenId) || enabledSrcs[0] || srcs[0];
    if (!s) return;
    $("btnSubRefresh").hidden = !s.has_url;
    $("btnSubRefresh").title = `更新订阅：${s.title}`;
    const used = (s.usage?.upload || 0) + (s.usage?.download || 0);
    const total = s.usage?.total || 0;
    const bar = $("ovQuotaBar");
    const upd = s.updated_at ? ` · 更新于 ${new Date(s.updated_at * 1000).toLocaleString()}` : "";
    if (total > 0) {
      const pct = Math.min(100, Math.round((used / total) * 100));
      $("ovQuotaFill").style.width = pct + "%";
      bar.className = "oc-progress" + (pct >= 90 ? " crit" : pct >= 70 ? " warn" : "");
      const exp = s.usage.expire ? ` · 到期 ${new Date(s.usage.expire * 1000).toLocaleDateString()}` : "";
      $("ovQuotaText").textContent = `已用 ${fmtBytes(used)} / ${fmtBytes(total)} (${pct}%)${exp}${upd}`;
    } else {
      $("ovQuotaFill").style.width = "100%";
      bar.className = "oc-progress";
      $("ovQuotaText").textContent = `共 ${s.node_count} 个可用节点${upd}`;
    }
  }

  function showConfigSummary() {
    if (!state) return;
    const counts = {};
    for (const n of state.nodes || []) counts[n.type] = (counts[n.type] || 0) + 1;
    const protoHtml = Object.entries(counts)
      .map(([k, v]) => `<span class="badge blue">${esc(k.toUpperCase())}: ${v}</span>`)
      .join(" ") || `<span class="muted">无节点</span>`;
    $("summaryBody").innerHTML = `
      <div class="grid2">
        <div class="ip-item"><small>订阅数量</small><strong>${(state.sources || []).length}</strong></div>
        <div class="ip-item"><small>代理节点总数</small><strong>${(state.nodes || []).length}</strong></div>
        <div class="ip-item"><small>策略组数量</small><strong>${(state.groups || []).length}</strong></div>
        <div class="ip-item"><small>自定义规则 / 规则集</small><strong>${(state.rules?.custom_rules || []).length} / ${(state.rules?.providers || []).length}</strong></div>
      </div>
      <div class="sub-card">
        <div class="card-title">协议分布</div>
        <div class="row fwrap">${protoHtml}</div>
      </div>
      <div class="sub-card">
        <div class="card-title">运行参数</div>
        <small>模式: ${esc(state.mode)} · DNS: ${state.dns.fake_ip ? "Fake-IP" : "Redir-Host"} · 嗅探: ${state.sniff.enabled ? "开启" : "关闭"} · 访问控制: ${esc(state.traffic?.lan_ac_mode || "off")}</small>
      </div>`;
    $("summaryModal").hidden = false;
  }

  function renderProxiesWall() {
    const wall = $("groupsWall");
    const groups = state?.groups || [];
    if (!didInitOpenGroups && groups.length) {
      openGroups.add(groups[0].name);
      didInitOpenGroups = true;
    }
    const q = ($("proxySearch").value || "").trim().toLowerCase();
    const subFilterEl = $("proxySubFilter");
    const srcsEnabled = (state?.sources || []).filter((s) => s.enabled !== false);
    const prevSubFilter = subFilterEl.value;
    subFilterEl.innerHTML = `<option value="">全部订阅</option>` +
      srcsEnabled.map((s) => `<option value="${esc(s.id)}">${esc(s.title)} (${s.node_count})</option>`).join("");
    if (prevSubFilter && srcsEnabled.some((s) => s.id === prevSubFilter)) subFilterEl.value = prevSubFilter;
    subFilterEl.hidden = srcsEnabled.length <= 1;
    const subFilter = subFilterEl.value;
    const multiSubs = srcsEnabled.length > 1;

    const sortBy = $("proxySort").value;
    const availOnly = $("proxyAvailOnly").checked;
    const favOnly = $("proxyFavOnly").checked;
    const listMode = $("proxyListMode").checked;
    const nodeMap = new Map((state?.nodes || []).map((n) => [n.name, n]));
    const lats = state?._latencies || {};

    wall.innerHTML = "";
    if (!groups.length) {
      wall.innerHTML = `<div class="sub-card muted">暂无策略组，请先导入订阅。</div>`;
      return;
    }

    groups.forEach((g, idx) => {
      let members = g.all.slice();
      if (q || favOnly || availOnly || subFilter) {
        members = members.filter((m) => {
          const n = nodeMap.get(m);
          if (subFilter && n && n.source_id !== subFilter) return false;
          if (favOnly && !(n && n.favorite)) return false;
          if (availOnly) {
            const ms = lats[m] ?? n?.latency;
            if (ms !== undefined && ms !== null && ms < 0) return false;
          }
          if (q) {
            const hay = n ? `${m} ${n.type} ${n.server} ${n.source_title || ""}` : m;
            if (!hay.toLowerCase().includes(q) && !g.name.toLowerCase().includes(q)) return false;
          }
          return true;
        });
      }
      if (sortBy === "latency") {
        members.sort((a, b) => {
          const la = lats[a] ?? nodeMap.get(a)?.latency;
          const lb = lats[b] ?? nodeMap.get(b)?.latency;
          const va = la === undefined || la === null || la < 0 ? 999999 : la;
          const vb = lb === undefined || lb === null || lb < 0 ? 999999 : lb;
          return va - vb;
        });
      } else if (sortBy === "name") {
        members.sort((a, b) => a.localeCompare(b));
      }

      const isOpen = openGroups.has(g.name) || Boolean(q);
      const typeMap = {
        select: { text: "手动选择", cls: "blue" },
        "url-test": { text: "⚡ 自动选优", cls: "amber" },
        fallback: { text: "故障切换", cls: "violet" },
        "load-balance": { text: "负载均衡", cls: "green" },
      };
      const tMeta = typeMap[g.type] || { text: g.type, cls: "blue" };
      const card = document.createElement("div");
      card.className = "grp-card";
      const head = document.createElement("div");
      head.className = "grp-head";
      head.innerHTML = `
        <div class="row fwrap" style="min-width:0">
          <strong>${isOpen ? "▾" : "▸"} ${esc(g.name)}</strong>
          <span class="badge ${tMeta.cls}">${esc(tMeta.text)}</span>
          ${g.config?.managed_active_sub ? `<span class="badge blue" title="切换当前订阅时自动跟随，不影响其他自定义优选组">跟随当前订阅</span>` : ""}
          <span class="badge green">${esc(g.now)}</span>
          <small>${members.length}/${g.all.length}</small>
        </div>
        <div class="row">
          <button class="oc-btn oc-btn-soft sm" data-act="test">⚡ 测速</button>
          <button class="oc-btn sm" data-act="edit">编辑</button>
          ${groups.length > 1 ? `<button class="oc-btn sm" data-act="del">删除</button>` : ""}
        </div>`;
      head.addEventListener("click", (ev) => {
        if (ev.target.closest("button")) return;
        if (openGroups.has(g.name)) openGroups.delete(g.name);
        else openGroups.add(g.name);
        renderProxiesWall();
      });
      head.querySelector("[data-act='test']").onclick = async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true; b.textContent = "测速中...";
        try {
          const r = await api("groups/test", { group: g.name });
          Object.assign(state._latencies, r.results || {});
          toast(`${g.name} 测速完成 · 当前: ${r.selected}`);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); }
        finally { b.disabled = false; b.textContent = "⚡ 测速"; }
      };
      head.querySelector("[data-act='edit']").onclick = () => openGroupEditor(idx);
      const delBtn = head.querySelector("[data-act='del']");
      if (delBtn) delBtn.onclick = async () => {
        const next = state.groups.filter((_, i) => i !== idx).map(toGroupConfig);
        try {
          await api("groups/save", { groups: next });
          toast("已删除策略组 " + g.name);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); }
      };
      card.appendChild(head);
      if (["url-test", "fallback"].includes(g.type)) {
        const info = document.createElement("small");
        info.className = "grp-status";
        const source = state.sources.find(s => s.id === g.config?.source_id);
        const scope = g.config?.source_id ? source?.title || "来源已删除" :
          g.config?.include_all || !g.config?.proxies?.length ? "所有订阅" : "手选节点池";
        const last = g.last_check ? new Date(g.last_check * 1000).toLocaleTimeString() : "";
        const health = !g.all.length ? "无可用成员" : !last ? "等待测速" :
          g.healthy ? `${last} · ${g.healthy} 个可用` : `${last} · 全部失败，保留当前出口`;
        const policy = g.type === "url-test" ? `自动选优 · 阈值 ${g.tolerance} ms` : "按顺序回退";
        info.textContent = [scope, policy, `每 ${g.interval} 秒`, health,
          !state.enabled ? "已暂停" : g.lazy ? "按需检测" : "定时检测"].join(" · ");
        card.appendChild(info);
      }

      if (isOpen) {
        const body = document.createElement("div");
        body.className = "grp-body";
        const grid = document.createElement("div");
        grid.className = "node-grid" + (listMode ? " list-mode" : "");
        for (const m of members) {
          const n = nodeMap.get(m);
          const ms = lats[m] ?? n?.latency;
          const proto = n
            ? `${n.type}${n.network && n.network !== "tcp" ? "+" + n.network : ""}`
            : (m === "DIRECT" || m === "REJECT" ? "内置" : "策略组");
          const el = document.createElement("div");
          el.className = "ncard" + (g.now === m ? " active" : "");
          el.innerHTML = `
            <div class="row between" style="gap:4px">
              <div class="ncard-title" title="${esc(m)}">${esc(m)}</div>
              ${n ? `<button class="ncard-act" data-fav>${n.favorite ? "★" : "☆"}</button>` : ""}
            </div>
            <div class="row between" style="gap:4px">
              <div class="row" style="gap:4px">
                <span class="badge" style="font-size:10px;padding:1px 5px">${esc(proto.toUpperCase())}</span>
                ${multiSubs && n && n.source_title ? `<span class="badge blue" style="font-size:10px;padding:1px 5px;max-width:74px;overflow:hidden;text-overflow:ellipsis">${esc(n.source_title)}</span>` : ""}
                ${n && n.pinned ? `<span class="badge green" style="font-size:10px;padding:1px 5px">PIN</span>` : n && n.skip_verify_active ? `<span class="badge amber" style="font-size:10px;padding:1px 5px">SKIP</span>` : ""}
                ${n && n.supports_pin ? `<button class="ncard-act" data-cert title="TLS 证书">🔒</button>` : ""}
              </div>
              <button class="ncard-act" data-probe>${delayPill(ms)}</button>
            </div>`;
          el.addEventListener("click", async (ev) => {
            if (ev.target.closest("button")) return;
            try {
              await api("groups/select", { group: g.name, member: m });
              toast(`${g.name} → ${m}`);
              await loadStatus();
            } catch (err) { toast(err.message, "err"); }
          });
          const favBtn = el.querySelector("[data-fav]");
          if (favBtn && n) favBtn.onclick = async () => { await api("nodes/favorite", { name: n.name }); await loadStatus(); };
          const certBtn = el.querySelector("[data-cert]");
          if (certBtn && n) certBtn.onclick = () => openCertPanel(n);
          el.querySelector("[data-probe]").onclick = async (ev) => {
            const b = ev.currentTarget;
            b.innerHTML = `<span class="badge">...</span>`;
            try {
              const r = await api("nodes/probe", { name: m });
              state._latencies[m] = r.millis;
              b.innerHTML = delayPill(r.millis);
            } catch (err) {
              state._latencies[m] = -1;
              b.innerHTML = delayPill(-1);
              toast(`${m}: ${err.message}`, "err");
            }
          };
          grid.appendChild(el);
        }
        body.appendChild(grid);
        card.appendChild(body);
      }
      wall.appendChild(card);
    });
  }

  function toGroupConfig(g) {
    // Keep the saved source/filter, never expand a dynamic pool on edit.
    return { ...g.config };
  }

  let memberDraft = [];
  const namedMembers = () => $("geMembers").value === memberDraft.join(", ") ? memberDraft :
    [...new Set($("geMembers").value.split(/[,，\n]+/).map(s => s.trim()).filter(Boolean))];
  function renderGroupChoices() {
    const chosen = new Set(namedMembers());
    const query = $("geSearch").value.trim().toLowerCase();
    $("geCount").textContent = "已选 " + chosen.size + " 个成员";
    $("geChoices").innerHTML = state.nodes
      .filter(n => (n.name + " " + n.source_title).toLowerCase().includes(query))
      .map(n => `<label class="check"><input type="checkbox" value="${esc(n.name)}" ${chosen.has(n.name) ? "checked" : ""} />
        <span>${esc(n.name)} <small>${esc(n.source_title)}</small></span></label>`).join("") || "<small>没有匹配的节点</small>";
  }

  function updateGroupFields() {
    const type = $("geType").value, scope = $("geScope").value;
    const automatic = type === "url-test" || type === "fallback";
    $("geStrategyField").hidden = type !== "load-balance";
    $("geTesting").hidden = !automatic;
    $("geTolField").hidden = type !== "url-test";
    $("geSourceField").hidden = scope !== "source";
    $("geFilters").hidden = scope === "pool";
    $("gePool").hidden = scope !== "pool";
    $("geMemberField").hidden = scope === "source" || (scope === "all" && automatic && !$("geMembers").value);
    const overrides = [state.urltest_interval && `间隔 ${state.urltest_interval} 秒`,
      type === "url-test" && state.urltest_tolerance && `阈值 ${state.urltest_tolerance} ms`].filter(Boolean);
    $("geHelp").textContent = (type === "url-test"
      ? "首次选用延迟最低的节点。后续仅在快过当前节点的时间超过阈值时切换，当前节点失败时立即改选。"
      : "按成员顺序选用首个可用节点。") + " 全部失败时保留当前出口，下一轮重试。" +
      (overrides.length ? " 全局覆写生效中，" + overrides.join("，") + "。" : "");
    if (scope === "pool") renderGroupChoices();
  }

  function openGroupEditor(idx, presetType) {
    editingGroupIdx = idx;
    const g = idx >= 0 ? toGroupConfig(state.groups[idx]) : {};
    const isNewAuto = idx < 0 && presetType === "url-test";
    $("groupEditor").hidden = false;
    $("grpEditTitle").textContent = idx >= 0 ? "编辑策略组 · " + g.name : (isNewAuto ? "⚡ 新建自动选优策略组" : "新建策略组");
    const defaultAutoName = (state.groups || []).some((x) => x.name === "⚡ 自动选优") ? "⚡ 自动选优-2" : "⚡ 自动选优";
    $("geName").value = g.name || (isNewAuto ? defaultAutoName : "");
    $("geType").value = g.type || presetType || "select";
    $("geStrategy").value = g.strategy || "consistent-hashing";
    $("geTol").value = g.tolerance ?? 50; $("geInt").value = g.interval ?? 300;
    memberDraft = [...(g.proxies || [])];
    $("geMembers").value = memberDraft.join(", ");
    $("geScope").value = g.source_id ? "source" : g.include_all || !g.proxies?.length ? "all" : "pool";
    $("geSource").innerHTML = state.sources.map(s =>
      `<option value="${esc(s.id)}">${esc(s.title)} · ${s.node_count} 个节点</option>`).join("");
    if (g.source_id) $("geSource").value = g.source_id;
    $("geSearch").value = "";
    $("geLazy").checked = !!g.lazy;
    $("geDefault").checked = g.name === state.default_group;
    $("geDefault").disabled = $("geDefault").checked;
    const mainSel = (state.groups || []).find((x) => x.name === state.default_group && x.type === "select");
    $("geJoinMainWrap").hidden = !mainSel || idx >= 0;
    $("geJoinMain").checked = Boolean(mainSel && isNewAuto);
    $("geFilter").value = g.filter || ""; $("geExclude").value = g.exclude_filter || "";
    $("geUrl").value = g.url || "";
    updateGroupFields();
    $("groupEditor").scrollIntoView({block:"nearest"});
  }

  function renderPanelRules() {
    if (!state) return;
    const q = ($("panelRuleSearch").value || "").trim().toLowerCase();
    const r = state.rules || {};
    const rows = [];
    for (const d of r.extra_direct || []) rows.push({ kind: "直连域名", value: d, target: "DIRECT" });
    for (const p of r.extra_proxy || []) rows.push({ kind: "代理域名", value: p, target: state.default_group || "PROXY" });
    for (const cr of r.custom_rules || []) rows.push({ kind: cr.kind, value: cr.value || "—", target: cr.target });
    for (const [cat, target] of Object.entries(r.app_groups || {})) {
      if (target) rows.push({ kind: "应用分流", value: cat, target });
    }
    const presetDesc = {
      bypass_cn: "绕过大陆（国内直连，其余代理）",
      community: "仅代理列表（内置代理列表走代理，其余直连）",
      global: "关闭绕过（公网默认代理）",
      custom: "纯自定义规则（未命中时直连）",
    }[r.preset] || r.preset;
    rows.push({ kind: "PRESET", value: presetDesc, target: r.preset === "custom" ? "DIRECT" : (state.default_group || "PROXY") });

    $("ruleTabCnt").textContent = String(rows.length);
    $("panelRulesMeta").textContent = `共 ${rows.length} 条生效规则 · 远程规则集 ${(r.providers || []).length} 个`;
    const filtered = q ? rows.filter((x) => `${x.kind} ${x.value} ${x.target}`.toLowerCase().includes(q)) : rows;
    const tb = $("panelRulesTbody");
    tb.innerHTML = "";
    if (!filtered.length) {
      tb.innerHTML = `<tr><td colspan="4" class="muted">没有匹配的规则</td></tr>`;
      return;
    }
    filtered.slice(0, 300).forEach((item, i) => {
      const tr = document.createElement("tr");
      const tCls = item.target === "DIRECT" ? "green" : item.target === "REJECT" ? "red" : "blue";
      tr.innerHTML = `<td>${i + 1}</td><td><span class="badge">${esc(item.kind)}</span></td><td class="wrap mono">${esc(item.value)}</td><td><span class="badge ${tCls}">${esc(item.target)}</span></td>`;
      tb.appendChild(tr);
    });
  }

  function openCertPanel(n) {
    certTarget = { ...n, name: n.original_name || n.name, key: n.name };
    $("certPanel").hidden = false;
    $("cpTitle").textContent = `TLS 证书设置 · ${n.name}`;
    $("cpFp").value = ""; $("cpPemFile").value = "";
    $("cpMsg").textContent = n.pinned ? "已绑定 SHA-256 指纹。" : n.skip_verify_active ? "当前跳过证书校验。" : "当前严格校验证书。";
    const canSkip = n.type === "anytls" && !n.pinned;
    $("cpSkipBox").hidden = !canSkip;
    $("cpSkipConsent").checked = false;
    $("btnEnableSkip").disabled = true;
    $("btnEnableSkip").hidden = n.skip_verify_active;
    $("btnRestoreSkip").hidden = !n.skip_verify_active;
  }

  function renderSettings() {
    $("setDefGroup").innerHTML = (state.groups || [])
      .map((g) => `<option value="${esc(g.name)}"${g.name === state.default_group ? " selected" : ""}>${esc(g.name)}</option>`)
      .join("");
    $("setApiAddr").value = new URL("./", location.href).href.replace(/\/$/, "");

    const m = state.mixed;
    $("mixPort").value = m.port;
    $("mixRoute").value = m.use_rules ? "rules" : "fixed";
    $("mixScope").value = m.allow_lan ? "lan" : "single";
    $("mixClient").value = m.allowed_client || "";
    $("mixClientBox").hidden = m.allow_lan;
    $("mixEnabled").checked = m.enabled;
    $("mixAuth").checked = m.require_auth;
    $("btnRotatePass").hidden = !m.require_auth || !m.configured_password;

    const tc = state.traffic || {};
    $("tcCommonPorts").value = (tc.common_ports || []).join(",");
    $("tcWanPorts").value = (tc.wan_bypass_ports || []).join(",");
    $("tcWanIps").value = (tc.wan_bypass_ips || []).join("\n");
    $("tcLanAcMode").value = tc.lan_ac_mode || "off";

    const d = state.dns;
    $("dnsFakeIp").checked = !!d.fake_ip;
    $("dnsFilterV6").checked = !!d.filter_ipv6;
    $("dnsFilterHttps").checked = !!d.filter_https_svcb;
    $("dnsFakeMode").value = d.fake_ip_filter_mode || "blacklist";
    $("dnsFallbacks").value = (d.fallback_upstreams || []).join("\n");
    $("dnsUpstreams").value = (d.custom_upstreams || []).join("\n");
    $("dnsFakeFilter").value = (d.fake_ip_filter || []).join("\n");
    $("dnsHosts").value = Object.entries(d.hosts || {}).map(([k, v]) => `${k} ${v}`).join("\n");
    $("dnsPolicy").value = Object.entries(d.nameserver_policy || {}).map(([k, v]) => `${k} ${v}`).join("\n");

    $("devTarget").innerHTML = targetOptions("DIRECT");
    devicesDraft = (state.devices || []).map((x) => ({ ...x }));
    renderDeviceRules();

    const tb = $("hostDevicesTbody");
    tb.innerHTML = "";
    const merged = [];
    const seen = new Set();
    for (const dev of state.host_devices || []) {
      const k = dev.mac || dev.ip;
      if (k && !seen.has(k)) { seen.add(k); merged.push(dev); }
    }
    for (const [ip, mac] of Object.entries(state.arp_neighbors || {})) {
      if (!seen.has(mac) && !seen.has(ip)) { seen.add(mac); merged.push({ name: "ARP 设备", ip, mac }); }
    }
    if (!merged.length) {
      tb.innerHTML = `<tr><td colspan="4" class="muted">暂无在线设备</td></tr>`;
    } else {
      for (const dev of merged) {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td>${esc(dev.name || "未命名")}</td><td class="mono">${esc(dev.ip)}</td><td class="mono">${esc(dev.mac || "—")}</td>
          <td><div class="row"><button class="oc-btn sm" data-d>直连</button><button class="oc-btn oc-btn-soft sm" data-p>走主组</button><button class="oc-btn oc-btn-danger sm" data-r>拦截</button></div></td>`;
        const key = dev.mac || dev.ip;
        tr.querySelector("[data-d]").onclick = () => addQuickDevice(key, dev.name, "DIRECT");
        tr.querySelector("[data-p]").onclick = () => addQuickDevice(key, dev.name, state.default_group || "PROXY");
        tr.querySelector("[data-r]").onclick = () => addQuickDevice(key, dev.name, "REJECT");
        tb.appendChild(tr);
      }
    }
  }

  function addQuickDevice(key, label, target) {
    const idx = devicesDraft.findIndex((x) => x.key.toLowerCase() === key.toLowerCase());
    if (idx >= 0) devicesDraft[idx].target = target;
    else devicesDraft.push({ key, label: label || "", target });
    renderDeviceRules();
    toast(`已加入草稿 (${key} → ${target})，点击「保存配置」生效`);
  }

  function renderDeviceRules() {
    const box = $("deviceRulesList");
    box.innerHTML = "";
    if (!devicesDraft.length) {
      box.innerHTML = `<small class="muted">暂无局域网设备规则。</small>`;
      return;
    }
    devicesDraft.forEach((d, idx) => {
      const row = document.createElement("div");
      row.className = "sub-card row between fwrap";
      row.innerHTML = `<div><strong class="mono">${esc(d.key)}</strong> ${d.label ? `<small>(${esc(d.label)})</small>` : ""} → <span class="badge blue">${esc(d.target)}</span></div><button class="oc-btn oc-btn-danger sm">删除</button>`;
      row.querySelector("button").onclick = () => { devicesDraft.splice(idx, 1); renderDeviceRules(); };
      box.appendChild(row);
    });
  }

  function renderOverwrite() {
    $("owTolerance").value = state.urltest_tolerance || 0;
    $("owInterval").value = state.urltest_interval || 0;
    $("setTestUrl").value = state.test_url || "https://www.gstatic.com/generate_204";
    $("owGhProxy").value = state.github_proxy || "";
    $("owGlobalUa").value = state.global_ua || "";
    $("setAllowInsecure").checked = !!state.allow_insecure_nodes;

    const s = state.sniff;
    $("sniffEnabled").checked = !!s.enabled;
    $("sniffTls").checked = !!s.sniff_tls;
    $("sniffHttp").checked = !!s.sniff_http;
    $("sniffOverride").checked = !!s.override_destination;
    $("sniffSkip").value = (s.skip_domains || []).join("\n");

    const r = state.rules;
    $("rulePreset").value = r.preset || "community";
    $("ruleBuiltin").checked = !!r.builtin_proxy_list;
    $("ruleDirectGames").checked = !!r.direct_games;
    $("ruleExtraProxy").value = (r.extra_proxy || []).join("\n");
    $("ruleExtraDirect").value = (r.extra_direct || []).join("\n");
    $("ruleCustomText").value = (r.custom_rules || [])
      .map((x) => x.kind === "MATCH" ? `MATCH,${x.target}` : `${x.kind},${x.value},${x.target}${x.no_resolve ? ",no-resolve" : ""}`)
      .join("\n");

    const info = state.geosite_info || {};
    const totalDomains = Object.values(info.sets || {}).reduce((a, b) => a + (b.count || 0), 0);
    const cnIpCount = info.geoip?.cn?.count || 0;
    const cnIpText = cnIpCount ? ` · ${cnIpCount.toLocaleString()} 段 CN IP` : "";
    $("geositeMeta").textContent = `内置 MetaCubeX MRS 索引 (${(info.date || "").slice(0, 10)}) · ${totalDomains.toLocaleString()} 域名${cnIpText} · 已加载: ${(state.geosite_loaded || []).join(", ") || "按需懒加载"} · 自定义规则 ${(r.custom_rules || []).length} 条`;

    const grid = $("appGroupsGrid");
    grid.innerHTML = "";
    for (const cat of APP_CATS) {
      const wrap = document.createElement("label");
      wrap.className = "field";
      wrap.innerHTML = `${esc(cat.label)}<select data-appcat="${cat.id}">${targetOptions((r.app_groups || {})[cat.id] || "")}</select>`;
      grid.appendChild(wrap);
    }
    providersDraft = (r.providers || []).map((p) => ({ ...p }));
    renderProviders();
  }

  function renderProviders() {
    const box = $("providersList");
    box.innerHTML = "";
    if (!providersDraft.length) {
      box.innerHTML = `<small class="muted">暂无远程 Rule-Provider。</small>`;
      return;
    }
    providersDraft.forEach((p, idx) => {
      const div = document.createElement("div");
      div.className = "row between fwrap";
      div.innerHTML = `<div><strong>${esc(p.name)}</strong> <span class="badge blue">${esc(p.behavior)}</span> <small>${p.count || 0} 条 · ${esc(p.url)}</small></div>
        <div class="row"><button class="oc-btn oc-btn-soft sm" data-rf>更新</button><button class="oc-btn oc-btn-danger sm" data-rm>移除</button></div>`;
      div.querySelector("[data-rf]").onclick = async (ev) => {
        const b = ev.currentTarget; b.disabled = true; b.textContent = "更新中...";
        try {
          const res = await api("rules/provider/refresh", { name: p.name });
          toast(`规则集 ${p.name} 已更新 (${res.count} 条)`);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); }
        finally { b.disabled = false; b.textContent = "更新"; }
      };
      div.querySelector("[data-rm]").onclick = () => { providersDraft.splice(idx, 1); renderProviders(); };
      box.appendChild(div);
    });
  }

  let subAddFormExpanded = null;

  function renderSubscribe() {
    const list = $("subsCardList");
    list.innerHTML = "";
    const srcs = state.sources || [];
    const enabledSrcs = srcs.filter((s) => s.enabled !== false);
    const activeId = state.active_source_id || "";

    $("subsCountBadge").textContent = `${srcs.length} 个`;
    const activeSrc = srcs.find((s) => s.id === activeId);
    const hint = $("subsActiveHint");
    if (activeSrc) {
      hint.hidden = false;
      hint.className = "badge green";
      hint.textContent = `当前使用：${activeSrc.title}`;
    } else if (enabledSrcs.length > 1) {
      hint.hidden = false;
      hint.className = "badge blue";
      hint.textContent = `当前模式：全部 ${enabledSrcs.length} 个订阅合并`;
    } else if (enabledSrcs.length === 1) {
      hint.hidden = false;
      hint.className = "badge green";
      hint.textContent = `当前使用：${enabledSrcs[0].title}`;
    } else {
      hint.hidden = true;
    }

    $("btnActivateAllSubs").hidden = !(enabledSrcs.length > 1 && activeId);
    $("btnRefreshAllSubs").hidden = !enabledSrcs.some((s) => s.has_url);

    // Auto-collapse add form when subscriptions already exist (first open only)
    if (subAddFormExpanded === null) {
      subAddFormExpanded = srcs.length === 0;
    }
    $("subAddCard").hidden = !subAddFormExpanded;
    $("btnCloseAddSub").hidden = srcs.length === 0;

    const bulkSel = $("bulkPinSrc");
    const prevBulk = bulkSel.value;
    bulkSel.innerHTML = srcs.map((s) => `<option value="${esc(s.id)}">${esc(s.title)}</option>`).join("");
    if (prevBulk) bulkSel.value = prevBulk;

    if (!srcs.length) {
      list.innerHTML = `<div class="muted" style="padding:12px 4px">尚未添加配置订阅，请在下方输入 HTTPS 订阅地址或上传配置文件导入。</div>`;
      return;
    }

    for (const s of srcs) {
      const enabled = s.enabled !== false;
      const isActive = enabled && (activeId === s.id || (!activeId && enabledSrcs.length === 1));
      const used = (s.usage?.upload || 0) + (s.usage?.download || 0);
      const total = s.usage?.total || 0;
      const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
      const barCls = total > 0 ? ("oc-progress" + (pct >= 90 ? " crit" : pct >= 70 ? " warn" : "")) : "oc-progress";
      const quotaTxt = total > 0
        ? `已用 ${fmtBytes(used)} / ${fmtBytes(total)} (${pct}%)${s.usage.expire ? " · 到期 " + new Date(s.usage.expire * 1000).toLocaleDateString() : ""}`
        : `共 ${s.node_count} 个节点${s.has_url ? "" : "（本地导入）"}`;
      const updTxt = s.updated_at ? `更新于 ${new Date(s.updated_at * 1000).toLocaleString()}` : "";

      const card = document.createElement("div");
      card.className = "sub-item-card" + (isActive ? " active" : "") + (!enabled ? " disabled" : "");
      card.innerHTML = `
        <div class="row between fwrap" style="gap:6px">
          <div class="row fwrap" style="gap:6px;min-width:0">
            <strong style="font-size:14px">${esc(s.title)}</strong>
            ${isActive ? `<span class="badge green">当前使用中</span>` : !enabled ? `<span class="badge">已停用</span>` : `<span class="badge">备用</span>`}
            <span class="badge blue">${s.node_count} 节点</span>
          </div>
          <div class="row" style="gap:6px">
            ${!isActive ? `<button class="oc-btn oc-btn-blue sm" data-use>${enabled ? "切换使用" : "启用并切换"}</button>` : ""}
            <label class="plugin-switch sm" title="${enabled ? "停用该订阅（保留配置）" : "启用该订阅"}"><input type="checkbox" data-en ${enabled ? "checked" : ""} /><span class="plugin-slider"></span></label>
          </div>
        </div>
        <div class="sub-item-meta">
          ${s.url_host ? `<span class="mono">${esc(s.url_host)}</span>` : `<span>本地配置</span>`}
          ${updTxt ? `<span>· ${esc(updTxt)}</span>` : ""}
          ${s.include_filter ? `<span>· 筛选: ${esc(s.include_filter)}</span>` : ""}
          ${s.exclude_filter ? `<span>· 排除: ${esc(s.exclude_filter)}</span>` : ""}
        </div>
        ${total > 0 ? `<div class="${barCls}"><i style="width:${pct}%"></i></div>` : ""}
        <small>${esc(quotaTxt)}</small>
        <div class="sub-item-foot">
          <div class="row fwrap" style="gap:8px">
            <select data-iv style="width:96px" title="自动更新周期">
              <option value="0"${s.interval_hours === 0 ? " selected" : ""}>手动更新</option>
              <option value="6"${s.interval_hours === 6 ? " selected" : ""}>每 6 小时</option>
              <option value="12"${s.interval_hours === 12 ? " selected" : ""}>每 12 小时</option>
              <option value="24"${s.interval_hours === 24 ? " selected" : ""}>每 24 小时</option>
              <option value="72"${s.interval_hours === 72 ? " selected" : ""}>每 72 小时</option>
            </select>
            <label class="check" title="允许自签名证书节点跳过校验"><input type="checkbox" data-skip ${s.allow_skip_verify ? "checked" : ""} />自签名</label>
          </div>
          <div class="row fwrap" style="gap:5px">
            <button class="oc-btn sm" data-ed>编辑</button>
            ${s.has_url ? `<button class="oc-btn oc-btn-soft sm" data-rf>更新</button>` : ""}
            <button class="oc-btn oc-btn-danger sm" data-del>删除</button>
          </div>
        </div>`;

      const useBtn = card.querySelector("[data-use]");
      if (useBtn) useBtn.onclick = async () => {
        useBtn.disabled = true; useBtn.textContent = "切换中...";
        try {
          await api("sources/activate", { id: s.id });
          toast("已切换当前订阅 → " + s.title);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); }
        finally { useBtn.disabled = false; }
      };
      card.querySelector("[data-en]").onchange = async (ev) => {
        try {
          await api("sources/options", { id: s.id, enabled: ev.target.checked });
          toast(ev.target.checked ? `已启用订阅：${s.title}` : `已停用订阅：${s.title}`);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); await loadStatus(); }
      };
      card.querySelector("[data-ed]").onclick = () => {
        editingSubId = s.id;
        $("seTitleHead").textContent = "编辑订阅 · " + s.title;
        $("seTitle").value = s.title || "";
        $("seUrl").value = "";
        $("seUA").value = s.user_agent || "";
        $("seIncFilter").value = s.include_filter || "";
        $("seExcFilter").value = s.exclude_filter || "";
        $("seHeaders").value = (s.custom_headers || []).join("\n");
        $("subEditPanel").hidden = false;
        $("subEditPanel").scrollIntoView({ block: "nearest" });
      };
      card.querySelector("[data-iv]").onchange = async (ev) => {
        await api("sources/options", { id: s.id, interval_hours: Number(ev.target.value) });
        toast("自动更新周期已保存");
        await loadStatus();
      };
      card.querySelector("[data-skip]").onchange = async (ev) => {
        await api("sources/options", { id: s.id, allow_skip_verify: ev.target.checked });
        toast("自签名校验选项已保存");
        await loadStatus();
      };
      const rf = card.querySelector("[data-rf]");
      if (rf) rf.onclick = async () => {
        rf.disabled = true; rf.textContent = "更新中...";
        try {
          await api("sources/refresh", { id: s.id });
          toast("订阅已更新: " + s.title);
          await loadStatus();
        } catch (err) { toast(err.message, "err"); }
        finally { rf.disabled = false; rf.textContent = "更新"; }
      };
      card.querySelector("[data-del]").onclick = async () => {
        if (!confirm(`确定删除订阅「${s.title}」吗？（共 ${s.node_count} 个节点）`)) return;
        await api("sources/delete", { id: s.id });
        toast("已删除订阅: " + s.title);
        await loadStatus();
      };
      list.appendChild(card);
    }
  }

  function renderSpeedChart(history) {
    const box = $("speedChart");
    if (!history || history.length < 2) {
      box.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--text-secondary);font-size:12px">等待实时采样...</div>`;
      return;
    }
    const w = 520, h = 88;
    const maxV = Math.max(1024, ...history.map((p) => Math.max(p.down, p.up)));
    const pts = (key) => history.map((p, i) => `${((i / (history.length - 1)) * w).toFixed(1)},${(h - 5 - (p[key] / maxV) * (h - 12)).toFixed(1)}`).join(" ");
    const dLine = pts("down"), uLine = pts("up");
    box.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="100%" preserveAspectRatio="none">
      <polygon fill="rgba(59,130,246,0.14)" points="0,${h} ${dLine} ${w},${h}" />
      <polyline fill="none" stroke="#3b82f6" stroke-width="2" points="${dLine}" />
      <polyline fill="none" stroke="#059669" stroke-width="1.6" points="${uLine}" />
    </svg>`;
  }

  function renderConnections(conns) {
    const q = ($("connFilter").value || "").trim().toLowerCase();
    const list = (conns || []).filter((c) => !q || `${c.client} ${c.host} ${c.node} ${c.rule} ${c.via}`.toLowerCase().includes(q));
    $("connTabCnt").textContent = String(list.length);
    const tb = $("connsTbody");
    tb.innerHTML = "";
    if (!list.length) {
      tb.innerHTML = `<tr><td colspan="8" class="muted">当前无活动连接</td></tr>`;
      return;
    }
    for (const c of list.slice(0, 120)) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="mono">${esc(c.client)}</td><td class="wrap mono">${esc(c.host)}:${c.port}</td>
        <td><span class="badge blue">${esc(c.node)}</span></td><td class="wrap"><small>${esc(c.rule)}</small></td>
        <td><small>${esc(c.via)}</small></td><td class="mono">${fmtBytes(c.up)} / ${fmtBytes(c.down)}</td>
        <td>${fmtDur(c.age)}</td><td><button class="oc-btn oc-btn-danger sm">断开</button></td>`;
      tr.querySelector("button").onclick = async () => { await api("connections/close", { id: c.id }); pollMetrics(true); };
      tb.appendChild(tr);
    }
  }

  function renderEvents() {
    const tb = $("eventsTbody");
    tb.innerHTML = "";
    const filtered = allEvents.filter((e) => !logFilter || e.level === logFilter);
    if (!filtered.length) {
      tb.innerHTML = `<tr><td colspan="4" class="muted">暂无日志</td></tr>`;
      return;
    }
    for (const e of filtered.slice(-120).reverse()) {
      const cls =
        e.level === "错误" ? "red" :
        e.level === "警告" ? "magenta" :
        e.level === "切换" ? "violet" : "blue";
      const tr = document.createElement("tr");
      tr.innerHTML = `<td class="mono">${new Date(e.ts * 1000).toLocaleTimeString()}</td><td><span class="badge ${cls}">${esc(e.level)}</span></td><td>${esc(e.stage)}</td><td class="wrap">${esc(e.message)}</td>`;
      tb.appendChild(tr);
    }
  }

  async function loadRawConfig() {
    try {
      const r = await api("config/raw");
      $("cfgRawEditor").value = JSON.stringify(r.config, null, 2);
    } catch (err) { toast(err.message, "err"); }
  }

  async function loadStatus() {
    const request = ++statusRequest;
    const data = await api("status");
    if (request !== statusRequest || (state && data.serial < state.serial)) return;
    overviewEpoch++;
    state = data;
    state._latencies = Object.fromEntries((data.nodes || [])
      .filter(n => n.latency != null).map(n => [n.name, n.latency]));
    renderOverview();
    renderProxiesWall();
    renderPanelRules();
    renderSettings();
    renderOverwrite();
    renderSubscribe();
  }

  async function pollMetrics(forceDetails) {
    try {
      const wantConns = forceDetails || (activeTab === "panel" && activeSub.panel === "p-conns");
      const m = await api("metrics" + (wantConns ? "?details=1" : ""));
      if (state && m.latencies && m.serial >= state.serial) state._latencies = m.latencies;
      if (state && m.serial > state.serial && !pending.length) await syncOverview();
      const last = m.history && m.history.length ? m.history[m.history.length - 1] : { up: 0, down: 0 };
      $("stDown").textContent = fmtBytes(last.down) + "/s";
      $("stUp").textContent = fmtBytes(last.up) + "/s";
      $("stUpTot").textContent = fmtBytes(m.up_total || 0);
      $("stDownTot").textContent = fmtBytes(m.down_total || 0);
      $("stConn").textContent = `${m.active || 0} / ${m.slots_capacity || 160}`;
      $("connTabCnt").textContent = String(m.active || 0);
      $("stRss").textContent = m.rss > 0 ? (m.rss / 1048576).toFixed(2) + " MiB" : "—";
      $("stLoad").textContent = m.load_avg || "0.00";
      $("stFake").textContent = String(m.fake_used || 0);
      const labels = {dns_udp: "DNS UDP", dns_tcp: "DNS TCP", redirect_tcp: "透明代理", mixed: "混合代理"};
      $("stListeners").textContent = Object.entries(labels).map(([k, label]) =>
        label + " " + (data.listeners?.[k] == null ? "未启用" : data.listeners[k] ? "正常" : "异常")).join(" · ");
      $("stDns").textContent = `DNS 虚拟解析 ${m.dns_proxy || 0} / 真实解析 ${m.dns_direct || 0} · 缓存命中 ${m.dns_cache_hits || 0}`;
      // A metrics request sent before a restart must not restore the old timer.
      if (state && m.serial === state.serial) {
        state.core_uptime = m.core_uptime;
        renderCoreUptime();
      }
      renderSpeedChart(m.history);
      if (wantConns) renderConnections(m.connections);
      if (forceDetails || activeTab === "logs") {
        const ev = await api("events?since=" + lastEventId);
        if (ev.events && ev.events.length) {
          allEvents.push(...ev.events);
          if (allEvents.length > 350) allEvents = allEvents.slice(-350);
          lastEventId = allEvents[allEvents.length - 1].id;
        }
        $("btnDetailLog").textContent = ev.detail_remaining > 0 ? `停止详细 (${ev.detail_remaining}s)` : "详细记录 10 分钟";
        renderEvents();
      }
    } catch (_) {}
  }

  function parsePortList(str) {
    return (str || "")
      .split(/[,，\s]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  }

  function collectExcludeRegex() {
    const parts = [];
    document.querySelectorAll(".de-ex-kw:checked").forEach((el) => parts.push(el.value));
    const custom = ($("subExcFilter").value || "").trim();
    if (custom) parts.push(custom);
    return parts.join("|");
  }

  async function doRefreshCurrentSub() {
    const sid = $("ovSubSelect").value;
    const srcs = (state?.sources || []).filter((s) => s.enabled !== false && s.has_url);
    if (!srcs.length) return toast("当前没有可更新的远程订阅", "err");
    try {
      if (!sid) {
        const r = await api("sources/refresh_all", {});
        toast(`全部订阅更新完成：成功 ${r.updated}${r.failed ? `，失败 ${r.failed}` : ""}`);
      } else {
        await api("sources/refresh", { id: sid });
        toast("当前订阅已更新");
      }
      await loadStatus();
    } catch (err) { toast(err.message, "err"); }
  }

  function wireEvents() {
    $("mainTabs").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-tab]");
      if (b) switchTab(b.dataset.tab);
    });
    const bindSub = (id, grp) => {
      $(id).addEventListener("click", (e) => {
        const b = e.target.closest("button[data-sub]");
        if (b) switchSub(grp, b.dataset.sub);
      });
    };
    bindSub("panelSubTabs", "panel");
    bindSub("setSubTabs", "settings");
    bindSub("owSubTabs", "overwrite");

    // Summary Modal
    $("btnConfigSummary").onclick = showConfigSummary;
    $("btnCloseSummary").onclick = () => { $("summaryModal").hidden = true; };
    $("summaryModal").addEventListener("click", (e) => {
      if (e.target === $("summaryModal")) $("summaryModal").hidden = true;
    });

    // Overview Controls
    for (const button of $("areaBypassSeg").children) {
      button.title = presetHelp[button.dataset.area];
    }
    $("swCore").onchange = (ev) => changeOverview("toggle", { enabled: ev.target.checked }, ev.target.checked ? "核心已启动" : "核心已停止");
    const doReload = async () => {
      try {
        await api("reload", {});
        toast("已重载核心、策略组与分流规则");
        await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnReloadCore").onclick = doReload;
    $("btnQuickReload").onclick = doReload;
    $("btnQuickKillConns").onclick = async () => {
      const r = await api("connections/close", { all: true });
      toast(`已断开 ${r.closed || 0} 条活动连接`);
    };
    $("btnQuickFlushDns").onclick = async () => {
      const r = await api("dns/flush", {});
      toast(`已清理 DNS 缓存 (${r.dns_cleared}) 与空闲 Fake-IP (${r.fake_cleared})`);
    };
    $("btnQuickUpdate").onclick = doRefreshCurrentSub;
    $("btnSubRefresh").onclick = doRefreshCurrentSub;

    for (const [id, key, endpoint, payload, label] of [
      ["opModeSeg", "op", "quick", (v) => ({ fake_ip: v === "fakeip" }), "运行模式"],
      ["proxyModeSeg", "mode", "mode", (mode) => ({ mode }), "代理模式"],
      ["areaBypassSeg", "area", "quick", (preset) => ({ mode: "rule", preset }), "规则模式 · 分流预设"],
    ]) {
      $(id).addEventListener("click", (e) => {
        const b = e.target.closest("button");
        if (b) changeOverview(endpoint, payload(b.dataset[key]), label + "已切换至 " + b.textContent);
      });
    }
    const quickToggle = (id, fn, msg) => {
      $(id).onchange = (ev) => changeOverview("quick", fn(ev.target.checked), msg);
    };
    quickToggle("qSniff", (v) => ({ sniff_enabled: v }), "域名嗅探已更新");
    quickToggle("qFilterV6", (v) => ({ filter_ipv6: v }), "IPv6 过滤已更新");
    quickToggle("qDirectGames", (v) => ({ direct_games: v }), "游戏直连已更新");

    $("ovSubSelect").onchange = async () => {
      const sid = $("ovSubSelect").value;
      renderOvSubQuota();
      try {
        const r = await api("sources/activate", { id: sid });
        toast("已切换当前订阅 → " + (r.active_group || (sid ? "指定订阅" : "全部合并")));
        await loadStatus();
      } catch (err) { toast(err.message, "err"); await loadStatus(); }
    };
    $("ovNodeSelect").onchange = async () => {
      const raw = $("ovNodeSelect").value;
      if (!raw || !state) return;
      const defGrp = (state.groups || []).find((g) => g.name === state.default_group) || (state.groups || [])[0];
      if (!defGrp) return;
      try {
        if (defGrp.type === "select") {
          await api("groups/select", { group: defGrp.name, member: raw });
          toast(`出口已切换 → ${raw}`);
        } else if (raw.startsWith("group::")) {
          const gname = raw.slice("group::".length);
          await api("quick", { default_group: gname });
          toast(`默认主策略组已切换 → ${gname}`);
        } else if (raw.startsWith("node::")) {
          const nname = raw.slice("node::".length);
          const selGrp = (state.groups || []).find((g) => g.type === "select");
          if (selGrp) {
            await api("groups/select", { group: selGrp.name, member: nname });
            await api("quick", { default_group: selGrp.name });
            toast(`出口已切换 → ${nname}`);
          } else {
            await api("groups/select", { group: defGrp.name, member: nname });
            toast(`出口已切换 → ${nname}`);
          }
        }
        await loadStatus();
      } catch (err) { toast(err.message, "err"); await loadStatus(); }
    };
    $("btnOvProbeExit").onclick = async () => {
      if (!state) return;
      const b = $("btnOvProbeExit");
      const defGrp = (state.groups || []).find((g) => g.name === state.default_group) || (state.groups || [])[0];
      const chosen = defGrp?.type === "select" ? defGrp.now : defGrp?.name;
      const targetGrp = (state.groups || []).find((g) => g.name === chosen);
      b.disabled = true;
      try {
        if (targetGrp && ["url-test", "fallback", "load-balance"].includes(targetGrp.type)) {
          const r = await api("groups/test", { group: targetGrp.name });
          Object.assign(state._latencies, r.results || {});
          toast(`${targetGrp.name} 测速完成 · 当前出口: ${r.selected}`);
          await loadStatus();
        } else {
          const nodeName = state.active_exit && state.active_exit !== "DIRECT" && state.active_exit !== "REJECT"
            ? state.active_exit : chosen;
          if (!nodeName || nodeName === "DIRECT" || nodeName === "REJECT") {
            toast("当前出口为直连/拦截，无需节点测速");
          } else {
            const r = await api("nodes/probe", { name: nodeName });
            state._latencies[nodeName] = r.millis;
            renderOverview();
            toast(`${nodeName}: ${r.millis} ms`);
          }
        }
      } catch (err) {
        if (state.active_exit) state._latencies[state.active_exit] = -1;
        renderOverview();
        toast(err.message, "err");
      } finally { b.disabled = false; }
    };
    $("btnGoSubscribe").onclick = () => switchTab("subscribe");
    $("btnGoOverwrite").onclick = () => switchTab("overwrite");
    $("btnOpenPanel").onclick = () => switchTab("panel");
    $("btnCopyApi").onclick = () => copyText(new URL("./", location.href).href.replace(/\/$/, ""), "外部控制地址");
    $("btnCopyMix").onclick = () => copyText(`${state?.lan_ip || "192.168.5.1"}:${state?.mixed?.port || 7890}`, "混合代理地址");
    $("btnGetPac").onclick = () => {
      const pacUrl = new URL("./proxy.pac", location.href).href;
      copyText(pacUrl, "PAC 配置地址");
    };
    $("qMixed").onchange = async (ev) => {
      const m = state.mixed;
      try {
        await api("mixed/save", {
          enabled: ev.target.checked, port: m.port, allow_lan: m.allow_lan,
          allowed_client: m.allowed_client, require_auth: m.require_auth,
          username: m.username, rotate_password: false, use_rules: m.use_rules, exit_target: m.exit_target,
        });
        toast(ev.target.checked ? `混合代理已开启 :${m.port}` : "混合代理已关闭");
        await loadStatus();
      } catch (err) { ev.target.checked = !ev.target.checked; toast(err.message, "err"); }
    };

    // Statistics Cards / Chart Switch
    $("btnViewCards").onclick = () => {
      statsView = "cards";
      $("statsCardsPane").hidden = false;
      $("statsChartPane").hidden = true;
      $("btnViewCards").className = "oc-btn oc-btn-soft sm";
      $("btnViewChart").className = "oc-btn sm";
    };
    $("btnViewChart").onclick = () => {
      statsView = "chart";
      $("statsCardsPane").hidden = true;
      $("statsChartPane").hidden = false;
      $("btnViewCards").className = "oc-btn sm";
      $("btnViewChart").className = "oc-btn oc-btn-soft sm";
    };

    // Network Check Module
    $("ovCheckTabs").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-chk]");
      if (b) switchCheckPane(b.dataset.chk);
    });
    $("btnRunCheck").onclick = async () => {
      const b = $("btnRunCheck");
      b.disabled = true; b.textContent = "检测中...";
      try {
        if (activeCheckTab === "ip") {
          const r = await api("ipcheck", {});
          $("ipProxyExit").textContent = r.exit || "DIRECT";
          $("ipDirect").textContent = r.direct?.ok ? r.direct.ip : (r.direct?.error || "检测失败");
          $("ipDirectGeo").textContent = r.direct?.ok ? `${r.direct.country || ""} ${r.direct.isp || ""} · ${r.direct.ms}ms` : "—";
          $("ipProxy").textContent = r.proxy?.ok ? r.proxy.ip : (r.proxy?.error || "检测失败");
          $("ipProxyGeo").textContent = r.proxy?.ok ? `${r.proxy.country || ""} ${r.proxy.isp || ""} · ${r.proxy.ms}ms` : "—";
        } else if (activeCheckTab === "site") {
          const r = await api("sitecheck", {});
          $("chkPane-site").innerHTML = (r.sites || []).map((s) => {
            const badge = s.ok
              ? `<span class="badge ${s.ms < 300 ? "green" : "amber"}">${s.ms} ms</span>`
              : `<span class="badge red" title="${esc(s.error)}">不通</span>`;
            return `<div class="check-cell"><span>${esc(s.name)}</span>${badge}</div>`;
          }).join("");
        } else {
          const r = await api("streamcheck", {});
          $("chkPane-stream").innerHTML = (r.items || []).map((s) => {
            const cls = s.level === "ok" ? "green" : s.level === "warn" ? "amber" : "red";
            return `<div class="check-cell"><span>${esc(s.name)}</span><span class="badge ${cls}">${esc(s.status)}</span></div>`;
          }).join("");
        }
      } catch (err) { toast(err.message, "err"); }
      finally { b.disabled = false; b.textContent = "开始检测"; }
    };

    // Control Panel
    ["proxySearch", "proxySubFilter", "proxySort", "proxyAvailOnly", "proxyFavOnly", "proxyListMode"].forEach((id) => {
      $(id).addEventListener("input", renderProxiesWall);
      $(id).addEventListener("change", renderProxiesWall);
    });
    $("btnClearDelay").onclick = () => {
      if (state) state._latencies = {};
      renderProxiesWall();
      toast("已清除本地测速显示");
    };
    $("btnExpandAll").onclick = () => {
      const groups = state?.groups || [];
      if (openGroups.size >= groups.length) openGroups.clear();
      else groups.forEach((g) => openGroups.add(g.name));
      renderProxiesWall();
    };
    $("btnAddAutoGroup").onclick = () => openGroupEditor(-1, "url-test");
    $("btnAddGroup").onclick = () => openGroupEditor(-1);
    $("btnCancelGroup").onclick = () => { $("groupEditor").hidden = true; };
    $("panelRuleSearch").oninput = renderPanelRules;
    $("geScope").onchange = () => {
      if ($("geScope").value === "all" && ["url-test","fallback"].includes($("geType").value)) $("geMembers").value = "";
      updateGroupFields();
    };
    $("geType").onchange = updateGroupFields;
    $("geSearch").oninput = renderGroupChoices;
    $("geMembers").oninput = renderGroupChoices;
    $("geChoices").onchange = ({target}) => {
      const chosen = new Set(namedMembers());
      if (target.checked) chosen.add(target.value); else chosen.delete(target.value);
      memberDraft = [...chosen];
      $("geMembers").value = memberDraft.join(", ");
      $("geCount").textContent = "已选 " + chosen.size + " 个成员";
    };
    $("btnSaveGroup").onclick = async () => {
      const name = $("geName").value.trim(), scope = $("geScope").value;
      if (!name) return toast("请输入组名称", "err");
      if (scope === "source" && !$("geSource").value) return toast("请选择订阅来源", "err");
      if (scope === "pool" && !namedMembers().length) return toast("请至少选择一个节点", "err");
      const next = state.groups.map(toGroupConfig), old = next[editingGroupIdx];
      const interval = Number($("geInt").value), tolerance = Number($("geTol").value);
      if (!$("geTesting").hidden) {
        if (!Number.isInteger(interval) || interval < 1 || interval > 86400) return toast("测速间隔须为 1 至 86400 秒", "err");
        if (!Number.isInteger(tolerance) || tolerance < 0 || tolerance > 5000) return toast("阈值须为 0 至 5000 毫秒", "err");
        if ($("geUrl").value && (!/^https?:\/\//i.test($("geUrl").value) || !$("geUrl").checkValidity())) return toast("请填写有效的 HTTP 或 HTTPS 地址", "err");
      }
      const cfg = {
        name, type: $("geType").value, strategy: $("geStrategy").value,
        proxies: scope === "source" ? [] : namedMembers(),
        include_all: scope === "all", source_id: scope === "source" ? $("geSource").value : null,
        filter: scope !== "pool" && $("geFilter").value.trim() || null,
        exclude_filter: scope !== "pool" && $("geExclude").value.trim() || null,
        url: $("geUrl").value.trim(), interval, tolerance, lazy: $("geLazy").checked,
        selected: old?.selected ?? null,
        // Any user-created or user-edited group is permanently protected from subscription-switch overwrites
        managed_active_sub: false,
      };
      if (old) {
        next[editingGroupIdx] = cfg;
        if (old.name !== name) {
          for (let i = 0; i < next.length; i++) {
            if (i === editingGroupIdx) continue;
            if (Array.isArray(next[i].proxies)) {
              next[i] = {
                ...next[i],
                proxies: next[i].proxies.map((p) => (p === old.name ? name : p)),
                selected: next[i].selected === old.name ? name : next[i].selected,
              };
            }
          }
        }
      } else {
        next.push(cfg);
      }
      if (!old && !$("geJoinMainWrap").hidden && $("geJoinMain").checked) {
        const mainIdx = next.findIndex((x) => x.name === state.default_group && x.type === "select");
        if (mainIdx >= 0 && next[mainIdx].name !== name && !(next[mainIdx].proxies || []).includes(name)) {
          next[mainIdx] = { ...next[mainIdx], proxies: [name, ...(next[mainIdx].proxies || [])] };
        }
      }
      const makeDefault = $("geDefault").checked || old?.name === state.default_group;
      try {
        await api("groups/save", { groups: next, default_group: makeDefault ? name : undefined,
          rename: old && old.name !== name ? { from: old.name, to: name } : undefined });
        $("groupEditor").hidden = true; openGroups.add(name);
        toast("策略组已保存"); await loadStatus();
        if (state.enabled && (cfg.type === "url-test" || cfg.type === "fallback")) {
          api("groups/test", { group: name }).then(() => loadStatus()).catch(() => {});
        }
      } catch (err) { toast(err.message, "err"); }
    };

    // Cert Drawer
    $("btnCloseCert").onclick = () => { $("certPanel").hidden = true; certTarget = null; };
    $("cpSkipConsent").onchange = () => { $("btnEnableSkip").disabled = !$("cpSkipConsent").checked; };
    $("cpPemFile").onchange = async (ev) => {
      const f = ev.target.files?.[0]; if (!f) return;
      try {
        const info = await api("certpreview", { leaf_pem: await f.text() });
        $("cpFp").value = info.fingerprint;
        $("cpMsg").textContent = `叶证书到期: ${info.expires}`;
      } catch (err) { $("cpMsg").textContent = err.message; }
    };
    $("btnTrialPin").onclick = async () => {
      if (!certTarget) return;
      $("cpMsg").textContent = "试连中...";
      try {
        const r = await api("nodes/probe", { name: certTarget.key, trial_pin: $("cpFp").value.trim() });
        $("cpMsg").textContent = `试连成功 · ${r.millis} ms`;
      } catch (err) { $("cpMsg").textContent = "试连失败 · " + err.message; }
    };
    $("btnSavePin").onclick = async () => {
      if (!certTarget) return;
      try {
        await api("nodes/pin", { source_id: certTarget.source_id, name: certTarget.name, fingerprint: $("cpFp").value.trim() });
        toast("指纹已保存"); $("certPanel").hidden = true; await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnClearPin").onclick = async () => {
      if (!certTarget) return;
      await api("nodes/pin", { source_id: certTarget.source_id, name: certTarget.name, clear: true });
      toast("已清除指纹"); $("certPanel").hidden = true; await loadStatus();
    };
    const setSkip = async (val) => {
      if (!certTarget) return;
      await api("nodes/tlsverify", { source_id: certTarget.source_id, name: certTarget.name, skip_verify: val });
      toast(val ? "已开启跳过校验" : "已恢复严格校验"); $("certPanel").hidden = true; await loadStatus();
    };
    $("btnEnableSkip").onclick = () => setSkip(true);
    $("btnRestoreSkip").onclick = () => setSkip(false);

    // Plugin Settings
    $("btnSaveModeSet").onclick = async () => {
      try {
        await api("quick", { default_group: $("setDefGroup").value });
        toast("模式设置已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("mixScope").onchange = () => { $("mixClientBox").hidden = $("mixScope").value === "lan"; };
    const saveMixed = async (rotate) => {
      try {
        const r = await api("mixed/save", {
          enabled: $("mixEnabled").checked, port: Number($("mixPort").value) || 7890,
          allow_lan: $("mixScope").value === "lan", allowed_client: $("mixClient").value.trim(),
          require_auth: $("mixAuth").checked, username: "zteclash", rotate_password: !!rotate,
          use_rules: $("mixRoute").value === "rules", exit_target: "",
        });
        if (r.password) { $("mixPassBox").hidden = false; $("mixPassVal").textContent = r.password; }
        toast("混合代理设置已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnSaveMixed").onclick = () => saveMixed(false);
    $("btnRotatePass").onclick = () => saveMixed(true);

    $("btnFillCommonPorts").onclick = () => {
      $("tcCommonPorts").value = DEFAULT_COMMON_PORTS;
      toast("已填入常用端口表，请点击「保存配置」生效");
    };
    const saveTraffic = async (label) => {
      try {
        await api("traffic/save", {
          lan_ac_mode: $("tcLanAcMode").value,
          common_ports: parsePortList($("tcCommonPorts").value),
          wan_bypass_ports: parsePortList($("tcWanPorts").value),
          wan_bypass_ips: $("tcWanIps").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        });
        toast(label + "已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnSaveTraffic").onclick = () => saveTraffic("流量控制");

    $("btnFlushDns").onclick = async () => {
      const r = await api("dns/flush", {});
      toast(`已清理 DNS 缓存 (${r.dns_cleared}) 与空闲 Fake-IP (${r.fake_cleared})`);
    };
    const saveDnsAndSniff = async (label) => {
      const hosts = {};
      for (const line of $("dnsHosts").value.split(/\r?\n/)) {
        const p = line.trim().split(/\s+/); if (p.length >= 2) hosts[p[0].toLowerCase()] = p[1];
      }
      const nameserver_policy = {};
      for (const line of $("dnsPolicy").value.split(/\r?\n/)) {
        const p = line.trim().split(/\s+/); if (p.length >= 2) nameserver_policy[p[0]] = p[1];
      }
      try {
        await api("dns/save", {
          dns: {
            fake_ip: $("dnsFakeIp").checked, filter_ipv6: $("dnsFilterV6").checked,
            filter_https_svcb: $("dnsFilterHttps").checked,
            fake_ip_filter_mode: $("dnsFakeMode").value,
            custom_upstreams: $("dnsUpstreams").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
            fallback_upstreams: $("dnsFallbacks").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean), nameserver_policy,
            fake_ip_filter: $("dnsFakeFilter").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
            hosts,
          },
          sniff: {
            enabled: $("sniffEnabled").checked, sniff_tls: $("sniffTls").checked,
            sniff_http: $("sniffHttp").checked, override_destination: $("sniffOverride").checked,
            skip_domains: $("sniffSkip").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
          },
        });
        toast(label + "已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnSaveDns").onclick = () => saveDnsAndSniff("DNS 设置");

    $("btnAddDevice").onclick = () => {
      const key = $("devKey").value.trim(), target = $("devTarget").value;
      if (!key || !target) return toast("请输入设备 MAC/IP 并选择目标", "err");
      devicesDraft.push({ key, label: $("devLabel").value.trim(), target });
      $("devKey").value = ""; $("devLabel").value = ""; renderDeviceRules();
    };
    $("btnSaveDevices").onclick = async () => {
      try {
        await api("devices/save", { devices: devicesDraft });
        await saveTraffic("黑白名单");
      } catch (err) { toast(err.message, "err"); }
    };

    // Core Tests (DNS Diag + Rule Check)
    $("btnDiagDns").onclick = async () => {
      const domain = $("diagDnsDomain").value.trim();
      if (!domain) return toast("请输入要诊断的域名", "err");
      const b = $("btnDiagDns"); b.disabled = true; b.textContent = "解析中...";
      try {
        const r = await api("diag/dns", { domain });
        const box = $("diagDnsResult"); box.hidden = false;
        const ipTxt = r.host_override
          ? `Hosts 命中: ${r.host_override}`
          : r.will_fake_ip
            ? `将返回 Fake-IP (198.18.x.x) · 真实解析: ${(r.upstream_ips || []).join(", ") || "无"}`
            : `直连真实解析: ${(r.upstream_ips || []).join(", ") || r.upstream_error || "无记录"}`;
        box.innerHTML = `<div class="stack-sm">
          <div><span class="badge ${r.is_proxy ? "blue" : "green"}">${r.is_proxy ? "代理" : "直连"}</span> 命中 <strong>${esc(r.rule)}</strong> → ${esc(r.target)} <small>(${r.ms} ms)</small></div>
          <small class="mono">${esc(ipTxt)}</small>
        </div>`;
      } catch (err) { toast(err.message, "err"); }
      finally { b.disabled = false; b.textContent = "测试解析"; }
    };
    $("btnCheckRule").onclick = async () => {
      const target = $("chkTarget").value.trim(); if (!target) return;
      try {
        const r = await api("rules/check", { target, client: $("chkClient").value.trim() });
        const box = $("chkResult"); box.hidden = false;
        box.innerHTML = `<span class="badge ${r.is_proxy ? "blue" : "green"}">${r.is_proxy ? "代理" : "直连"}</span> · 命中 <strong>${esc(r.rule)}</strong> → <span class="mono">${esc((r.chain || []).join(" → "))}</span>`;
      } catch (err) { toast(err.message, "err"); }
    };

    // Overwrite Settings
    $("btnSaveOwGeneral").onclick = async () => {
      try {
        await api("quick", {
          urltest_tolerance: Number($("owTolerance").value) || 0,
          urltest_interval: Number($("owInterval").value) || 0,
          test_url: $("setTestUrl").value.trim(),
          github_proxy: $("owGhProxy").value.trim(),
        });
        toast("覆写常规设置已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnSaveMeta").onclick = async () => {
      try {
        await api("quick", {
          global_ua: $("owGlobalUa").value.trim(),
          allow_insecure_nodes: $("setAllowInsecure").checked,
        });
        await saveDnsAndSniff("Meta 设置");
      } catch (err) { toast(err.message, "err"); }
    };

    $("btnAddProvider").onclick = () => {
      const name = $("rpName").value.trim(), url = $("rpUrl").value.trim();
      if (!name || !url.startsWith("https://")) return toast("请填写名称与 HTTPS 链接", "err");
      providersDraft.push({ name, url, behavior: $("rpBehavior").value, interval_hours: 24, updated_at: 0, count: 0 });
      $("rpName").value = ""; $("rpUrl").value = ""; renderProviders();
    };
    $("btnSaveRules").onclick = async () => {
      const app_groups = {};
      document.querySelectorAll("[data-appcat]").forEach((s) => { if (s.value) app_groups[s.dataset.appcat] = s.value; });
      const custom_rules = [];
      for (const line of $("ruleCustomText").value.split(/\r?\n/)) {
        const l = line.trim(); if (!l || l.startsWith("#")) continue;
        const p = l.split(",").map((s) => s.trim());
        if (p[0].toUpperCase() === "MATCH" && p.length >= 2) custom_rules.push({ kind: "MATCH", value: "", target: p[1], no_resolve: false });
        else if (p.length >= 3) custom_rules.push({ kind: p[0].toUpperCase(), value: p[1], target: p[2], no_resolve: (p[3] || "").toLowerCase() === "no-resolve" });
      }
      try {
        await api("rules/save", {
          preset: $("rulePreset").value, builtin_proxy_list: $("ruleBuiltin").checked,
          direct_games: $("ruleDirectGames").checked,
          proxy_telegram_ip: state.rules?.proxy_telegram_ip !== false,
          app_groups,
          extra_proxy: $("ruleExtraProxy").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
          extra_direct: $("ruleExtraDirect").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
          custom_rules, providers: providersDraft,
        });
        toast("覆写规则设置已保存"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };

    // Subscribe
    $("btnToggleAddSub").onclick = () => {
      subAddFormExpanded = !subAddFormExpanded;
      $("subAddCard").hidden = !subAddFormExpanded;
      if (subAddFormExpanded) $("subAddCard").scrollIntoView({ block: "nearest" });
    };
    $("btnCloseAddSub").onclick = () => {
      subAddFormExpanded = false;
      $("subAddCard").hidden = true;
    };
    $("btnActivateAllSubs").onclick = async () => {
      try {
        await api("sources/activate", { id: "" });
        toast("已切换为全部订阅合并模式");
        await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("btnRefreshAllSubs").onclick = async () => {
      const b = $("btnRefreshAllSubs");
      b.disabled = true; b.textContent = "全部更新中...";
      try {
        const r = await api("sources/refresh_all", {});
        const msg = `更新完成：成功 ${r.updated}` + (r.failed ? `，失败 ${r.failed}` : "");
        toast(msg, r.failed ? "err" : "ok");
        await loadStatus();
      } catch (err) { toast(err.message, "err"); }
      finally { b.disabled = false; b.textContent = "全部更新"; }
    };
    $("btnCancelSubEdit").onclick = () => { $("subEditPanel").hidden = true; editingSubId = null; };
    $("btnSaveSubEdit").onclick = async () => {
      if (!editingSubId) return;
      try {
        const payload = {
          id: editingSubId,
          title: $("seTitle").value.trim(),
          user_agent: $("seUA").value.trim(),
          include_filter: $("seIncFilter").value.trim(),
          exclude_filter: $("seExcFilter").value.trim(),
          custom_headers: $("seHeaders").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        };
        const newUrl = $("seUrl").value.trim();
        if (newUrl) payload.url = newUrl;
        await api("sources/options", payload);
        $("subEditPanel").hidden = true; editingSubId = null;
        toast("订阅配置已保存（新地址/筛选规则将在下次更新生效）");
        await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };
    $("subUA").onchange = () => { $("subUACustom").hidden = $("subUA").value !== "__custom"; };
    $("subFile").onchange = async (ev) => {
      const f = ev.target.files?.[0]; if (!f) return;
      if (f.size > 2 * 1024 * 1024) return toast("文件超过 2 MiB", "err");
      $("subContent").value = await f.text();
      toast("已读取本地文件");
    };
    $("btnPreviewSub").onclick = async () => {
      const b = $("btnPreviewSub"); b.disabled = true; b.textContent = "解析中...";
      const uaVal = $("subUA").value === "__custom" ? $("subUACustom").value.trim() : $("subUA").value;
      const custom_headers = $("subHeaders").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      try {
        const r = await api("sources/preview", {
          title: $("subTitle").value.trim(), url: $("subUrl").value.trim(), content: $("subContent").value,
          options: {
            user_agent: uaVal, follow_https: $("subFollow").checked,
            via_proxy: $("subViaProxy").checked, family: "", redirect_host: "", custom_headers,
          },
        });
        previewTicket = r.ticket;
        const skipCnt = (r.nodes || []).filter((n) => n.skip_req).length;
        const box = $("subPreviewBox"); box.hidden = false;
        box.innerHTML = `
          <div class="row between fwrap">
            <strong>${esc(r.title)} (${esc(r.format)})</strong>
            <div class="row fwrap">
              <span class="badge green">${r.node_count} 节点</span>
              <span class="badge blue">${r.group_count} 策略组</span>
              <span class="badge">${r.rule_count} 规则</span>
              ${skipCnt ? `<span class="badge amber">${skipCnt} 自签名</span>` : ""}
            </div>
          </div>
          <div class="row fwrap">
            <label class="check"><input id="impActivate" type="checkbox" checked />导入后设为当前订阅</label>
            <label class="check"><input id="impGroups" type="checkbox" ${(state?.sources || []).length === 0 && r.group_count > 0 ? "checked" : ""} />导入策略组</label>
            <label class="check"><input id="impAutoGroup" type="checkbox" />同时创建该订阅独立优选组</label>
            <label class="check"><input id="impRules" type="checkbox" />导入分流规则</label>
            <label class="check"><input id="impSkipVerify" type="checkbox" checked />允许 skip-cert-verify</label>
            <button class="oc-btn oc-btn-apply sm" id="btnCommitSub">保存配置并导入</button>
          </div>`;
        $("btnCommitSub").onclick = async () => {
          try {
            await api("sources/commit", {
              ticket: previewTicket,
              activate: $("impActivate").checked,
              import_groups: $("impGroups").checked,
              create_auto_group: $("impAutoGroup").checked,
              import_rules: $("impRules").checked, allow_skip_verify: $("impSkipVerify").checked,
              interval_hours: 0,
              include_filter: $("subIncFilter").value.trim(),
              exclude_filter: collectExcludeRegex(),
            });
            box.hidden = true; $("subContent").value = ""; $("subUrl").value = ""; $("subTitle").value = "";
            subAddFormExpanded = false;
            didInitOpenGroups = false;
            toast("订阅导入成功！");
            await loadStatus();
            switchTab("overview");
          } catch (err) { toast(err.message, "err"); }
        };
      } catch (err) { toast(err.message, "err"); }
      finally { b.disabled = false; b.textContent = "拉取并解析预览"; }
    };
    $("btnBulkPin").onclick = async () => {
      const pins = {};
      for (const line of $("bulkPinLines").value.split(/\r?\n/)) {
        const t = line.trim(); if (!t) continue;
        const m = t.match(/^([0-9a-fA-F:]+)\s+(.+)$/);
        if (!m) return toast("格式错误: " + t, "err");
        pins[m[2].trim()] = m[1];
      }
      try {
        await api("pins", { source_id: $("bulkPinSrc").value, pins });
        $("bulkPinLines").value = ""; toast("批量指纹绑定成功"); await loadStatus();
      } catch (err) { toast(err.message, "err"); }
    };

    // Config Manage
    $("btnCfgLoad").onclick = loadRawConfig;
    $("btnCfgExportYaml").onclick = () => {
      const a = document.createElement("a");
      a.href = "./api/config/export.yaml";
      a.download = "zteclash-config.yaml";
      a.click();
    };
    $("btnCfgDownload").onclick = async () => {
      try {
        const r = await api("config/raw");
        const blob = new Blob([JSON.stringify(r.config, null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob); a.download = "zteclash-config.json"; a.click();
      } catch (err) { toast(err.message, "err"); }
    };
    $("cfgUploadFile").onchange = async (ev) => {
      const f = ev.target.files?.[0]; if (!f) return;
      $("cfgRawEditor").value = await f.text();
      toast("已载入备份文件，点击「保存配置」生效");
    };
    $("btnCfgSave").onclick = async () => {
      try {
        const parsed = JSON.parse($("cfgRawEditor").value);
        await api("config/raw", parsed);
        toast("配置已保存并热重载生效"); await loadStatus();
      } catch (err) { toast("保存失败: " + err.message, "err"); }
    };
    $("btnCfgReset").onclick = async () => {
      if (!confirm("确认恢复默认出厂配置？所有订阅与规则将被清空。")) return;
      try {
        await api("config/reset", {});
        toast("已恢复出厂默认配置"); await loadStatus(); await loadRawConfig();
      } catch (err) { toast(err.message, "err"); }
    };

    // Connections & Logs
    $("connFilter").oninput = () => pollMetrics(true);
    $("btnCloseAllConns").onclick = async () => {
      const r = await api("connections/close", { all: true });
      toast(`已断开 ${r.closed || 0} 条连接`); pollMetrics(true);
    };
    $("logLevelSeg").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-lvl]"); if (!b) return;
      logFilter = b.dataset.lvl;
      $("logLevelSeg").querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      renderEvents();
    });
    $("btnDetailLog").onclick = async () => {
      const enable = !$("btnDetailLog").textContent.includes("停止");
      await api("events/detail", { enable });
      toast(enable ? "已开启 10 分钟详细日志" : "已停止详细日志"); pollMetrics(true);
    };
    $("btnDownloadLog").onclick = () => {
      const txt = allEvents.map((e) => `[${new Date(e.ts * 1000).toISOString()}] [${e.level}] [${e.stage}] ${e.message}`).join("\n");
      const blob = new Blob([txt || "暂无日志\n"], { type: "text/plain;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = "zteclash.log"; a.click();
    };
    $("btnClearLog").onclick = async () => {
      await api("events/clear", {}); allEvents = []; lastEventId = 0; renderEvents(); toast("日志已清空");
    };
    $("btnExportReport").onclick = async () => {
      const r = await api("support"); $("reportBox").hidden = false; $("reportText").value = r.markdown;
    };
    $("btnHideReport").onclick = () => { $("reportBox").hidden = true; };
  }

  function handleDeepLink() {
    const m = (location.hash || "").match(/mac=([^&]+)/i);
    if (m) {
      switchTab("settings");
      switchSub("settings", "s-ac");
      $("devKey").value = decodeURIComponent(m[1]);
    }
  }

  async function boot() {
    wireEvents();
    try {
      await loadStatus();
      await pollMetrics(false);
      handleDeepLink();
    } catch (err) {
      toast("初始化失败: " + err.message, "err");
    }
    setInterval(() => { if (!document.hidden) pollMetrics(false); }, 2000);
  }

  window.addEventListener("DOMContentLoaded", boot);
})();
