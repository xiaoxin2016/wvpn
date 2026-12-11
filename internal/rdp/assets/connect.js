// The portal's connect card for remote desktops. It asks for the Windows
// credentials — username, password and domain, the rest folded away — hands
// them to the gateway in a POST, and opens the desktop in a tab of its own
// with the single-use ticket the gateway returns. The password is never
// stored and never in a URL.
(function () {
  "use strict";

  const TOGGLES = [
    ["font_smoothing", "字体平滑 (ClearType)"], ["wallpaper", "显示桌面壁纸"],
    ["theming", "窗口主题"], ["desktop_composition", "桌面合成（透明效果）"],
    ["full_window_drag", "拖动时显示窗口内容"], ["menu_animations", "菜单动画"],
    ["lossless", "无损画质（更耗带宽）"], ["audio", "播放远端声音"],
    ["hidpi", "按屏幕像素密度（更清晰）"],
  ];
  const PRESETS = {
    fast:     {depth: "16", wallpaper: 0, theming: 0, font_smoothing: 0, desktop_composition: 0, full_window_drag: 0, menu_animations: 0, lossless: 0},
    // The default: what makes a desktop look like itself, without the
    // animations that cost bandwidth for little.
    recommended: {depth: "24", wallpaper: 1, theming: 1, font_smoothing: 1, desktop_composition: 0, full_window_drag: 0, menu_animations: 0, lossless: 1},
    quality:  {depth: "32", wallpaper: 1, theming: 1, font_smoothing: 1, desktop_composition: 1, full_window_drag: 1, menu_animations: 1, lossless: 1},
  };
  const PRESET_KEYS = ["wallpaper", "theming", "font_smoothing", "desktop_composition", "full_window_drag", "menu_animations", "lossless"];

  const CSS = `
  .wvrdp-backdrop{position:fixed; inset:0; z-index:1000; background:rgba(0,0,0,.55);
    display:grid; place-items:center; padding:24px 16px; overflow:auto; animation:wvrdp-in .12s ease-out}
  @keyframes wvrdp-in{from{opacity:0}to{opacity:1}}
  .wvrdp-card{width:100%; max-width:440px; background:var(--card,#fff); color:var(--fg,#151a23);
    border:1px solid var(--border,#e3e6ec); border-radius:14px; padding:24px 24px 20px;
    box-shadow:0 24px 60px -12px rgba(0,0,0,.55), 0 2px 6px rgba(0,0,0,.2)}
  .wvrdp-head{display:flex; gap:12px; align-items:center; margin-bottom:18px}
  .wvrdp-icon{flex:none; width:38px; height:38px; border-radius:10px; display:grid; place-items:center;
    background:var(--accent-soft,#eef1fd); color:var(--accent,#3b5bdb)}
  .wvrdp-icon svg{width:20px; height:20px; fill:none; stroke:currentColor; stroke-width:1.8; stroke-linecap:round; stroke-linejoin:round}
  .wvrdp-card h2{margin:0; font-size:17px; font-weight:650; line-height:1.3}
  .wvrdp-card .wvrdp-sub{margin:2px 0 0; color:var(--muted,#6b7280); font-size:12.5px; word-break:break-all}
  .wvrdp-grid{display:grid; grid-template-columns:1fr 1fr; gap:12px}
  .wvrdp-grid .wide{grid-column:1 / -1}
  .wvrdp-card label.f{display:block; font-size:12.5px; font-weight:560; color:var(--muted,#6b7280); margin:0 0 5px}
  .wvrdp-card input[type=text], .wvrdp-card input[type=password], .wvrdp-card select{
    width:100%; box-sizing:border-box; border:1px solid var(--border,#e3e6ec); border-radius:9px;
    background:var(--card,#fff); color:inherit; font:inherit; font-size:14px; padding:8px 10px; outline:0}
  .wvrdp-card input:focus, .wvrdp-card select:focus{border-color:var(--accent,#3b5bdb); box-shadow:0 0 0 3px var(--accent-soft,#eef1fd)}
  .wvrdp-card details{margin-top:14px; border-top:1px solid var(--line,#eef0f4); padding-top:10px}
  .wvrdp-card summary{cursor:pointer; color:var(--accent,#3b5bdb); font-size:13px; user-select:none}
  .wvrdp-more{display:grid; gap:12px; margin-top:12px}
  .wvrdp-checks{display:grid; grid-template-columns:1fr 1fr; gap:6px 12px}
  .wvrdp-checks label{display:flex; align-items:center; gap:7px; font-size:13px; cursor:pointer}
  .wvrdp-policy{margin:0; padding:8px 11px; border-radius:9px; background:var(--accent-soft,#eef1fd);
    font-size:12.5px; color:var(--muted,#6b7280)}
  .wvrdp-msg{min-height:18px; margin:12px 0 0; font-size:13px; color:var(--muted,#6b7280)}
  .wvrdp-msg.err{color:var(--danger,#c0392f)}
  .wvrdp-actions{display:flex; justify-content:flex-end; gap:8px; margin-top:12px}
  .wvrdp-actions button{border-radius:9px; padding:9px 16px; font:inherit; font-size:14px; font-weight:560; cursor:pointer}
  .wvrdp-cancel{background:transparent; color:inherit; border:1px solid var(--border,#e3e6ec)}
  .wvrdp-go{background:var(--accent,#3b5bdb); color:var(--accent-fg,#fff); border:0; min-width:96px}
  .wvrdp-go[disabled]{opacity:.55; cursor:not-allowed}
  @media (max-width:480px){ .wvrdp-grid, .wvrdp-checks{grid-template-columns:1fr} }`;

  let meta = null; // what the gateway offers: desktops, layouts, direct defaults

  async function loadMeta() {
    if (meta) return meta;
    const r = await fetch("/rdp/api/targets", {credentials: "same-origin"});
    const data = await r.json();
    if (!data.ok) throw new Error("unavailable");
    meta = data;
    return meta;
  }

  function el(tag, attrs, children) {
    const e = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (k === "text") e.textContent = v; else if (k === "html") e.innerHTML = v; else e.setAttribute(k, v);
    });
    (children || []).forEach((c) => e.appendChild(c));
    return e;
  }

  function policyText(clipboard) {
    return {
      both: "剪贴板：可以在本机与远程桌面之间双向复制粘贴纯文本。",
      in: "剪贴板：只能把本机的纯文本粘贴到远程桌面。",
      out: "剪贴板：只能从远程桌面复制纯文本到本机。",
      none: "剪贴板：管理员已禁用。",
    }[clipboard] || "";
  }

  function select(id, options, value) {
    const s = el("select", {id: id});
    options.forEach(([v, t]) => s.appendChild(el("option", {value: v, text: t})));
    s.value = value;
    return s;
  }

  // open shows the card for a listed desktop ({id}) or a typed host ({host}).
  async function open(what) {
    let m;
    try { m = await loadMeta(); } catch (e) { alert("远程桌面暂不可用，请稍后再试。"); return; }
    let title, sub, clipboard, layout, key;
    if (what.id) {
      const d = (m.desktops || []).find((x) => x.id === what.id);
      if (!d) { alert("没有这个远程桌面，或您无权使用。"); return; }
      title = d.name; sub = "远程桌面" + (d.note ? " · " + d.note : "");
      clipboard = d.clipboard; layout = d.layout; key = "rdp-prefs:" + d.id;
      what.domain = d.domain || "";
    } else {
      if (!m.direct.enabled) { alert("管理员没有开放直连远程桌面。"); return; }
      title = what.host; sub = "远程桌面 · RDP";
      clipboard = m.direct.clipboard; layout = m.direct.layout; key = "rdp-prefs:host:" + what.host.toLowerCase();
    }
    let prefs = {};
    try { prefs = JSON.parse(localStorage.getItem(key) || "{}"); } catch (e) {}

    if (!document.getElementById("wvrdp-css")) document.head.appendChild(el("style", {id: "wvrdp-css", text: CSS}));

    const user = el("input", {type: "text", id: "wvrdp-user", autocomplete: "username", autocapitalize: "off", spellcheck: "false"});
    const pass = el("input", {type: "password", id: "wvrdp-pass", autocomplete: "current-password"});
    const domain = el("input", {type: "text", id: "wvrdp-domain", autocapitalize: "off", spellcheck: "false", placeholder: "可选，例如 CORP"});
    user.value = prefs.username || "";
    domain.value = prefs.domain !== undefined ? prefs.domain : (what.domain || "");

    const res = select("wvrdp-res", [["auto", "自适应窗口"], ["1280x720", "1280 × 720"], ["1366x768", "1366 × 768"],
      ["1600x900", "1600 × 900"], ["1920x1080", "1920 × 1080"], ["2560x1440", "2560 × 1440"]], prefs.resolution || "auto");
    const preset = select("wvrdp-preset", [["recommended", "推荐"], ["fast", "流畅（低带宽）"], ["quality", "高质量（全部效果）"], ["custom", "自定义"]],
      PRESETS[prefs.preset] || prefs.preset === "custom" ? prefs.preset : "recommended");
    const depth = select("wvrdp-depth", [["16", "16 位（省带宽）"], ["24", "24 位"], ["32", "32 位（真彩色）"]], prefs.depth || "24");
    const scale = select("wvrdp-scale", [["100", "100%"], ["125", "125%"], ["150", "150%"], ["200", "200%"]], prefs.scale || "100");
    const layouts = select("wvrdp-layout", (m.layouts || []).map((l) => [l.id, l.name]), prefs.layout || layout || "en-us-qwerty");
    const checks = {};
    const checkBox = el("div", {class: "wvrdp-checks"}, TOGGLES.map(([k, t]) => {
      const cb = el("input", {type: "checkbox"});
      checks[k] = cb;
      return el("label", {}, [cb, document.createTextNode(t)]);
    }));
    function applyPreset(name) {
      const p = PRESETS[name];
      if (!p) return;
      depth.value = p.depth;
      PRESET_KEYS.forEach((k) => { checks[k].checked = !!p[k]; });
    }
    if (preset.value === "custom") PRESET_KEYS.forEach((k) => { checks[k].checked = !!prefs[k]; });
    else applyPreset(preset.value);
    checks.audio.checked = !!prefs.audio;
    // Sharp text on high-density screens unless the user has said otherwise.
    checks.hidpi.checked = prefs.hidpi === undefined ? true : !!prefs.hidpi;
    preset.addEventListener("change", () => applyPreset(preset.value));
    [depth].concat(PRESET_KEYS.map((k) => checks[k])).forEach((x) => x.addEventListener("change", () => { preset.value = "custom"; }));

    const field = (label, input, wide) => el("div", wide ? {class: "wide"} : {}, [el("label", {class: "f", for: input.id, text: label}), input]);
    const msg = el("p", {class: "wvrdp-msg", role: "status"});
    const go = el("button", {type: "button", class: "wvrdp-go", text: "连接"});
    const cancel = el("button", {type: "button", class: "wvrdp-cancel", text: "取消"});
    const more = el("details", {}, [
      el("summary", {text: "更多选项（显示效果、键盘布局）"}),
      el("div", {class: "wvrdp-more"}, [
        el("div", {class: "wvrdp-grid"}, [field("分辨率", res), field("画质", preset), field("颜色", depth), field("远端缩放", scale),
          field("远端键盘布局", layouts, true)]),
        checkBox,
        el("p", {class: "wvrdp-policy", text: policyText(clipboard)}),
      ]),
    ]);
    const card = el("div", {class: "wvrdp-card", role: "dialog", "aria-modal": "true", "aria-label": title}, [
      el("div", {class: "wvrdp-head"}, [
        el("span", {class: "wvrdp-icon", html: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>'}),
        el("div", {}, [el("h2", {text: title}), el("p", {class: "wvrdp-sub", text: sub})]),
      ]),
      el("div", {class: "wvrdp-grid"}, [field("用户名", user), field("密码", pass), field("域", domain, true)]),
      more, msg, el("div", {class: "wvrdp-actions"}, [cancel, go]),
    ]);
    const backdrop = el("div", {class: "wvrdp-backdrop"}, [card]);
    document.body.appendChild(backdrop);
    (user.value ? pass : user).focus();

    function close() {
      pass.value = "";
      backdrop.remove();
      document.removeEventListener("keydown", onKey, true);
    }
    function onKey(e) { if (e.key === "Escape") { e.preventDefault(); close(); } }
    document.addEventListener("keydown", onKey, true);
    backdrop.addEventListener("mousedown", (e) => { if (e.target === backdrop) close(); });
    cancel.addEventListener("click", close);
    [user, pass, domain].forEach((x) => x.addEventListener("keydown", (e) => { if (e.key === "Enter") connect(); }));
    go.addEventListener("click", connect);

    async function connect() {
      if (!user.value.trim()) { say("请输入远程桌面的用户名", true); user.focus(); return; }
      const saved = {username: user.value.trim(), domain: domain.value.trim(), resolution: res.value, preset: preset.value,
        depth: depth.value, scale: scale.value, layout: layouts.value};
      TOGGLES.forEach(([k]) => { saved[k] = checks[k].checked; });
      try { localStorage.setItem(key, JSON.stringify(saved)); } catch (e) {}

      const autoSize = res.value === "auto";
      const dpr = checks.hidpi.checked ? (window.devicePixelRatio || 1) : 1;
      // The desktop opens in a new tab of the same size as this one.
      let w = Math.round(window.innerWidth * dpr), h = Math.round(window.innerHeight * dpr);
      if (!autoSize) [w, h] = res.value.split("x").map(Number);
      const body = {
        target: what.id || "", host: what.id ? "" : what.host,
        username: user.value.trim(), password: pass.value, domain: domain.value.trim(),
        layout: layouts.value, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
        width: Math.max(320, w), height: Math.max(240, h),
        dpi: Math.round(96 * Number(scale.value) / 100 * (autoSize ? dpr : 1)),
        color_depth: Number(depth.value), auto_resize: autoSize, scale: autoSize ? dpr : 1,
      };
      TOGGLES.forEach(([k]) => { if (k !== "hidpi") body[k] = checks[k].checked; });

      // Opened now, while the click still counts as the user's, so no popup
      // blocker stands in the way; pointed at the desktop once the ticket is in.
      const tab = window.open("", "_blank");
      go.disabled = true;
      say("正在连接…");
      let r, data = {};
      try {
        r = await fetch("/rdp/api/connect", {method: "POST", credentials: "same-origin",
          headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
        data = await r.json();
      } catch (e) {
        data = {error: "无法连接网关，请检查网络"};
      }
      body.password = "";
      go.disabled = false;
      if (!r || !r.ok || !data.ok) {
        if (tab) tab.close();
        say(data.error || "连接失败", true);
        return;
      }
      const url = "/rdp/?ticket=" + encodeURIComponent(data.ticket);
      close();
      if (tab) { tab.opener = null; tab.location.href = url; } else location.href = url;
    }
    function say(text, err) { msg.textContent = text || ""; msg.className = "wvrdp-msg" + (err ? " err" : ""); }
  }

  window.WebRDP = {open: open};

  // Listed desktops on the portal open the card instead of a page.
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("[data-rdp]");
    if (!a) return;
    e.preventDefault();
    open({id: a.dataset.rdp});
  });
  // The console links a desktop as /#rdp=<id>.
  const m = /^#rdp=([a-z0-9-]+)$/.exec(location.hash);
  if (m) { history.replaceState(null, "", location.pathname); open({id: m[1]}); }
})();
