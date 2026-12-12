// The remote desktop page. The portal's connect card has already handed the
// credentials to the gateway and opened this tab with the ticket for them;
// this page draws the desktop, through the Apache Guacamole client, and
// carries keys, the mouse and the clipboard.
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const error = document.body.dataset.error || "";
  const cfg = error ? {} : JSON.parse(document.body.dataset.config || "{}");

  let client = null, tunnel = null, keyboard = null, mouse = null;
  let connected = false, wantClose = false;
  const auto = !!cfg.auto;
  const factor = cfg.scale > 0 ? cfg.scale : 1; // device pixels per CSS pixel the desktop was sized in
  let fit = true;

  // ---- the session ------------------------------------------------------------

  const KEYSYMS = {ctrl: 0xFFE3, alt: 0xFFE9, shift: 0xFFE1, super: 0xFFEB, del: 0xFFFF, tab: 0xFF09,
                   esc: 0xFF1B, f4: 0xFFC1, print: 0xFF61, r: 0x72, e: 0x65, d: 0x64};
  const STATE = Guacamole.Client.State;

  function startSession(ticket) {
    teardown();
    wantClose = false;
    $("btn-fit").classList.toggle("hidden", auto);
    overlay("正在连接远程桌面…", "", false);

    tunnel = new Guacamole.WebSocketTunnel("/rdp/tunnel");
    client = new Guacamole.Client(tunnel);
    const display = client.getDisplay();
    const host = $("display");
    host.innerHTML = "";
    host.appendChild(display.getElement());

    client.onstatechange = (state) => {
      if (state === STATE.CONNECTED) {
        connected = true;
        hideOverlay();
        host.focus();
        layout();
        tuckSoon();
      } else if (state === STATE.DISCONNECTED) {
        const was = connected;
        connected = false;
        if (!wantClose && $("overlay").classList.contains("hidden")) {
          overlay(was ? "远程桌面已断开" : "未能连接", was ? "连接已经结束。如需继续，请回到门户重新打开。" : "", true);
        }
      }
    };
    const fail = (status) => {
      connected = false;
      overlay("连接出错", describe(status), true);
    };
    client.onerror = fail;
    tunnel.onerror = fail;
    display.onresize = layout;

    mouse = new Guacamole.Mouse(display.getElement());
    mouse.onEach(["mousedown", "mouseup", "mousemove"], (e) => {
      if (connected) client.sendMouseState(e.state, true);
    });
    display.showCursor(false);
    display.oncursor = (canvas, x, y) => {
      if (!mouse.setCursor(canvas, x, y)) display.showCursor(true);
    };

    keyboard = new Guacamole.Keyboard(host);
    keyboard.onkeydown = (keysym) => { if (connected) client.sendKeyEvent(1, keysym); return false; };
    keyboard.onkeyup = (keysym) => { if (connected) client.sendKeyEvent(0, keysym); };
    host.addEventListener("mousedown", () => host.focus());

    client.onclipboard = receiveClipboard;
    client.connect("ticket=" + encodeURIComponent(ticket));
  }

  function teardown() {
    if (keyboard) { keyboard.onkeydown = keyboard.onkeyup = null; keyboard.reset(); }
    if (client) { client.onstatechange = client.onerror = null; try { client.disconnect(); } catch (e) {} }
    if (tunnel) tunnel.onerror = null;
    client = tunnel = keyboard = mouse = null;
    connected = false;
  }

  // guacd's own reasons are more precise than its status codes (1.3 reports a
  // security-mode mismatch as "unauthorized"), so they are read first.
  const REASONS = [
    [/authentication failure|login failed|invalid credentials/i, "用户名或密码不正确。"],
    [/ssl\/tls connection failed|certificate/i, "远程主机的证书不受信任（可能是自签证书）。请联系管理员为这台主机开启「忽略服务器证书」。"],
    [/security negotiation failed|wrong security type|refused connection/i, "安全模式不匹配：远程主机不支持所选的安全模式（如 NLA）。请联系管理员调整。"],
    [/unable to connect|connection refused|could not resolve|unreachable/i, "无法连接到远程主机：地址不对、主机未开机，或 " + (cfg.port || "3389") + " 端口未开放。"],
    [/server closed|disconnected/i, "远程主机关闭了连接。"],
    [/logged off|log ?off/i, "已在远程桌面里注销。"],
  ];

  function describe(status) {
    const msg = (status && status.message) || "";
    // The gateway's own messages are already in Chinese.
    if (/[\u4e00-\u9fff]/.test(msg)) return msg;
    for (const [re, text] of REASONS) if (re.test(msg)) return text + "（" + msg + "）";
    const byCode = {
      0x0203: "远程主机返回错误。", 0x0207: "找不到远程主机，或它没有响应。",
      0x0208: "远程主机不可用，或拒绝了连接。", 0x0209: "这个账号已在别处登录，连接被挤下线。",
      0x020A: "远程会话因长时间无操作而结束。", 0x020B: "远程会话已经结束。",
      0x0301: "远程主机拒绝了登录。", 0x0303: "没有权限连接这台远程桌面。",
      0x0202: "远程主机响应超时。", 0x0200: "网关内部错误。",
    };
    const text = byCode[status && status.code] || "连接意外中断。";
    return msg ? text + "（" + msg + "）" : text;
  }

  // layout fits the desktop to the window.
  function layout() {
    if (!client) return;
    const display = client.getDisplay();
    const w = display.getWidth(), h = display.getHeight();
    if (!w || !h) return;
    let scale = 1;
    if (auto) scale = 1 / factor;
    else if (fit) scale = Math.min(window.innerWidth / w, window.innerHeight / h, 1);
    display.scale(scale);
    const host = $("display");
    const sw = w * scale, sh = h * scale;
    host.style.width = sw + "px";
    host.style.height = sh + "px";
    host.classList.toggle("center", sw <= window.innerWidth && sh <= window.innerHeight);
    $("session").classList.toggle("scroll", !auto && !fit);
    $("btn-fit").textContent = fit ? "原始大小" : "适应窗口";
  }

  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      if (client && connected && auto) {
        client.sendSize(Math.round(window.innerWidth * factor), Math.round(window.innerHeight * factor));
      }
      layout();
    }, 250);
  });

  // ---- keys -------------------------------------------------------------------

  function sendCombo(names) {
    if (!client || !connected) return;
    const syms = names.split(",").map((n) => KEYSYMS[n]).filter(Boolean);
    syms.forEach((s) => client.sendKeyEvent(1, s));
    syms.slice().reverse().forEach((s) => client.sendKeyEvent(0, s));
    $("display").focus();
  }

  document.querySelectorAll("#keys-menu button[data-keys]").forEach((b) => {
    b.addEventListener("click", () => { closeMenus(); sendCombo(b.dataset.keys); });
  });
  if (!(navigator.keyboard && navigator.keyboard.lock)) {
    $("keys-note").textContent = "这个浏览器在全屏时无法拦截 Win、Alt+Tab 等系统按键，请用上面的按钮发送。";
  }

  // A key held when the window lost focus would otherwise stay down remotely.
  window.addEventListener("blur", () => { if (keyboard) keyboard.reset(); });

  // ---- fullscreen ---------------------------------------------------------------

  $("btn-full").addEventListener("click", async () => {
    closeMenus();
    if (document.fullscreenElement) { await document.exitFullscreen(); return; }
    try {
      await document.documentElement.requestFullscreen({navigationUI: "hide"});
      // Keyboard Lock (Chromium): Win, Alt+Tab and Esc go to the desktop
      // instead of the local system while in full screen.
      if (navigator.keyboard && navigator.keyboard.lock) await navigator.keyboard.lock();
    } catch (e) {}
    $("display").focus();
  });
  document.addEventListener("fullscreenchange", () => {
    const on = !!document.fullscreenElement;
    $("btn-full").textContent = on ? "退出全屏" : "全屏";
    if (!on && navigator.keyboard && navigator.keyboard.unlock) navigator.keyboard.unlock();
    if (on) toast("全屏中：系统按键会发送到远程桌面，长按 Esc 退出全屏");
  });

  $("btn-fit").addEventListener("click", () => { fit = !fit; layout(); });

  // ---- clipboard ----------------------------------------------------------------
  //
  // Plain text only, and only the ways the administrator allows; the gateway
  // enforces the same rule whatever this page does.

  let fromRemote = "", sentLocal = "";

  function receiveClipboard(stream, mimetype) {
    if (!cfg.copy || !/^text\/plain/i.test(mimetype)) return;
    const reader = new Guacamole.StringReader(stream);
    let text = "";
    reader.ontext = (t) => { text += t; };
    reader.onend = () => {
      fromRemote = text;
      $("clip-text").value = text;
      if (navigator.clipboard && navigator.clipboard.writeText && document.hasFocus()) {
        navigator.clipboard.writeText(text).then(() => toast("远程桌面复制的文本已放到本机剪贴板"), () => {});
      }
    };
  }

  function sendClipboard(text) {
    if (!cfg.paste || !client || !connected || !text) return false;
    const writer = new Guacamole.StringWriter(client.createClipboardStream("text/plain"));
    writer.sendText(text);
    writer.sendEnd();
    sentLocal = text;
    return true;
  }

  // On returning to the page, whatever was copied locally meanwhile is offered
  // to the desktop, so Ctrl+V there pastes it.
  function syncLocal() {
    if (!cfg.paste || !connected || !(navigator.clipboard && navigator.clipboard.readText)) return;
    navigator.clipboard.readText().then((t) => {
      if (t && t !== sentLocal && t !== fromRemote) sendClipboard(t);
    }, () => {});
  }
  window.addEventListener("focus", syncLocal);
  $("display").addEventListener("focus", syncLocal);

  $("clip-note").textContent = cfg.copy && cfg.paste
    ? "远程桌面里复制的文本会出现在这里，并尽量自动放到本机剪贴板；在这里粘贴文本后点「发送」，远程桌面里即可 Ctrl+V。"
    : cfg.paste ? "在这里粘贴文本后点「发送」，远程桌面里即可 Ctrl+V。管理员不允许从远程桌面复制出来。"
    : cfg.copy ? "远程桌面里复制的文本会出现在这里。管理员不允许把本机内容粘贴进去。"
    : "管理员已禁用这台远程桌面的剪贴板。";
  $("clip-send").classList.toggle("hidden", !cfg.paste);
  $("clip-copy").classList.toggle("hidden", !cfg.copy);
  $("clip-text").readOnly = !cfg.paste;
  if (!cfg.copy && !cfg.paste) $("clip-text").classList.add("hidden");

  $("clip-send").addEventListener("click", () => {
    if (sendClipboard($("clip-text").value)) { toast("已发送到远程桌面，在远程桌面里按 Ctrl+V 粘贴"); closeMenus(); $("display").focus(); }
  });
  $("clip-copy").addEventListener("click", () => {
    const t = $("clip-text").value;
    if (!t) return;
    (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(
      () => toast("已复制到本机剪贴板"),
      () => { $("clip-text").select(); document.execCommand("copy"); toast("已复制到本机剪贴板"); });
  });

  // ---- toolbar and menus ------------------------------------------------------------

  function closeMenus() {
    ["keys-menu", "clip-panel"].forEach((id) => $(id).classList.add("hidden"));
    ["btn-keys", "btn-clip"].forEach((id) => $(id).classList.remove("on"));
  }

  function toggleMenu(btn, menu) {
    const open = $(menu).classList.contains("hidden");
    closeMenus();
    if (!open) return;
    // Measured against the bar as it rests, not mid-way through tucking away.
    clearTimeout(tuckTimer);
    $("bar").classList.remove("tucked");
    const r = $(btn).getBoundingClientRect();
    const m = $(menu);
    m.classList.remove("hidden");
    m.style.top = ($("bar").offsetHeight + 6) + "px";
    m.style.left = Math.max(8, Math.min(r.left, window.innerWidth - m.offsetWidth - 8)) + "px";
    $(btn).classList.add("on");
    if (menu === "clip-panel" && cfg.paste) $("clip-text").focus();
  }
  $("btn-keys").addEventListener("click", () => toggleMenu("btn-keys", "keys-menu"));
  $("btn-clip").addEventListener("click", () => toggleMenu("btn-clip", "clip-panel"));
  $("display").addEventListener("mousedown", closeMenus);

  let tuckTimer = null;
  function tuckSoon() {
    clearTimeout(tuckTimer);
    tuckTimer = setTimeout(() => {
      if ($("keys-menu").classList.contains("hidden") && $("clip-panel").classList.contains("hidden")) $("bar").classList.add("tucked");
    }, 2500);
  }
  document.addEventListener("mousemove", (e) => {
    if (e.clientY < 10) { $("bar").classList.remove("tucked"); tuckSoon(); }
  });
  $("bar").addEventListener("mouseenter", () => { clearTimeout(tuckTimer); $("bar").classList.remove("tucked"); });
  $("bar").addEventListener("mouseleave", tuckSoon);

  $("btn-close").addEventListener("click", () => {
    closeMenus();
    wantClose = true;
    teardown();
    overlay("已断开", "远程桌面会话已结束。如需继续，请回到门户重新打开。", true);
  });

  // ---- overlay ------------------------------------------------------------------------

  function overlay(title, text, actions) {
    $("ov-title").textContent = title;
    $("ov-text").textContent = text || "";
    $("ov-acts").classList.toggle("hidden", !actions);
    $("overlay").classList.remove("hidden");
  }
  function hideOverlay() { $("overlay").classList.add("hidden"); }

  $("ov-portal").addEventListener("click", () => { location.href = "/"; });
  $("ov-close").addEventListener("click", () => { window.close(); });

  let toastTimer = null;
  function toast(text) {
    $("toast").textContent = text;
    $("toast").classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $("toast").classList.add("hidden"), 2600);
  }

  window.addEventListener("beforeunload", (e) => {
    if (connected) { e.preventDefault(); e.returnValue = ""; }
  });
  window.addEventListener("pagehide", () => { wantClose = true; teardown(); });

  // ---- start ----------------------------------------------------------------------------

  if (error) {
    overlay("无法打开远程桌面", error, true);
    return;
  }
  // The ticket is spent once the tunnel opens; keep it out of the address bar
  // and the history.
  history.replaceState(null, "", "/rdp/");
  startSession(cfg.ticket);
})();
