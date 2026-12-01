'use strict';

(() => {
  const byID = (id) => document.getElementById(id);
  const ui = {
    dialog: byID('shell-editor'), node: byID('shell-node'), terminal: byID('shell-terminal'),
    status: byID('shell-status'), statusText: byID('shell-status-text'), size: byID('shell-size'),
    close: byID('shell-close'), reconnect: byID('shell-reconnect'), message: byID('shell-message'),
    focus: byID('shell-focus'), copy: byID('shell-copy'), keyboard: document.querySelectorAll('[data-shell-key]'),
  };
  const shortcuts = { interrupt: '\x03', tab: '\t', escape: '\x1b', eof: '\x04', left: '\x1b[D', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C' };
  let active = null;
  let previousFocus = null;

  function label(value, fallback = '') {
    return typeof value === 'string' && value.trim() ? value.trim().replace(/\s+/g, ' ') : fallback;
  }

  function isCurrent(session) {
    return active === session && !session.disposed;
  }

  function status(value, message) {
    ui.status.dataset.state = value;
    ui.statusText.textContent = message;
  }

  function showMessage(message) {
    ui.message.textContent = message;
    ui.message.hidden = !message;
  }

  function keyboardEnabled(enabled) {
    for (const button of ui.keyboard) button.disabled = !enabled;
  }

  function clearTimers(session) {
    window.clearTimeout(session.connectTimer);
    window.clearTimeout(session.drainTimer);
    window.cancelAnimationFrame(session.fitFrame);
  }

  function finish(session, kind, message) {
    if (!isCurrent(session) || session.ended) return;
    session.ended = true;
    session.ready = false;
    session.queue.length = 0;
    session.queued = 0;
    clearTimers(session);
    session.abort.abort();
    if (session.ws && session.ws.readyState < WebSocket.CLOSING) session.ws.close(1000, 'Shell ended');
    session.term.options.disableStdin = true;
    session.term.options.cursorBlink = false;
    keyboardEnabled(false);
    status(kind, kind === 'error' ? '连接失败' : '会话已结束');
    showMessage(message);
    ui.reconnect.hidden = false;
  }

  function dispose() {
    const session = active;
    if (!session) return;
    active = null;
    session.disposed = true;
    clearTimers(session);
    session.abort.abort();
    session.observer?.disconnect();
    for (const listener of session.listeners) listener.dispose();
    if (session.ws && session.ws.readyState < WebSocket.CLOSING) session.ws.close(1000, 'Shell closed');
    session.term?.dispose();
    ui.terminal.replaceChildren();
    session.queue.length = 0;
  }

  function close() {
    dispose();
    if (ui.dialog.open) ui.dialog.close();
    document.documentElement.classList.remove('shell-is-open');
    if (previousFocus?.isConnected) previousFocus.focus();
    previousFocus = null;
  }

  function sendJSON(session, value) {
    if (!isCurrent(session) || !session.ws || session.ws.readyState !== WebSocket.OPEN) return false;
    try {
      session.ws.send(JSON.stringify(value));
      return true;
    } catch {
      finish(session, 'error', '发送失败，连接已关闭。请检查网络后重新连接。');
      return false;
    }
  }

  function drain(session) {
    if (!isCurrent(session) || !session.ready || session.ended) return;
    while (session.queue.length && session.ws.bufferedAmount < 65536) {
      const data = session.queue.shift();
      session.queued -= data.length;
      if (!sendJSON(session, { type: 'input', data })) return;
    }
    if (session.queue.length) session.drainTimer = window.setTimeout(() => drain(session), 25);
  }

  function input(session, data) {
    if (!isCurrent(session) || !session.ready || session.ended || !data) return;
    if (data.length > 65536) {
      showMessage('本次粘贴内容过长，未发送。请分段粘贴，每次不超过 65,536 个字符。');
      return;
    }
    if (session.queued + data.length > 131072) {
      finish(session, 'error', '网络发送持续阻塞，会话已关闭。请检查网络后重新连接。');
      return;
    }
    // Keep complete Unicode characters together and each JSON frame below 64 KiB.
    let chunk = '';
    for (const character of data) {
      chunk += character;
      if (chunk.length >= 4096) { session.queue.push(chunk); chunk = ''; }
    }
    if (chunk) session.queue.push(chunk);
    session.queued += data.length;
    window.clearTimeout(session.drainTimer);
    drain(session);
  }

  function fit(session) {
    if (!isCurrent(session) || !ui.dialog.open) return;
    ui.dialog.style.setProperty('--shell-viewport-height', Math.round(window.visualViewport?.height || window.innerHeight) + 'px');
    window.cancelAnimationFrame(session.fitFrame);
    session.fitFrame = window.requestAnimationFrame(() => {
      if (!isCurrent(session) || !ui.dialog.open || ui.terminal.clientWidth < 40 || ui.terminal.clientHeight < 30) return;
      try { session.fit.fit(); } catch { return; }
      const cols = Math.max(2, Math.min(500, session.term.cols));
      const rows = Math.max(1, Math.min(300, session.term.rows));
      if (cols !== session.term.cols || rows !== session.term.rows) session.term.resize(cols, rows);
      ui.size.textContent = session.term.cols + ' × ' + session.term.rows;
      if (session.ready) sendJSON(session, { type: 'resize', cols: session.term.cols, rows: session.term.rows });
    });
  }

  function handleMessage(session, event) {
    if (!isCurrent(session) || session.ended) return;
    if (event.data instanceof ArrayBuffer) {
      const bytes = new Uint8Array(event.data);
      session.pendingOutput += bytes.length;
      if (session.pendingOutput > 4194304) {
        finish(session, 'error', '终端输出过快，会话已关闭。请减少命令输出后重新连接。');
        return;
      }
      // xterm decodes UTF-8 incrementally, including characters split across frames.
      session.term.write(bytes, () => { session.pendingOutput -= bytes.length; });
      return;
    }
    let message;
    try { message = JSON.parse(event.data); } catch {
      finish(session, 'error', '收到无法识别的终端消息，请刷新面板后重试。');
      return;
    }
    if (message?.type === 'ready') {
      if (session.ready) return;
      window.clearTimeout(session.connectTimer);
      session.ready = true;
      session.term.options.disableStdin = false;
      keyboardEnabled(true);
      status('running', '已连接');
      showMessage('');
      fit(session);
      session.term.focus();
    } else if (message?.type === 'exit') {
      const code = Number.isInteger(message.code) ? message.code : null;
      finish(session, 'disconnected', code === null || code === 0 ? '远程 Shell 已退出。重新连接会创建新的会话。' : '远程 Shell 已退出，状态码 ' + code + '。');
    } else if (message?.type === 'error') {
      finish(session, 'error', label(message.message, '终端连接失败，请稍后重试。').slice(0, 500));
    } else {
      finish(session, 'error', '终端协议不匹配，请刷新面板后重试。');
    }
  }

  async function connect(session) {
    session.connectTimer = window.setTimeout(() => finish(session, 'error', '连接超时。请确认 A 在线、B 的代理支持 WebSocket，然后重试。'), 20000);
    try {
      const endpoint = new URL('api/nodes/' + encodeURIComponent(session.node.id) + '/shell', window.location.href);
      const response = await fetch(endpoint, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: session.abort.signal,
        headers: { 'Content-Type': 'application/json', 'X-Crow-Request': '1', Accept: 'application/json' }, body: '{}',
      });
      if (!isCurrent(session) || session.ended) return;
      if (response.status === 401) throw new Error('登录认证已失效，请刷新面板重新登录。');
      if (!response.ok) throw new Error((await response.text()).trim().slice(0, 500) || '无法创建终端会话：HTTP ' + response.status);
      const ticket = await response.json();
      if (!isCurrent(session) || session.ended) return;
      if (typeof ticket.token !== 'string' || !ticket.token || ticket.token.length > 512) throw new Error('终端凭证格式不正确，请刷新面板后重试。');
      endpoint.protocol = endpoint.protocol === 'https:' ? 'wss:' : 'ws:';
      const socket = new WebSocket(endpoint, 'crow-shell-v1');
      session.ws = socket;
      socket.binaryType = 'arraybuffer';
      socket.addEventListener('open', () => {
        if (!isCurrent(session) || session.ended) { socket.close(1000, 'Shell closed'); return; }
        sendJSON(session, { type: 'open', token: ticket.token, cols: session.term.cols, rows: session.term.rows });
        ticket.token = '';
      });
      socket.addEventListener('message', (event) => handleMessage(session, event));
      socket.addEventListener('error', () => finish(session, 'error', 'WebSocket 连接失败，请检查网络和 B 的反向代理设置。'));
      socket.addEventListener('close', (event) => {
        if (!isCurrent(session) || session.ended) return;
        finish(session, event.wasClean ? 'disconnected' : 'error', '终端连接已断开，当前会话已结束。重新连接会创建新的会话。');
      });
    } catch (error) {
      if (!isCurrent(session) || session.ended) return;
      finish(session, 'error', error instanceof Error && error.name !== 'AbortError' ? error.message : '终端连接已取消。');
    }
  }

  function open(node) {
    if (!node || typeof node.id !== 'string') return;
    if (!ui.dialog.open) previousFocus = document.activeElement;
    dispose();
    const identity = [label(node.note, label(node.name, node.id)), label(node.virtual_ip)].filter(Boolean).join(' · ');
    ui.node.textContent = identity;
    ui.node.title = identity + ' · ' + node.id;
    const user = label(node.shell_user, label(node.ssh_user));
    ui.copy.textContent = '以 A 的 Crow 运行用户' + (user ? ' ' + user : '') + ' 执行。关闭终端会结束会话。';
    ui.reconnect.hidden = true;
    ui.size.textContent = '';
    keyboardEnabled(false);
    status('connecting', '正在连接');
    showMessage('');
    document.documentElement.classList.add('shell-is-open');
    ui.dialog.style.setProperty('--shell-viewport-height', Math.round(window.visualViewport?.height || window.innerHeight) + 'px');
    if (!ui.dialog.open) ui.dialog.showModal();
    if (typeof window.Terminal !== 'function' || typeof window.FitAddon?.FitAddon !== 'function') {
      status('error', '终端资源未加载');
      showMessage('终端组件加载失败，请刷新面板后重试。');
      return;
    }
    const term = new window.Terminal({
      // Proportional fallbacks make xterm reserve oversized cells for ASCII.
      fontFamily: 'ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
      fontSize: window.matchMedia('(max-width: 600px)').matches ? 13 : 14, lineHeight: 1.2,
      cursorBlink: true, cursorStyle: 'bar', scrollback: 3000, screenReaderMode: true,
      disableStdin: true, allowTransparency: false, logLevel: 'off',
      linkHandler: { activate() {} },
      theme: { background: '#15201f', foreground: '#d9e5df', cursor: '#8ce0bc', selectionBackground: '#415d5366', black: '#15201f', red: '#ef8b7d', green: '#8bcca3', yellow: '#dbca8a', blue: '#90b9dd', magenta: '#c1a5d6', cyan: '#88c8ca', white: '#d9e5df', brightBlack: '#7f9790', brightRed: '#ffb1a3', brightGreen: '#b3e4c4', brightYellow: '#f3dfa5', brightBlue: '#b1cfee', brightMagenta: '#dbc3eb', brightCyan: '#b0e2e2', brightWhite: '#f1f6f3' },
    });
    const fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    const session = { node: { ...node }, term, fit: fitAddon, abort: new AbortController(), ready: false, ended: false, disposed: false, queue: [], queued: 0, pendingOutput: 0, listeners: [] };
    active = session;
    term.open(ui.terminal);
    session.listeners.push(term.onData((data) => input(session, data)));
    // Legacy non-UTF-8 mouse reports use raw bytes, separate from JSON messages.
    session.listeners.push(term.onBinary((data) => {
      if (!isCurrent(session) || !session.ready || session.ended) return;
      if (session.ws.bufferedAmount > 131072) { finish(session, 'error', '网络发送阻塞，请重新连接。'); return; }
      session.ws.send(Uint8Array.from(data, (character) => character.charCodeAt(0) & 255));
    }));
    if (typeof ResizeObserver === 'function') {
      session.observer = new ResizeObserver(() => fit(session));
      session.observer.observe(ui.terminal);
    }
    fit(session);
    term.focus();
    // Measure after the dialog becomes visible before sending the initial PTY size.
    window.requestAnimationFrame(() => {
      if (!isCurrent(session)) return;
      try { fitAddon.fit(); } catch { /* The resize observer will retry after layout. */ }
      connect(session);
    });
  }

  for (const button of ui.keyboard) {
    button.addEventListener('pointerdown', (event) => event.preventDefault());
    button.addEventListener('click', () => {
      const session = active;
      if (session) { input(session, shortcuts[button.dataset.shellKey]); session.term.focus(); }
    });
  }
  ui.close.addEventListener('click', close);
  ui.focus.addEventListener('click', () => active?.term.focus());
  ui.reconnect.addEventListener('click', () => { if (active) open(active.node); });
  ui.dialog.addEventListener('cancel', (event) => {
    // Escape belongs to shells, editors and full-screen terminal applications.
    if (active?.term.element?.contains(document.activeElement)) event.preventDefault();
    else { event.preventDefault(); close(); }
  });
  ui.dialog.addEventListener('close', () => { dispose(); document.documentElement.classList.remove('shell-is-open'); });
  window.addEventListener('resize', () => { if (active) fit(active); });
  window.visualViewport?.addEventListener('resize', () => { if (active) fit(active); });
  window.addEventListener('pagehide', close);
  window.CrowShell = Object.freeze({ open });
})();
