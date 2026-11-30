'use strict';

(() => {
  const byID = (id) => document.getElementById(id);
  const ui = {
    version: byID('version'), refresh: byID('refresh-button'), refreshLabel: byID('refresh-label'),
    syncText: byID('sync-text'), syncDot: byID('sync-dot'), networkNotice: byID('network-notice'),
    persistenceNotice: byID('persistence-notice'), online: byID('online-count'), total: byID('total-count'),
    carriers: byID('carrier-count'), uptime: byID('uptime'), startedAt: byID('started-at'),
    network: byID('network'), virtualIP: byID('virtual-ip'), nodeSearch: byID('node-search'),
    nodeFilter: byID('node-filter'), nodeBody: byID('node-body'), nodeCount: byID('node-list-count'),
    nodeEmpty: byID('node-empty'), nodeEmptyTitle: byID('node-empty-title'), nodeEmptyCopy: byID('node-empty-copy'),
    nodeSummary: byID('node-summary'), eventFilter: byID('event-filter'), eventBody: byID('event-body'),
    eventCount: byID('event-list-count'), eventEmpty: byID('event-empty'), eventEmptyTitle: byID('event-empty-title'),
    eventEmptyCopy: byID('event-empty-copy'), eventSummary: byID('event-summary'),
  };
  const eventTypes = {
    joined: { label: '首次加入', className: 'event-joined' },
    rejoined: { label: '再次加入', className: 'event-rejoined' },
    rejected: { label: '加入被拒', className: 'event-rejected' },
    online: { label: '节点上线', className: 'event-online' },
    offline: { label: '节点离线', className: 'event-offline' },
  };
  let state = null;
  let fetching = false;
  let latestFetchedAt = null;
  let pollTimer = null;

  function text(value, fallback = '—') {
    if (typeof value !== 'string') return fallback;
    return value.trim() || fallback;
  }

  function count(value) {
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : 0;
  }

  function element(tag, className, value) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (value !== undefined) node.textContent = value;
    return node;
  }

  function date(value) {
    if (!value || typeof value !== 'string') return null;
    const parsed = new Date(value);
    return !Number.isNaN(parsed.getTime()) && parsed.getFullYear() >= 1970 ? parsed : null;
  }

  function dateText(value) {
    const parsed = date(value);
    return parsed ? parsed.toLocaleString('zh-CN', { hour12: false }) : '—';
  }

  function dateCell(value) {
    const cell = element('td', 'time-cell');
    const parsed = date(value);
    if (!parsed) {
      cell.textContent = '—';
      return cell;
    }
    cell.title = parsed.toLocaleString('zh-CN', { hour12: false });
    cell.append(element('span', 'date-main', parsed.toLocaleDateString('zh-CN', { month: '2-digit', day: '2-digit' })),
      element('span', 'date-secondary', parsed.toLocaleTimeString('zh-CN', { hour12: false })));
    return cell;
  }

  function duration(value) {
    const parsed = date(value);
    if (!parsed) return '—';
    const seconds = Math.max(0, Math.floor((Date.now() - parsed.getTime()) / 1000));
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor(seconds / 3600) % 24;
    const minutes = Math.floor(seconds / 60) % 60;
    if (days) return days + ' 天 ' + hours + ' 时';
    if (hours) return hours + ' 时 ' + minutes + ' 分';
    if (minutes) return minutes + ' 分 ' + seconds % 60 + ' 秒';
    return seconds + ' 秒';
  }

  function renderSummary() {
    const summary = state.summary;
    ui.online.textContent = count(summary.online).toLocaleString();
    ui.total.textContent = count(summary.total).toLocaleString();
    ui.carriers.textContent = count(summary.active_carriers).toLocaleString();
    ui.uptime.textContent = duration(summary.started_at);
    ui.startedAt.textContent = date(summary.started_at) ? '启动于 ' + dateText(summary.started_at) : 'B 端启动后累计时长';
    ui.network.textContent = text(summary.network);
    ui.virtualIP.textContent = text(summary.virtual_ip);
    ui.version.textContent = text(summary.version, 'Crow B');
    ui.version.title = text(summary.version, 'Crow B');
    const error = text(summary.persistence_error, '');
    ui.persistenceNotice.hidden = !error;
    ui.persistenceNotice.textContent = error ? '历史记录保存异常：' + error + '。当前连接状态仍可查看，请检查 B 端状态目录与日志。' : '';
  }

  function renderNodes() {
    const query = ui.nodeSearch.value.trim().toLocaleLowerCase();
    const status = ui.nodeFilter.value;
    const nodes = state.nodes.filter((node) => {
      if (status === 'online' && !node.online) return false;
      if (status === 'offline' && node.online) return false;
      return !query || [node.name, node.id, node.virtual_ip, node.remote_addr]
        .some((value) => typeof value === 'string' && value.toLocaleLowerCase().includes(query));
    }).sort((a, b) => Number(Boolean(b.online)) - Number(Boolean(a.online)) ||
      text(a.virtual_ip, '').localeCompare(text(b.virtual_ip, ''), undefined, { numeric: true }));
    const fragment = document.createDocumentFragment();
    for (const node of nodes) {
      const row = element('tr');
      const identity = element('td');
      const name = element('p', 'node-name', text(node.name, '未命名节点'));
      name.title = text(node.name, '未命名节点');
      const id = element('div', 'node-id', text(node.id));
      id.title = text(node.id);
      identity.append(name, id);
      const statusCell = element('td');
      const statusPill = element('span', node.online ? 'status-pill status-online' : 'status-pill status-offline');
      const dot = element('span', 'small-dot');
      dot.setAttribute('aria-hidden', 'true');
      statusPill.append(dot, document.createTextNode(node.online ? '在线' : '离线'));
      statusCell.append(statusPill);
      const address = element('td', 'mono', text(node.virtual_ip));
      const remoteCell = element('td');
      const remote = element('span', 'mono source-address', text(node.remote_addr));
      remote.title = text(node.remote_addr);
      remoteCell.append(remote);
      const carriers = element('td');
      const forward = count(node.forward_carriers);
      const reverse = count(node.reverse_carriers);
      carriers.append(element('span', 'carrier-main', String(forward + reverse)),
        element('span', 'carrier-detail', '正向 ' + forward + ' / 反向 ' + reverse));
      const connected = element('td', 'uptime-cell', node.online ? duration(node.connected_at) : '—');
      if (node.online && date(node.connected_at)) connected.title = '上线于 ' + dateText(node.connected_at);
      row.append(identity, statusCell, address, remoteCell, carriers, dateCell(node.first_seen), dateCell(node.last_seen), connected);
      fragment.append(row);
    }
    ui.nodeBody.replaceChildren(fragment);
    ui.nodeCount.textContent = String(state.nodes.length);
    ui.nodeEmpty.hidden = nodes.length !== 0;
    ui.nodeEmptyTitle.textContent = state.nodes.length ? '没有匹配的节点' : '还没有节点加入';
    ui.nodeEmptyCopy.textContent = state.nodes.length ? '试试其他关键词，或切换节点状态筛选。' : 'A 端成功加入 B 后，节点信息会显示在这里。';
    ui.nodeSummary.textContent = '显示 ' + nodes.length + ' / ' + state.nodes.length + ' 个节点';
  }

  function renderEvents() {
    const filter = ui.eventFilter.value;
    const events = state.events.filter((event) => filter === 'all' ||
      (filter === 'enrollment' ? ['joined', 'rejoined', 'rejected'].includes(event.type) : event.type === filter));
    const fragment = document.createDocumentFragment();
    for (const event of events) {
      const row = element('tr');
      const type = Object.prototype.hasOwnProperty.call(eventTypes, event.type) ? eventTypes[event.type] : { label: '状态记录', className: '' };
      const kindCell = element('td');
      const kind = element('span', 'event-kind ' + type.className);
      const dot = element('span', 'event-kind-dot');
      dot.setAttribute('aria-hidden', 'true');
      kind.append(dot, document.createTextNode(type.label));
      kindCell.append(kind);
      const identity = element('td');
      const ip = text(event.virtual_ip, '未分配地址');
      const node = element('span', 'event-node');
      const name = element('span', 'event-node-name', text(event.name, ip));
      const id = element('span', 'node-id', text(event.id));
      id.title = text(event.id);
      node.title = text(event.id);
      node.append(name, id);
      identity.append(node);
      const remoteCell = element('td');
      const remote = element('span', 'mono source-address', text(event.remote_addr));
      remote.title = text(event.remote_addr);
      remoteCell.append(remote);
      row.append(dateCell(event.time), kindCell, identity, remoteCell, element('td', 'event-message', text(event.message)));
      fragment.append(row);
    }
    ui.eventBody.replaceChildren(fragment);
    ui.eventCount.textContent = String(state.events.length);
    ui.eventEmpty.hidden = events.length !== 0;
    ui.eventEmptyTitle.textContent = state.events.length ? '没有此类日志' : '暂时没有加入记录';
    ui.eventEmptyCopy.textContent = state.events.length ? '切换日志类型查看其他记录。' : '节点加入及连接状态变化后，会在此留下记录。';
    ui.eventSummary.textContent = '显示 ' + events.length + ' / ' + state.events.length + ' 条近期记录';
  }

  function render() {
    if (!state) return;
    renderSummary();
    renderNodes();
    renderEvents();
  }

  function schedulePoll() {
    if (pollTimer !== null) window.clearTimeout(pollTimer);
    pollTimer = window.setTimeout(() => {
      pollTimer = null;
      if (!document.hidden) refresh();
      else schedulePoll();
    }, 5000);
  }

  async function refresh() {
    if (fetching) return;
    fetching = true;
    ui.refresh.disabled = true;
    ui.refresh.setAttribute('aria-busy', 'true');
    ui.refreshLabel.textContent = '刷新中';
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch('api/status', { cache: 'no-store', credentials: 'same-origin', signal: controller.signal, headers: { Accept: 'application/json' } });
      if (response.status === 401) throw new Error('登录认证已失效，请刷新页面重新登录。');
      if (!response.ok) throw new Error('服务返回 HTTP ' + response.status + '，请稍后重试。');
      const incoming = await response.json();
      if (!incoming || !incoming.summary || !Array.isArray(incoming.nodes) || !Array.isArray(incoming.events)) {
        throw new Error('面板返回的数据格式不完整，请检查 B 端服务。');
      }
      state = { summary: incoming.summary, nodes: incoming.nodes.filter((node) => node && typeof node === 'object'), events: incoming.events.filter((event) => event && typeof event === 'object') };
      latestFetchedAt = new Date();
      ui.networkNotice.hidden = true;
      ui.networkNotice.textContent = '';
      ui.syncDot.className = 'sync-dot ready';
      ui.syncText.textContent = '已同步 · ' + latestFetchedAt.toLocaleTimeString('zh-CN', { hour12: false });
      render();
    } catch (error) {
      const detail = error && error.name === 'AbortError' ? '读取状态超时，请检查 B 端连接。' : (error instanceof Error ? error.message : '暂时无法读取 B 端状态。');
      ui.networkNotice.textContent = detail + (state ? ' 页面保留上次读取的数据，将自动重试。' : ' 将自动重试，也可点击立即刷新。');
      ui.networkNotice.hidden = false;
      ui.syncDot.className = 'sync-dot failed';
      ui.syncText.textContent = latestFetchedAt ? '同步失败 · 上次 ' + latestFetchedAt.toLocaleTimeString('zh-CN', { hour12: false }) : '暂未同步';
      if (!state) {
        ui.nodeEmptyTitle.textContent = '暂时无法读取节点';
        ui.nodeEmptyCopy.textContent = '连接恢复后会自动重新载入。';
        ui.eventEmptyTitle.textContent = '暂时无法读取日志';
        ui.eventEmptyCopy.textContent = '连接恢复后会自动重新载入。';
        ui.nodeSummary.textContent = '等待与 B 端建立连接';
        ui.eventSummary.textContent = '等待与 B 端建立连接';
      }
    } finally {
      window.clearTimeout(timeout);
      fetching = false;
      ui.refresh.disabled = false;
      ui.refresh.setAttribute('aria-busy', 'false');
      ui.refreshLabel.textContent = '立即刷新';
      schedulePoll();
    }
  }

  ui.refresh.addEventListener('click', refresh);
  ui.nodeSearch.addEventListener('input', () => { if (state) renderNodes(); });
  ui.nodeFilter.addEventListener('change', () => { if (state) renderNodes(); });
  ui.eventFilter.addEventListener('change', () => { if (state) renderEvents(); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.setInterval(() => {
    if (state && !document.hidden) ui.uptime.textContent = duration(state.summary.started_at);
  }, 1000);
  refresh();
})();
