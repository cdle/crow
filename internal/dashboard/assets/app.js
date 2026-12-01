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
    sshEditor: byID('ssh-editor'), sshForm: byID('ssh-form'), sshNode: byID('ssh-editor-node'),
    sshEnabled: byID('ssh-enabled'), sshPort: byID('ssh-port'), sshKeys: byID('ssh-keys'),
    sshRuntime: byID('ssh-runtime'), sshDelivery: byID('ssh-delivery'), sshResult: byID('ssh-result'), sshSave: byID('ssh-save'),
    sshClose: byID('ssh-close'), sshCancel: byID('ssh-cancel'),
    upgradeEditor: byID('upgrade-editor'), upgradeForm: byID('upgrade-form'), upgradeNode: byID('upgrade-node'),
    upgradeRuntime: byID('upgrade-runtime'), upgradeVersion: byID('upgrade-version'), upgradeDelivery: byID('upgrade-delivery'),
    upgradeResult: byID('upgrade-result'), upgradeSave: byID('upgrade-save'), upgradeClose: byID('upgrade-close'), upgradeCancel: byID('upgrade-cancel'),
    noteEditor: byID('note-editor'), noteForm: byID('note-form'), noteNode: byID('note-node'), noteText: byID('note-text'),
    noteCount: byID('note-count'), noteResult: byID('note-result'), noteSave: byID('note-save'), noteClose: byID('note-close'), noteCancel: byID('note-cancel'),
    deleteEditor: byID('delete-editor'), deleteForm: byID('delete-form'), deleteNode: byID('delete-node'), deleteNote: byID('delete-note'),
    deleteAvailability: byID('delete-availability'), deleteResult: byID('delete-result'), deleteConfirm: byID('delete-confirm'), deleteClose: byID('delete-close'), deleteCancel: byID('delete-cancel'),
  };
  const eventTypes = {
    joined: { label: '首次加入', className: 'event-joined' },
    rejoined: { label: '再次加入', className: 'event-rejoined' },
    rejected: { label: '加入被拒', className: 'event-rejected' },
    online: { label: '节点上线', className: 'event-online' },
    offline: { label: '节点离线', className: 'event-offline' },
    ssh_updated: { label: 'SSH 设置', className: 'event-rejoined' },
    ssh_applied: { label: 'SSH 已应用', className: 'event-online' },
    ssh_error: { label: 'SSH 应用失败', className: 'event-rejected' },
    upgrade_queued: { label: '升级排队', className: 'event-rejoined' },
    upgrade_applied: { label: '升级完成', className: 'event-online' },
    upgrade_error: { label: '升级失败', className: 'event-rejected' },
  };
  let state = null;
  let fetching = false;
  let latestFetchedAt = null;
  let pollTimer = null;
  let editingNodeID = null;
  let editingRevision = 0;
  let savingSSH = false;
  let upgradingNodeID = null;
  let schedulingUpgrade = false;
  let notingNodeID = null;
  let savingNote = false;
  let deletingNodeID = null;
  let deletingNode = false;
  // A status read started before a successful write must not restore stale data.
  let mutationEpoch = 0;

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
      return !query || [node.name, node.note, node.id, node.virtual_ip, node.remote_addr]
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
      const noteCell = element('td', 'note-cell');
      const note = element('p', 'node-note', text(node.note, '暂无备注'));
      note.title = text(node.note, '暂无备注');
      if (!text(node.note, '')) note.classList.add('is-empty');
      const actions = element('div', 'node-actions');
      const noteButton = element('button', 'node-action-button', text(node.note, '') ? '编辑备注' : '添加备注');
      noteButton.type = 'button';
      noteButton.setAttribute('aria-label', '编辑节点 ' + text(node.virtual_ip, text(node.id)) + ' 的备注');
      noteButton.addEventListener('click', () => openNote(node.id));
      const deleteButton = element('button', 'node-action-button node-delete-button', '删除');
      deleteButton.type = 'button';
      const blocked = deletionBlock(node);
      deleteButton.disabled = Boolean(blocked);
      deleteButton.title = blocked || '删除此节点的面板记录';
      deleteButton.setAttribute('aria-label', '删除节点 ' + text(node.virtual_ip, text(node.id)) + (blocked ? '：' + blocked : ''));
      deleteButton.addEventListener('click', () => openDelete(node.id));
      actions.append(deleteButton);
      identity.append(name, id, actions);
      noteCell.append(note, noteButton);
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
      row.append(identity, noteCell, statusCell, address, remoteCell, carriers, dateCell(node.first_seen), dateCell(node.last_seen), connected);
      const sshCell = element('td', 'ssh-cell');
      const shellButton = element('button', 'shell-open-button', '打开 Shell');
      shellButton.type = 'button';
      const shellUnavailable = !node.online || !count(node.reverse_carriers) ? '等待节点反向连接上线' : !node.shell_supported ? '此 A 尚未支持 Web Shell，请先升级' : '';
      shellButton.disabled = Boolean(shellUnavailable);
      shellButton.title = shellUnavailable || '在浏览器中打开此节点的交互终端';
      shellButton.setAttribute('aria-label', '打开节点 ' + text(node.virtual_ip, text(node.id)) + ' 的 Shell' + (shellUnavailable ? '：' + shellUnavailable : ''));
      shellButton.addEventListener('click', () => window.CrowShell.open(node));
      sshCell.append(shellButton);
      const policy = node.ssh || {};
      const sshButton = element('button', 'ssh-edit-button', policy.enabled ? '已开启 · :' + count(policy.port) : 'SSH 设置');
      sshButton.type = 'button';
      sshButton.setAttribute('aria-label', '设置节点 ' + text(node.virtual_ip, text(node.id)) + ' 的 SSH');
      sshButton.addEventListener('click', () => openSSH(node.id));
      sshCell.append(sshButton, element('span', 'carrier-detail', deliveryText(node)));
      row.append(sshCell);
      const upgradeCell = element('td', 'upgrade-cell');
      const buildVersion = element('span', 'carrier-main mono', text(node.build_version, '等待版本报告'));
      buildVersion.title = text(node.build_version, '等待版本报告');
      const upgradeButton = element('button', 'ssh-edit-button', '升级');
      upgradeButton.type = 'button';
      upgradeButton.setAttribute('aria-label', '升级节点 ' + text(node.virtual_ip, text(node.id)));
      upgradeButton.disabled = !node.upgrade_supported;
      upgradeButton.title = node.upgrade_supported ? '选择版本并提交节点升级' : '等待 A 报告升级支持；旧版 A 需要先手动更新';
      upgradeButton.addEventListener('click', () => openUpgrade(node.id));
      const platform = node.goos && node.goarch ? text(node.goos) + '/' + text(node.goarch) : '等待平台报告';
      const progress = element('span', 'carrier-detail upgrade-progress', upgradeStatusText(node));
      if (node.upgrade && node.upgrade.error) {
        progress.append(document.createTextNode('：' + text(node.upgrade.error)));
        progress.title = text(node.upgrade.error);
      }
      upgradeCell.append(buildVersion, element('span', 'carrier-detail mono', platform), progress, upgradeButton);
      row.append(upgradeCell);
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
    const notes = new Map(state.nodes.map((node) => [node.id, node.note]));
    const events = state.events.filter((event) => filter === 'all' ||
      (filter === 'enrollment' ? ['joined', 'rejoined', 'rejected'].includes(event.type) : filter === 'ssh' ? ['ssh_updated', 'ssh_applied', 'ssh_error'].includes(event.type) : filter === 'upgrade' ? ['upgrade_queued', 'upgrade_applied', 'upgrade_error'].includes(event.type) : event.type === filter));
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
      const noteCell = element('td', 'note-cell');
      const note = element('p', 'node-note', text(notes.get(event.id), '—'));
      note.title = text(notes.get(event.id), '—');
      noteCell.append(note);
      const remoteCell = element('td');
      const remote = element('span', 'mono source-address', text(event.remote_addr));
      remote.title = text(event.remote_addr);
      remoteCell.append(remote);
      row.append(dateCell(event.time), kindCell, identity, noteCell, remoteCell, element('td', 'event-message', text(event.message)));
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
    renderSSHDelivery();
    renderUpgradeDelivery();
    renderNoteAvailability();
    renderDeleteAvailability();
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
    const requestEpoch = mutationEpoch;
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
      if (requestEpoch !== mutationEpoch) return;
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


  function deliveryText(node) {
    const labels = { pending: '等待应用', applied: '已应用', error: '应用失败', unsupported: '需更新 A', offline: '节点离线' };
    return labels[node.ssh_status] || (node.online ? '等待控制连接' : '节点离线');
  }

  function renderSSHDelivery() {
    if (!editingNodeID || !state) return;
    const node = state.nodes.find((item) => item.id === editingNodeID);
    if (!node) return;
    const policy = node.ssh || {};
    const revision = count(policy.revision);
    ui.sshRuntime.textContent = '运行账号：' + text(node.ssh_user, '等待节点报告') + '\n主机密钥：' + text(node.ssh_host_key_fingerprint, '首次启用后生成');
    ui.sshDelivery.textContent = 'B 已保存版本 ' + revision + ' · ' + deliveryText(node) + (node.ssh_error ? '：' + text(node.ssh_error) : '') +
      (revision !== editingRevision ? '。设置已在其他位置更新；当前输入保留，重新打开可载入新设置。' : '');
  }

  function openSSH(id) {
    if (savingSSH || !state) return;
    const node = state.nodes.find((item) => item.id === id);
    if (!node) return;
    const policy = node.ssh || {};
    editingNodeID = id;
    editingRevision = count(policy.revision);
    ui.sshNode.textContent = text(node.virtual_ip) + ' · ' + text(node.name, text(node.id));
    ui.sshEnabled.checked = Boolean(policy.enabled);
    ui.sshPort.value = String(count(policy.port) || 22);
    ui.sshKeys.value = Array.isArray(policy.authorized_keys) ? policy.authorized_keys.join('\n') : '';
    ui.sshResult.textContent = '';
    ui.sshResult.className = 'ssh-result';
    renderSSHDelivery();
    ui.sshEditor.showModal();
    ui.sshEnabled.focus();
  }

  function closeSSH() {
    if (savingSSH) return;
    ui.sshEditor.close();
    editingNodeID = null;
  }

  async function saveSSH(event) {
    event.preventDefault();
    if (savingSSH || !editingNodeID || !ui.sshForm.reportValidity()) return;
    const port = Number(ui.sshPort.value);
    const keys = ui.sshKeys.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || keys.length > 64 || (ui.sshEnabled.checked && !keys.length)) {
      ui.sshResult.textContent = '请输入 1–65535 的端口；最多允许 64 把公钥，开启时至少需要一把。';
      ui.sshResult.className = 'ssh-result is-error';
      return;
    }
    savingSSH = true;
    ui.sshSave.disabled = true;
    ui.sshClose.disabled = true;
    ui.sshCancel.disabled = true;
    ui.sshResult.textContent = '正在保存并下发…';
    ui.sshResult.className = 'ssh-result';
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch('api/nodes/' + encodeURIComponent(editingNodeID) + '/ssh', {
        method: 'PUT', cache: 'no-store', credentials: 'same-origin', signal: controller.signal,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Crow-Request': '1' },
        body: JSON.stringify({ enabled: ui.sshEnabled.checked, port, authorized_keys: keys }),
      });
      if (!response.ok) throw new Error((await response.text()).trim() || '保存失败：HTTP ' + response.status);
      const saved = await response.json();
      editingRevision = count(saved.revision);
      const node = state && state.nodes.find((item) => item.id === editingNodeID);
      if (node) { node.ssh = saved; node.ssh_status = 'pending'; node.ssh_error = ''; }
      ui.sshResult.textContent = '已保存到 B，正在等待 A 确认。节点离线时将在重新连接后应用。';
      render();
      await refresh();
    } catch (error) {
      ui.sshResult.textContent = error && error.name === 'AbortError' ? '请求超时；B 可能已保存，请刷新确认后再试。输入已保留。' : (error instanceof Error ? error.message : '保存失败，输入已保留。');
      ui.sshResult.className = 'ssh-result is-error';
    } finally {
      window.clearTimeout(timeout);
      savingSSH = false;
      ui.sshSave.disabled = false;
      ui.sshClose.disabled = false;
      ui.sshCancel.disabled = false;
    }
  }


  function upgradeStatusText(node) {
    const labels = { idle: '暂无升级任务', resolving: '解析版本中', pending: '等待节点下载', downloading: '下载中', prepared: '已就绪', restarting: '重启中', starting: '正在启动', applied: '已完成', error: '升级失败', failed: '升级失败', rolled_back: '已回退' };
    const status = node.upgrade && node.upgrade.status;
    return labels[status] || (status ? text(status) : '暂无升级任务');
  }

  function upgradeInProgress(node) {
    return node.upgrade && ['resolving', 'pending', 'downloading', 'prepared', 'restarting', 'starting'].includes(node.upgrade.status);
  }

  function renderUpgradeDelivery() {
    if (!upgradingNodeID || !state) return;
    const node = state.nodes.find((item) => item.id === upgradingNodeID);
    if (!node) return;
    const upgrade = node.upgrade || {};
    ui.upgradeRuntime.textContent = '当前版本：' + text(node.build_version, '等待节点报告') + '\n运行平台：' + (node.goos && node.goarch ? text(node.goos) + '/' + text(node.goarch) : '等待节点报告');
    ui.upgradeDelivery.textContent = '任务状态：' + upgradeStatusText(node) + (upgrade.version ? ' · 目标 ' + text(upgrade.version) : '') +
      (upgrade.error ? '：' + text(upgrade.error) : '') +
      (date(upgrade.requested_at) ? ' · 提交于 ' + dateText(upgrade.requested_at) : '') +
      (date(upgrade.completed_at) ? ' · 结束于 ' + dateText(upgrade.completed_at) : '') +
      (!node.upgrade_supported ? '。等待 A 报告升级支持。' : !node.online ? '。节点离线，已排队任务将在重新连接后下发。' : '');
    ui.upgradeSave.disabled = schedulingUpgrade || !node.upgrade_supported || Boolean(upgradeInProgress(node));
    ui.upgradeSave.textContent = upgradeInProgress(node) ? '升级任务执行中' : '提交升级';
  }

  function openUpgrade(id) {
    if (schedulingUpgrade || !state) return;
    const node = state.nodes.find((item) => item.id === id);
    if (!node || !node.upgrade_supported) return;
    upgradingNodeID = id;
    ui.upgradeNode.textContent = text(node.virtual_ip) + ' · ' + text(node.name, text(node.id));
    ui.upgradeVersion.value = '';
    ui.upgradeResult.textContent = '';
    ui.upgradeResult.className = 'ssh-result';
    renderUpgradeDelivery();
    ui.upgradeEditor.showModal();
    ui.upgradeVersion.focus();
  }

  function closeUpgrade() {
    if (schedulingUpgrade) return;
    ui.upgradeEditor.close();
    upgradingNodeID = null;
  }

  async function scheduleUpgrade(event) {
    event.preventDefault();
    if (schedulingUpgrade || !upgradingNodeID || !ui.upgradeForm.reportValidity()) return;
    const node = state && state.nodes.find((item) => item.id === upgradingNodeID);
    if (!node || !node.upgrade_supported || upgradeInProgress(node)) return;
    const version = ui.upgradeVersion.value.trim();
    if (version && (version.length > 128 || !/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version))) {
      ui.upgradeResult.textContent = '请输入有效版本标签，例如 v0.2.0 或 v0.2.0-rc.1；留空使用最新正式版本。';
      ui.upgradeResult.className = 'ssh-result is-error';
      return;
    }
    schedulingUpgrade = true;
    ui.upgradeSave.disabled = true;
    ui.upgradeClose.disabled = true;
    ui.upgradeCancel.disabled = true;
    ui.upgradeResult.className = 'ssh-result';
    ui.upgradeResult.textContent = '正在提交升级任务…';
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch('api/nodes/' + encodeURIComponent(upgradingNodeID) + '/upgrade', {
        method: 'POST', cache: 'no-store', credentials: 'same-origin', signal: controller.signal,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Crow-Request': '1' },
        body: JSON.stringify({ version }),
      });
      if (!response.ok) throw new Error((await response.text()).trim() || '提交失败：HTTP ' + response.status);
      ui.upgradeResult.textContent = 'B 已接收升级任务，进度将自动刷新。';
      await refresh();
    } catch (error) {
      ui.upgradeResult.textContent = error && error.name === 'AbortError' ? '提交超时；任务可能已接收，请刷新状态后再试。' : (error instanceof Error ? error.message : '升级任务提交失败。');
      ui.upgradeResult.className = 'ssh-result is-error';
    } finally {
      window.clearTimeout(timeout);
      schedulingUpgrade = false;
      renderUpgradeDelivery();
      ui.upgradeClose.disabled = false;
      ui.upgradeCancel.disabled = false;
    }
  }

  function renderNoteAvailability() {
    if (!notingNodeID || !state) return;
    const exists = state.nodes.some((node) => node.id === notingNodeID);
    ui.noteSave.disabled = savingNote || !exists;
    if (!exists && !savingNote) {
      ui.noteResult.className = 'ssh-result is-error';
      ui.noteResult.textContent = '此节点已从面板移除，当前输入已保留。';
    }
  }

  function renderNoteCount() {
    const value = ui.noteText.value.trim();
    const length = Array.from(value).length;
    ui.noteCount.textContent = length + ' / 512 个字符';
    ui.noteCount.className = length > 512 ? 'ssh-delivery note-count-error' : 'ssh-delivery';
  }

  function openNote(id) {
    if (savingNote || !state) return;
    const node = state.nodes.find((item) => item.id === id);
    if (!node) return;
    notingNodeID = id;
    ui.noteNode.textContent = text(node.virtual_ip) + ' · ' + text(node.name, text(node.id));
    ui.noteText.value = typeof node.note === 'string' ? node.note : '';
    ui.noteResult.textContent = '';
    ui.noteResult.className = 'ssh-result';
    renderNoteCount();
    renderNoteAvailability();
    ui.noteEditor.showModal();
    ui.noteText.focus();
  }

  function closeNote() {
    if (savingNote) return;
    ui.noteEditor.close();
    notingNodeID = null;
  }

  async function saveNote(event) {
    event.preventDefault();
    if (savingNote || !notingNodeID || !ui.noteForm.reportValidity()) return;
    const id = notingNodeID;
    const note = ui.noteText.value.trim();
    if (Array.from(note).length > 512 || new TextEncoder().encode(note).length > 2048) {
      ui.noteResult.textContent = '备注最多 512 个字符，请缩短后再保存。';
      ui.noteResult.className = 'ssh-result is-error';
      return;
    }
    if (!state || !state.nodes.some((node) => node.id === id)) { renderNoteAvailability(); return; }
    savingNote = true;
    ui.noteSave.disabled = true;
    ui.noteClose.disabled = true;
    ui.noteCancel.disabled = true;
    ui.noteText.disabled = true;
    ui.noteResult.textContent = '正在保存备注…';
    ui.noteResult.className = 'ssh-result';
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch('api/nodes/' + encodeURIComponent(id) + '/note', {
        method: 'PUT', cache: 'no-store', credentials: 'same-origin', signal: controller.signal,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Crow-Request': '1' },
        body: JSON.stringify({ note }),
      });
      if (!response.ok) throw new Error((await response.text()).trim() || '备注保存失败：HTTP ' + response.status);
      const saved = await response.json();
      if (!saved || typeof saved.note !== 'string') throw new Error('B 返回的备注格式不完整，请刷新确认。');
      mutationEpoch += 1;
      const node = state && state.nodes.find((item) => item.id === id);
      if (node) node.note = saved.note;
      ui.noteEditor.close();
      notingNodeID = null;
      render();
      await refresh();
    } catch (error) {
      ui.noteResult.textContent = error && error.name === 'AbortError' ? '保存超时；B 可能已保存，请刷新确认。当前输入已保留。' : (error instanceof Error ? error.message : '备注保存失败，输入已保留。');
      ui.noteResult.className = 'ssh-result is-error';
    } finally {
      window.clearTimeout(timeout);
      savingNote = false;
      ui.noteSave.disabled = false;
      ui.noteClose.disabled = false;
      ui.noteCancel.disabled = false;
      ui.noteText.disabled = false;
      renderNoteAvailability();
    }
  }

  function deletionBlock(node) {
    if (node.online || count(node.forward_carriers) + count(node.reverse_carriers) > 0) return '请先停止 A，等待节点离线后再删除。';
    if (upgradeInProgress(node)) return '节点有尚未结束的升级任务，请等待任务结束后再删除。';
    return '';
  }

  function renderDeleteAvailability() {
    if (!deletingNodeID || !state) return;
    const node = state.nodes.find((item) => item.id === deletingNodeID);
    const blocked = node ? deletionBlock(node) : '此节点已从面板移除。';
    ui.deleteConfirm.disabled = deletingNode || Boolean(blocked);
    ui.deleteAvailability.textContent = blocked || '节点当前离线。确认删除后，B 重启也不会恢复此记录。';
  }

  function openDelete(id) {
    if (deletingNode || !state) return;
    const node = state.nodes.find((item) => item.id === id);
    if (!node || deletionBlock(node)) return;
    deletingNodeID = id;
    ui.deleteNode.textContent = text(node.virtual_ip) + ' · ' + text(node.name, '未命名节点') + '\n' + text(node.id);
    ui.deleteNote.textContent = text(node.note, '');
    ui.deleteNote.hidden = !text(node.note, '');
    ui.deleteResult.textContent = '';
    ui.deleteResult.className = 'ssh-result';
    renderDeleteAvailability();
    ui.deleteEditor.showModal();
    ui.deleteCancel.focus();
  }

  function closeDelete() {
    if (deletingNode) return;
    ui.deleteEditor.close();
    deletingNodeID = null;
  }

  async function deleteNode(event) {
    event.preventDefault();
    if (deletingNode || !deletingNodeID) return;
    const id = deletingNodeID;
    const node = state && state.nodes.find((item) => item.id === id);
    if (!node || deletionBlock(node)) { renderDeleteAvailability(); return; }
    deletingNode = true;
    ui.deleteConfirm.disabled = true;
    ui.deleteClose.disabled = true;
    ui.deleteCancel.disabled = true;
    ui.deleteResult.textContent = '正在删除节点…';
    ui.deleteResult.className = 'ssh-result';
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch('api/nodes/' + encodeURIComponent(id), {
        method: 'DELETE', cache: 'no-store', credentials: 'same-origin', signal: controller.signal,
        headers: { Accept: 'application/json', 'X-Crow-Request': '1' },
      });
      if (!response.ok) throw new Error((await response.text()).trim() || '删除失败：HTTP ' + response.status);
      mutationEpoch += 1;
      if (state) {
        state.nodes = state.nodes.filter((item) => item.id !== id);
        state.summary.total = state.nodes.length;
      }
      ui.deleteEditor.close();
      deletingNodeID = null;
      render();
      await refresh();
    } catch (error) {
      ui.deleteResult.textContent = error && error.name === 'AbortError' ? '删除超时；B 可能已完成删除，请刷新节点列表确认。' : (error instanceof Error ? error.message : '删除失败，请稍后重试。');
      ui.deleteResult.className = 'ssh-result is-error';
    } finally {
      window.clearTimeout(timeout);
      deletingNode = false;
      ui.deleteClose.disabled = false;
      ui.deleteCancel.disabled = false;
      renderDeleteAvailability();
    }
  }

  ui.noteForm.addEventListener('submit', saveNote);
  ui.noteText.addEventListener('input', renderNoteCount);
  ui.noteClose.addEventListener('click', closeNote);
  ui.noteCancel.addEventListener('click', closeNote);
  ui.noteEditor.addEventListener('cancel', (event) => { if (savingNote) event.preventDefault(); else notingNodeID = null; });
  ui.deleteForm.addEventListener('submit', deleteNode);
  ui.deleteClose.addEventListener('click', closeDelete);
  ui.deleteCancel.addEventListener('click', closeDelete);
  ui.deleteEditor.addEventListener('cancel', (event) => { if (deletingNode) event.preventDefault(); else deletingNodeID = null; });

  ui.upgradeForm.addEventListener('submit', scheduleUpgrade);
  ui.upgradeClose.addEventListener('click', closeUpgrade);
  ui.upgradeCancel.addEventListener('click', closeUpgrade);
  ui.upgradeEditor.addEventListener('cancel', (event) => { if (schedulingUpgrade) event.preventDefault(); else upgradingNodeID = null; });
  ui.sshForm.addEventListener('submit', saveSSH);
  ui.sshClose.addEventListener('click', closeSSH);
  ui.sshCancel.addEventListener('click', closeSSH);
  ui.sshEditor.addEventListener('cancel', (event) => { if (savingSSH) event.preventDefault(); else editingNodeID = null; });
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
