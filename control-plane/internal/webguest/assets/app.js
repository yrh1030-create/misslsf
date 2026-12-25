import { selfTestX25519, generateKeypair, sha256Hex, randomHex } from '/invite/assets/v12/x25519.js';
import { buildAndVerifyMihomoYAML } from '/invite/assets/v12/yaml.js';

// All sensitive secrets (ticket, pollToken, per-node X25519 private keys) live strictly in closure memory.
// Nothing is persisted to browser storage, cookies, URL, or clipboard.
const state = {
  ticket: '',
  preview: null,
  authorizedRefs: new Set(),
  localKeypairs: new Map(), // nodeRef -> { privateKey, publicKey }
  clientRequestId: '',
  pollToken: '',
  pollTokenHash: '',
  applicationId: '',
  verifyCode: '',
  verifyCodeDisplay: '',
  lastPoll: null,
  approvedAtMs: 0,
  lastDeliveredInfo: null,
  pollTimer: null,
  countdownTimer: null,
  backoffIdx: 0,
  serverClockOffsetMs: 0,
  platform: 'unknown',
  inAppBrowser: false
};

const BACKOFF_MS = [3000, 6000, 12000, 30000];
const $ = id => document.getElementById(id);

function detectEnvironment() {
  const ua = navigator.userAgent || '';
  if (/Android/i.test(ua)) state.platform = 'android';
  else if (/Windows/i.test(ua)) state.platform = 'windows';
  else if (/iPhone|iPad|iPod/i.test(ua)) state.platform = 'ios';
  else if (/Macintosh|Mac OS X/i.test(ua)) state.platform = 'macos';
  else if (/Linux/i.test(ua)) state.platform = 'linux';
  else state.platform = 'unknown';

  state.inAppBrowser = /MicroMessenger|QQ\/|Weibo|DingTalk|AlipayClient/i.test(ua);
}

function defaultDeviceLabel() {
  switch (state.platform) {
    case 'android': return 'Android 手机';
    case 'windows': return 'Windows 电脑';
    case 'macos': return 'Mac 电脑';
    case 'ios': return 'iPhone / iPad';
    case 'linux': return 'Linux 设备';
    default: return '我的设备';
  }
}

function showView(id) {
  ['viewLoading', 'viewUnsupported', 'viewPreview', 'viewVerify', 'viewSyncing', 'viewTerminal'].forEach(v => {
    $(v).classList.toggle('hidden', v !== id);
  });
}

function showTerminal(title, message, pill = '无法继续', pillClass = 'pill-red') {
  stopPolling();
  $('termPill').textContent = pill;
  $('termPill').className = `pill ${pillClass}`;
  $('termTitle').textContent = title;
  $('termMessage').textContent = message;
  showView('viewTerminal');
}

function syncClockOffset(serverTimeUtc) {
  if (!serverTimeUtc) return;
  const serverMs = Date.parse(serverTimeUtc);
  if (!Number.isNaN(serverMs)) {
    state.serverClockOffsetMs = serverMs - Date.now();
  }
}

function serverNowMs() {
  return Date.now() + state.serverClockOffsetMs;
}

function formatCountdown(isoUtc) {
  if (!isoUtc) return '—';
  const target = Date.parse(isoUtc);
  if (Number.isNaN(target)) return '—';
  const sec = Math.max(0, Math.floor((target - serverNowMs()) / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function formatShortTime(isoUtc) {
  if (!isoUtc) return '—';
  const d = new Date(isoUtc);
  if (Number.isNaN(d.getTime())) return isoUtc;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatDateYMD(isoUtc) {
  if (!isoUtc) return '长期有效（按机主策略）';
  const d = new Date(isoUtc);
  if (Number.isNaN(d.getTime())) return isoUtc;
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

async function apiPost(path, bodyObj, headers = {}) {
  const resp = await fetch(path, {
    method: 'POST',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(bodyObj || {})
  });
  const text = await resp.text();
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }
  if (!resp.ok) {
    const err = new Error((data && data.message) || `请求失败 (${resp.status})`);
    err.status = resp.status;
    err.code = data && data.code;
    err.retryAfter = Number(resp.headers.get('Retry-After') || 0);
    throw err;
  }
  return data;
}

async function apiGet(path, headers = {}) {
  const resp = await fetch(path, {
    method: 'GET',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    headers
  });
  const text = await resp.text();
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }
  if (!resp.ok) {
    const err = new Error((data && data.message) || `请求失败 (${resp.status})`);
    err.status = resp.status;
    err.code = data && data.code;
    err.retryAfter = Number(resp.headers.get('Retry-After') || 0);
    throw err;
  }
  return data;
}

function checkCryptoCapabilities() {
  if (!window.isSecureContext) {
    return '当前页面不是安全 HTTPS 上下文，浏览器禁止本地加密操作。请使用机主提供的 HTTPS 链接在系统浏览器打开。';
  }
  if (!window.crypto || typeof window.crypto.getRandomValues !== 'function' || !window.crypto.subtle) {
    return '当前浏览器缺少 WebCrypto 安全随机数接口，请改用 Chrome、Edge 或系统自带浏览器打开。';
  }
  if (!selfTestX25519()) {
    return '本机浏览器本地 X25519 密钥自检未通过，为保护您的私钥安全，禁止由云端代生成，请更换新版系统浏览器。';
  }
  if (state.inAppBrowser) {
    return '检测到当前处于聊天内置浏览器，下载或导入配置文件容易失败且存在转发风险。请先点右上角菜单，选择「在默认浏览器打开」。';
  }
  return '';
}

function renderPreview(pv) {
  state.preview = pv;
  syncClockOffset(pv.serverTimeUtc);
  state.authorizedRefs = new Set((pv.nodes || []).map(n => n.nodeRef));

  $('previewHostLine').textContent = `控制服务域名：${pv.serviceHost || location.host}`;
  $('pvName').textContent = pv.displayName || '访客';
  $('pvNodes').textContent = (pv.nodes || []).map(n => n.alias).join('、') || '—';
  $('pvQuota').textContent = pv.quotaSummary || '—';
  $('pvMemberExp').textContent = formatDateYMD(pv.memberExpiresUtc);
  $('pvCountdown').textContent = formatCountdown(pv.inviteExpiresAtUtc);
  $('deviceLabelInput').value = defaultDeviceLabel();

  const noteBox = $('previewNodeNotes');
  noteBox.innerHTML = '';
  for (const nd of pv.nodes || []) {
    if (nd.status !== 'ready_for_apply' && nd.reason) {
      const div = document.createElement('div');
      div.className = 'node-item';
      div.innerHTML = `<div class="node-top"><span>${escapeHtml(nd.alias)}</span><span class="pill pill-orange">提示</span></div><div class="node-sub">${escapeHtml(nd.reason)}</div>`;
      noteBox.appendChild(div);
    }
  }
  showView('viewPreview');
  startCountdownLoop();
}

async function handleApplyClick() {
  const errEl = $('applyError');
  errEl.classList.add('hidden');
  const btn = $('btnApply');
  btn.disabled = true;
  btn.textContent = '正在本机生成密钥并提交...';

  try {
    // Generate independent local X25519 keypair per node ONLY once per application attempt
    // (reused across lost-response retries with the same clientRequestId & pollTokenHash — C04!)
    if (!state.clientRequestId) {
      state.clientRequestId = 'cr_' + randomHex(12);
      state.pollToken = 'pt_' + randomHex(24);
      state.pollTokenHash = await sha256Hex(state.pollToken);
      state.localKeypairs.clear();
      for (const nd of state.preview.nodes || []) {
        state.localKeypairs.set(nd.nodeRef, generateKeypair());
      }
    }

    const nodeKeys = [];
    for (const [ref, kp] of state.localKeypairs.entries()) {
      nodeKeys.push({ nodeRef: ref, publicKey: kp.publicKey });
    }
    const devLabel = ($('deviceLabelInput').value || defaultDeviceLabel()).trim();
    const res = await apiPost('/guest/v2/applications', {
      ticket: state.ticket,
      clientRequestId: state.clientRequestId,
      pollTokenHash: state.pollTokenHash,
      deviceLabel: devLabel,
      platform: state.platform,
      nodeKeys
    });

    // Ticket consumed — clear it from memory as well
    state.ticket = '';
    state.applicationId = res.applicationId;
    state.verifyCode = res.verifyCode;
    state.verifyCodeDisplay = res.verifyCodeDisplay || res.verifyCode;
    syncClockOffset(res.serverTimeUtc);

    $('verifyCodeBox').textContent = state.verifyCodeDisplay;
    $('vfDevice').textContent = devLabel;
    $('vfCountdown').textContent = formatCountdown(res.reviewExpiresAtUtc);
    state.lastPoll = {
      status: res.status,
      reviewExpiresAtUtc: res.reviewExpiresAtUtc,
      nodes: res.nodes || []
    };
    showView('viewVerify');
    startPolling();
  } catch (err) {
    errEl.textContent = err.message || '提交失败，请重试';
    errEl.classList.remove('hidden');
    btn.disabled = false;
    btn.textContent = '申请使用';
  }
}

async function handleShareVerifyCode() {
  const shortTag = (state.applicationId || '').replace(/^wapp_/, '').slice(0, 6);
  // PRD §3.2: ONLY verify code + non-sensitive tag; NEVER include link or keys!
  const text = `Clash 接入核对码：${state.verifyCodeDisplay}（申请编号 ${shortTag}）`;
  const toast = $('shareCodeToast');
  try {
    if (navigator.share) {
      await navigator.share({ text });
      toast.textContent = '已调起分享，请发回与机主的原会话。';
      toast.classList.remove('hidden');
      return;
    }
  } catch {}
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast.textContent = '已复制核对码，请直接粘贴发给机主。';
      toast.classList.remove('hidden');
      return;
    }
  } catch {}
  toast.textContent = `请手动发送核对码：${state.verifyCodeDisplay}`;
  toast.classList.remove('hidden');
}

async function handleCancelApp() {
  if (!state.applicationId) return;
  const btn = $('btnCancelApp');
  btn.disabled = true;
  try {
    await apiPost(`/guest/v2/applications/${encodeURIComponent(state.applicationId)}/cancel`, {}, {
      'X-Poll-Token': state.pollToken
    });
    showTerminal('已取消本次申请', '原邀请已作废不会复用，如需继续请联系机主重新发放。', '已取消', 'pill-orange');
  } catch (err) {
    btn.disabled = false;
    alert(err.message || '取消失败');
  }
}

function startCountdownLoop() {
  if (state.countdownTimer) clearInterval(state.countdownTimer);
  state.countdownTimer = setInterval(() => {
    if (!$('viewPreview').classList.contains('hidden') && state.preview) {
      $('pvCountdown').textContent = formatCountdown(state.preview.inviteExpiresAtUtc);
    }
    if (!$('viewVerify').classList.contains('hidden') && state.lastPoll) {
      $('vfCountdown').textContent = formatCountdown(state.lastPoll.reviewExpiresAtUtc);
    }
    if (!$('viewSyncing').classList.contains('hidden') && state.lastPoll) {
      $('syncDeliveryCountdown').textContent = formatCountdown(state.lastPoll.deliveryExpiresAtUtc);
      if (state.approvedAtMs > 0 && Date.now() - state.approvedAtMs >= 30000 && state.lastPoll.status === 'approved_syncing') {
        $('syncStuckHint').classList.remove('hidden');
        $('btnManualRecheck').classList.remove('hidden');
      }
    }
  }, 1000);
}

function startPolling() {
  stopPolling();
  state.backoffIdx = 0;
  scheduleNextPoll(3000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

function scheduleNextPoll(delayMs) {
  stopPolling();
  if (document.hidden) return;
  state.pollTimer = setTimeout(runPollOnce, delayMs);
}

async function runPollOnce() {
  if (!state.applicationId || !state.pollToken) return;
  try {
    const data = await apiGet(`/guest/v2/applications/${encodeURIComponent(state.applicationId)}`, {
      'X-Poll-Token': state.pollToken
    });
    state.backoffIdx = 0;
    $('syncNetworkWarn').classList.add('hidden');
    syncClockOffset(data.serverTimeUtc);
    state.lastPoll = data;
    renderPollState(data);

    if (['pending_approval', 'approved_syncing', 'partial_ready', 'ready'].includes(data.status)) {
      scheduleNextPoll(3000);
    } else {
      stopPolling();
    }
  } catch (err) {
    const waitMs = err.retryAfter > 0
      ? Math.min(err.retryAfter * 1000, 30000)
      : BACKOFF_MS[Math.min(state.backoffIdx, BACKOFF_MS.length - 1)];
    state.backoffIdx = Math.min(state.backoffIdx + 1, BACKOFF_MS.length - 1);
    const warn = $('syncNetworkWarn');
    warn.textContent = `网络暂时中断（保留上次状态，将在 ${Math.round(waitMs / 1000)} 秒后重试）：${err.message}`;
    warn.classList.remove('hidden');
    scheduleNextPoll(waitMs);
  }
}

function nodeStatusText(n) {
  if (n.connectedObserved) return { label: `已观察到连接 (${formatShortTime(n.lastHandshakeUtc)})`, cls: 'pill-green' };
  switch (n.status) {
    case 'ready': return { label: '已生效 · 尚未观察到连接', cls: 'pill-green' };
    case 'preparing': return { label: '准备中（等待节点回读确认）', cls: 'pill-blue' };
    case 'offline': return { label: '节点离线 · 待上线同步', cls: 'pill-orange' };
    case 'read_only': return { label: '只读模式 · 需机主开启托管', cls: 'pill-orange' };
    case 'agent_upgrade_required': return { label: '节点程序需升级', cls: 'pill-orange' };
    case 'failed': return { label: '节点下发失败', cls: 'pill-red' };
    case 'revoked': return { label: '已撤销', cls: 'pill-red' };
    default: return { label: '等待核对', cls: 'pill-blue' };
  }
}

function renderPollState(data) {
  if (data.status === 'pending_approval') {
    $('vfCountdown').textContent = formatCountdown(data.reviewExpiresAtUtc);
    showView('viewVerify');
    return;
  }
  if (['rejected', 'cancelled', 'expired', 'revoked', 'delivery_expired'].includes(data.status)) {
    const map = {
      rejected: ['申请已被机主拒绝', '机主未批准本次申请，请联系机主核实后重新获取邀请。', '已拒绝', 'pill-red'],
      cancelled: ['申请已取消', '本次申请已终止，原邀请不可复用。', '已取消', 'pill-orange'],
      expired: ['申请已过期', '未在有效期内完成审批，请联系机主重新发放邀请。', '已过期', 'pill-orange'],
      revoked: ['授权已撤销', data.recoveryHint || '该设备授权已失效，请联系机主重新签发。', '已撤销', 'pill-red'],
      delivery_expired: ['网页交付窗口已关闭', data.recoveryHint || '15 分钟下载窗口已结束；若已导入 Clash 可继续使用，如需重新导出请联系机主。', '交付已结束', 'pill-orange']
    }[data.status];
    showTerminal(map[0], map[1], map[2], map[3]);
    return;
  }

  if (!state.approvedAtMs) state.approvedAtMs = Date.now();
  showView('viewSyncing');
  $('syncDeliveryCountdown').textContent = formatCountdown(data.deliveryExpiresAtUtc);
  $('syncLastCheck').textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  const list = $('syncNodeList');
  list.innerHTML = '';
  const readyNodes = [];
  for (const n of data.nodes || []) {
    if (n.status === 'ready') readyNodes.push(n);
    const st = nodeStatusText(n);
    const div = document.createElement('div');
    div.className = 'node-item';
    div.innerHTML = `
      <div class="node-top">
        <span>${escapeHtml(n.nodeAlias)}</span>
        <span class="pill ${st.cls}">${escapeHtml(st.label)}</span>
      </div>
      ${n.reason ? `<div class="node-sub">${escapeHtml(n.reason)}</div>` : ''}
    `;
    list.appendChild(div);
  }

  const btnPrimary = $('btnPrimaryDeliver');
  const btnPartial = $('btnPartialDeliver');
  const btnTryShare = $('btnTryShare');
  const btnFallback = $('btnFallbackToggle');
  const secNotice = $('securityNotice');

  btnPrimary.classList.add('hidden');
  btnPartial.classList.add('hidden');
  btnTryShare.classList.add('hidden');
  btnFallback.classList.add('hidden');
  secNotice.classList.add('hidden');

  if (data.status === 'approved_syncing') {
    $('syncPill').textContent = '机主已确认 · 等待节点就绪';
    $('syncPill').className = 'pill pill-blue';
    $('syncTitle').textContent = '正在等待节点回读生效';
    $('syncHint').textContent = '机主已批准，节点确认写入并回读生效后将自动解锁导出按钮，无需刷新。';
    return;
  }

  $('syncStuckHint').classList.add('hidden');
  secNotice.classList.remove('hidden');
  btnFallback.classList.remove('hidden');
  renderManualGuide();

  // Honest B-tier default label ("下载 Clash 配置") unless specific combo verified as A-tier;
  // Android Chrome also offers optional secondary system-share trigger with strict "仅选 Clash" reminder.
  const canTryAndroidShare = state.platform === 'android' && typeof navigator.share === 'function' && typeof navigator.canShare === 'function';

  if (data.status === 'partial_ready') {
    const names = readyNodes.map(n => n.nodeAlias).join('、');
    $('syncPill').textContent = '部分节点已就绪';
    $('syncPill').className = 'pill pill-orange';
    $('syncTitle').textContent = `${names} 已就绪，其余节点等待中`;
    $('syncHint').textContent = '您可以先导出已就绪节点使用，也可以停留在本页继续等待其余节点就绪后导出合并配置（不会新建设备）。';
    btnPartial.textContent = `仅下载 ${names} 配置`;
    btnPartial.classList.remove('hidden');
    btnPartial.onclick = () => deliverConfig(readyNodes.map(n => n.nodeRef), false);
    $('btnManualRecheck').classList.remove('hidden');
  } else if (data.status === 'ready') {
    $('syncPill').textContent = state.lastDeliveredInfo ? '配置已交付 · 请在 Clash 中启用' : '全部节点已就绪';
    $('syncPill').className = 'pill pill-green';
    $('syncTitle').textContent = state.lastDeliveredInfo
      ? `已生成配置（${state.lastDeliveredInfo.filename}）`
      : '全部节点已回读生效，可以导入 Clash';
    $('syncHint').textContent = state.lastDeliveredInfo
      ? '请在 Clash 内选择新导入的配置并开启连接（本页不会自动覆盖原有订阅或开启系统代理）。上方列表在检测到新握手后会自动更新为「已观察到连接」。'
      : '点击下方按钮在本地组装并下载专属配置文件；若下载失败或取消，可再次点击而不新增设备。';
    btnPrimary.textContent = state.lastDeliveredInfo ? '重新下载 Clash 配置' : '下载 Clash 配置';
    btnPrimary.classList.remove('hidden');
    btnPrimary.onclick = () => deliverConfig(readyNodes.map(n => n.nodeRef), false);
    if (canTryAndroidShare) {
      btnTryShare.classList.remove('hidden');
      btnTryShare.onclick = () => deliverConfig(readyNodes.map(n => n.nodeRef), true);
    }
  }
}

async function deliverConfig(selectedRefs, trySystemShare) {
  const errEl = $('deliverError');
  errEl.classList.add('hidden');
  try {
    const prep = await apiPost(`/guest/v2/applications/${encodeURIComponent(state.applicationId)}/prepare`, {
      selectedNodeRefs: selectedRefs,
      expectedRequestVersion: state.lastPoll?.requestVersion || 0,
      expectedPermissionVersion: state.lastPoll?.permissionVersion || 0
    }, { 'X-Poll-Token': state.pollToken });

    const built = buildAndVerifyMihomoYAML(prep, state.localKeypairs, state.authorizedRefs);

    if (trySystemShare && navigator.share && navigator.canShare) {
      const file = new File([built.yaml], built.filename, { type: 'application/x-yaml' });
      if (navigator.canShare({ files: [file] })) {
        await reportDeliveryEvent('share_requested', 'A');
        try {
          await navigator.share({
            files: [file],
            title: '请仅选择 Clash 客户端导入（切勿发给聊天软件）'
          });
          state.lastDeliveredInfo = built;
          await reportDeliveryEvent('share_succeeded', 'A');
          $('manualGuideBox').classList.remove('hidden');
          renderPollState(state.lastPoll);
          return;
        } catch (shareErr) {
          await reportDeliveryEvent('share_cancelled', 'A');
          if (shareErr && shareErr.name === 'AbortError') {
            errEl.textContent = '已取消系统分享。您可点击上方「下载 Clash 配置」改为本地文件导入。';
            errEl.classList.remove('hidden');
            return;
          }
        }
      }
    }

    // B-tier reliable local download (never overwrites existing Clash subscriptions or copies private key to clipboard)
    const blob = new Blob([built.yaml], { type: 'application/x-yaml;charset=utf-8' });
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = built.filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 8000);

    state.lastDeliveredInfo = built;
    await reportDeliveryEvent(trySystemShare ? 'fallback_download' : 'download_triggered', 'B');
    $('manualGuideBox').classList.remove('hidden');
    renderPollState(state.lastPoll);
  } catch (err) {
    errEl.textContent = err.message || '导出配置失败，请重试';
    errEl.classList.remove('hidden');
    if (err.status === 409) runPollOnce();
  }
}

async function reportDeliveryEvent(action, tier) {
  try {
    await apiPost(`/guest/v2/applications/${encodeURIComponent(state.applicationId)}/delivery-event`, {
      action,
      platform: state.platform,
      tier
    }, { 'X-Poll-Token': state.pollToken });
  } catch {}
}

function renderManualGuide() {
  const box = $('guideSteps');
  if (state.platform === 'windows') {
    box.innerHTML = `<ol>
      <li>打开 <b>Clash Verge Rev</b> → 左侧点击「订阅 / Profiles」。</li>
      <li>将刚下载的 <code>.yaml</code> 文件<b>直接拖入</b>窗口，或点「新建 → Local → 选择该文件 → 保存」。</li>
      <li>点击选中新建的配置，确认代理分组正常后再手动开启系统代理/TUN；不会覆盖您原有的其他配置。</li>
    </ol>`;
  } else if (state.platform === 'android') {
    box.innerHTML = `<ol>
      <li>打开 <b>Clash Meta for Android</b> → 点击「配置」。</li>
      <li>点击右上角「+」→ 选择「文件 / 从本地导入」，选中刚下载的 <code>.yaml</code> 文件并保存。</li>
      <li>在配置列表勾选新配置后回到首页启动；系统分享面板如弹出聊天软件请勿误点。</li>
    </ol>`;
  } else {
    box.innerHTML = `<p>当前平台（${escapeHtml(state.platform)}）尚未纳入首批实测兼容清单，不承诺自动导入。您可将下载的 Mihomo / Clash Meta 标准 WireGuard YAML 文件手动导入支持 WireGuard 协议的客户端中核验。</p>`;
  }
}

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

document.addEventListener('visibilitychange', () => {
  if (!state.applicationId) return;
  if (document.hidden) {
    stopPolling();
  } else {
    runPollOnce();
  }
});

async function boot() {
  detectEnvironment();

  // Extract ticket strictly from URL fragment and immediately clear address bar fragment (PRD §4.2 item 1)
  const rawHash = (window.location.hash || '').replace(/^#/, '').trim();
  if (rawHash) {
    state.ticket = rawHash;
    try { history.replaceState(null, '', window.location.pathname); } catch {}
  }

  $('btnApply').onclick = handleApplyClick;
  $('btnShareCode').onclick = handleShareVerifyCode;
  $('btnCancelApp').onclick = handleCancelApp;
  $('btnManualRecheck').onclick = () => runPollOnce();
  $('btnFallbackToggle').onclick = () => $('manualGuideBox').classList.toggle('hidden');

  if (!state.ticket) {
    showTerminal('缺少有效邀请链接', '请重新打开机主分享的完整邀请链接（勿手动删减链接末尾内容）。');
    return;
  }

  const capErr = checkCryptoCapabilities();
  if (capErr) {
    $('unsupportedDetail').textContent = capErr;
    showView('viewUnsupported');
    return;
  }

  try {
    const pv = await apiPost('/guest/v2/preview', { ticket: state.ticket });
    renderPreview(pv);
  } catch (err) {
    showTerminal('邀请不可用', err.message || '邀请不可用，请联系机主。');
  }
}

boot();
