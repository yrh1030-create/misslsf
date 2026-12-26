import { selfTestX25519, generateKeypair, randomHex } from '/invite/assets/v12/x25519.js';
import { buildAndVerifyMihomoYAML } from '/invite/assets/v12/yaml.js';
import { parseInvitation } from './input.js';

const $ = id => document.getElementById(id);
const ua = navigator.userAgent;
const platform = /Android/i.test(ua) ? 'android' : /Windows/i.test(ua) ? 'windows' :
  /iPhone|iPad/i.test(ua) ? 'ios' : /Mac/i.test(ua) ? 'macos' : 'linux';
const fixed = location.origin + '/join';
$('host').textContent = location.host;
const message = value => { $('message').textContent = value; };
let state, timer, busy = false, cooldown = 0;

if (/MicroMessenger|\bQQ\/|QQTheme|QQInternal/i.test(ua)) {
  $('entry').remove();
  $('chat').hidden = false;
  $('link').textContent = fixed;
  $('copy').onclick = async () => {
    try { await navigator.clipboard.writeText(fixed); message('网址已复制'); }
    catch { message('请长按上方网址复制。'); }
  };
} else {
  $('entry').hidden = false;
  $('start').disabled = false;
  $('start').onclick = start;
  $('save').onclick = () => run(true);
  $('wait').onclick = $('retry').onclick = () => run(false);
  document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    if (!document.hidden && state) run(false);
  });
  window.addEventListener('online', () => { if (state) run(false); });
  window.addEventListener('pagehide', () => {
    if (state) closeTask('页面已关闭。已申请过请联系机主查看设备。');
    $('code').value = '';
  });
  if (performance.getEntriesByType('navigation')[0]?.type === 'reload')
    message('如已申请，请联系机主查看设备。刷新后无法找回原私钥。');
}

function start() {
  if (busy || state) return;
  const code = parseInvitation($('code').value, location.origin);
  if (!code) return message('请输入完整的 12 位邀请码，或只粘贴一份本站发出的标准邀请。');
  if (!window.isSecureContext || !window.crypto?.subtle || !window.crypto?.getRandomValues ||
      !window.Blob || !URL.createObjectURL || !('download' in document.createElement('a')) || !selfTestX25519())
    return message('当前浏览器无法安全生成或保存文件，请改用新版系统浏览器。邀请码尚未使用。');
  state = { code, session: randomHex(32), clientRequestId: randomHex(16),
    pairs: new Map(), refs: new Set(), failures: 0 };
  $('start').disabled = $('code').disabled = true;
  run(false);
}

function closeTask(text) {
  clearTimeout(timer);
  if (state) {
    state.controller?.abort();
    state.pairs.clear();
    state.body = state.code = state.session = state.file = null;
  }
  state = null;
  $('code').value = '';
  $('start').disabled = $('code').disabled = false;
  for (const id of ['progress','retry','save','wait']) $(id).hidden = true;
  $('entry').hidden = false;
  message(text);
}

async function request(s, path, body) {
  const controller = new AbortController();
  s.controller = controller;
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch('/join/v3/' + path, {
      method: body ? 'POST' : 'GET', mode: 'same-origin', redirect: 'error',
      cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type':'application/json', 'X-Join-Session': s.session },
      body: body ? JSON.stringify(body) : undefined, signal: controller.signal
    });
    if (!response.ok) throw { status: response.status, retry: Number(response.headers.get('Retry-After')) };
    const data = response.status === 204 ? null : await response.json();
    if (s !== state) throw new Error();
    return data;
  } finally { clearTimeout(timeout); }
}

async function enroll(s) {
  if (!s.body) {
    message('正在核对邀请…');
    const pv = await request(s, 'preview', { code:s.code });
    const nodeKeys = pv.nodes.map(({nodeRef}) => {
      const pair = generateKeypair();
      s.pairs.set(nodeRef, pair);
      s.refs.add(nodeRef);
      return {nodeRef,publicKey:pair.publicKey};
    });
    s.body = { code:s.code, clientRequestId:s.clientRequestId, platform, preview:pv.preview, nodeKeys };
    $('summary').textContent = [pv.displayName,pv.quotaSummary,pv.memberExpiresUtc ?
      '有效至 ' + new Date(pv.memberExpiresUtc).toLocaleDateString() : '长期有效'].join(' · ');
  }
  message(s.failures ? '正在恢复原任务…' : '正在登记这台设备…');
  const result = await request(s, 'redeem', s.body);
  if (!/^job_[a-f0-9]{32}$/.test(result.jobId)) throw new Error();
  s.path = 'jobs/' + result.jobId;
  s.body = s.code = null;
  $('code').value = '';
  $('entry').hidden = true;
  $('progress').hidden = false;
  s.started = Date.now();
}

function download(s) {
  const url = URL.createObjectURL(new Blob([s.file.yaml], {type:'application/x-yaml;charset=utf-8'}));
  const a = document.createElement('a');
  a.href = url;
  a.download = s.file.filename;
  document.body.appendChild(a);
  try {
    a.click();
    s.saved = true;
    request(s, s.path + '/events', {}).catch(() => {});
  } finally {
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
}

async function check(s, manual) {
  const p = await request(s, s.path);
  const ready = p.nodes.filter(n => n.status === 'ready');
  const complete = ready.length === s.refs.size;
  s.complete = complete;
  const signature = ready.map(n => n.nodeRef + ':' + n.appliedRevision).join(',');
  const changed = signature !== s.signature;
  $('nodes').replaceChildren(...p.nodes.map(n => {
    const li = document.createElement('li');
    li.textContent = n.nodeAlias + ' · ' + (n.status === 'ready' ? '已就绪' : n.reason || '等待回读');
    return li;
  }));
  $('title').textContent = complete ? '配置已就绪' : '正在准备 ' + ready.length + '/' + s.refs.size + ' 个节点';
  $('wait').hidden = !ready.length || complete;
  $('retry').hidden = complete || Date.now()-s.started < 30000;
  if (changed) { s.file = null; $('save').hidden = true; }
  if (!ready.length) { message($('retry').hidden ? '' : '请保持本页打开。等待超过 30 分钟请联系机主检查节点。'); return; }
  if (manual || !s.file) {
    const prep = await request(s, s.path + '/prepare', {});
    if (prep.nodes.length !== ready.length || prep.nodes.some((n,i) => n.nodeRef !== ready[i].nodeRef))
      throw {status:409};
    try { s.file = buildAndVerifyMihomoYAML(prep,s.pairs,s.refs); }
    catch { throw {status:422}; }
    s.signature = signature;
  }
  $('save').hidden = false;
  $('save').textContent = complete ? (s.partial ? '保存完整版' : '保存配置') :
    '仅保存' + ready.map(n => n.nodeAlias).join('、');
  $('guide').textContent = platform === 'windows' ?
    '打开 Clash Verge Rev，把刚保存的 YAML 拖入订阅页面并选中。' :
    '打开 Clash，选择从本地文件导入，再选刚保存的 YAML。';
  const auto = complete && !s.attempted && !s.partial;
  if (!document.hidden && (auto || (manual && !changed))) {
    if (!complete) s.partial = true;
    s.attempted = true;
    try { download(s); } catch { message('浏览器未能保存，请点保存按钮重试。'); return; }
  }
  message(!complete ? '其余节点还在同步。可先保存已就绪的节点，或等待完整版。' :
    s.partial && !manual ? '全部节点已就绪，请手动保存完整版。' :
    '请查看浏览器下载列表。若未下载，请点保存按钮。');
}

function later(delay) {
  clearTimeout(timer);
  if (!state || document.hidden) return;
  const s = state;
  timer = setTimeout(() => { if (s === state) run(false); },delay);
}
async function run(manual) {
  if (!state || document.hidden || busy) return;
  if (Date.now()<cooldown) { later(cooldown-Date.now()); return; }
  const s = state;
  busy = true;
  clearTimeout(timer);
  $('save').disabled = $('retry').disabled = true;
  let delay = 3000;
  try {
    if (!s.path) await enroll(s);
    if (s === state && !document.hidden) await check(s,manual);
    if (s.complete) delay = 15000;
    s.failures = 0;
  } catch (err) {
    if (s !== state) return;
    if (err.status === 400) return closeTask('邀请码不可用，请核对或联系机主。已申请过请联系机主查看设备。');
    if ([401,403,404,410].includes(err.status)) return closeTask('领取已结束，请联系机主查看设备。');
    if (err.status === 422) return closeTask('文件未通过本地检查，未保存。请联系机主检查节点参数。');
    $('save').hidden = true;
    $('retry').hidden = false;
    delay = (err.retry || Math.min(30,2 ** ++s.failures))*1000;
    if (err.status === 429) cooldown = Date.now()+delay;
    message((s.body ? '正在恢复原任务。' : '暂时无法更新，保留上次进度。') + delay/1000 + ' 秒后重试。');
  } finally {
    busy = false;
    $('save').disabled = $('retry').disabled = false;
    if (s === state) later(delay);
  }
}
