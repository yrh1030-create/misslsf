// Controlled Mihomo / Clash Meta YAML serializer & round-trip validator (PRD §4.3, C08, C16).
// Private keys stay strictly in-memory inside the browser tab and are NEVER transmitted or logged.

const FORBIDDEN_TOP_KEYS = new Set([
  'external-controller',
  'external-controller-tls',
  'secret',
  'proxy-providers',
  'rule-providers',
  'script',
  'tun',
  'ebpf',
  'profile',
  'external-ui',
  'external-ui-url'
]);

function cleanControlChars(raw) {
  return String(raw || '')
    .replace(/[\r\n\t\0]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function yamlQuote(raw) {
  const safe = cleanControlChars(raw).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `"${safe}"`;
}

function isValidKey32Base64(s) {
  if (typeof s !== 'string' || s.length < 40 || s.length > 50) return false;
  try {
    const bin = atob(s);
    return bin.length === 32;
  } catch {
    return false;
  }
}

function parseSingleHostIPv4(cidr) {
  const raw = String(cidr || '').trim();
  if (raw.includes(',')) throw new Error('隧道地址禁止包含多个网段');
  const [ip, prefix] = raw.split('/');
  if (prefix !== undefined && prefix !== '32') {
    throw new Error(`隧道地址必须为单主机 /32，收到：${raw}`);
  }
  const parts = (ip || '').split('.');
  if (parts.length !== 4 || parts.some(p => !/^\d+$/.test(p) || Number(p) < 0 || Number(p) > 255)) {
    throw new Error(`无效的 IPv4 隧道地址：${raw}`);
  }
  return ip;
}

function validateHost(host) {
  const h = cleanControlChars(host);
  if (!h || /[\s"'\\/;]/.test(h)) {
    throw new Error('服务器端点地址格式无效');
  }
  return h;
}

export function sanitizeFilename(rawName) {
  const cleaned = String(rawName || '')
    .replace(/[^a-zA-Z0-9._\-\u4e00-\u9fff]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
  if (!cleaned || !cleaned.endsWith('.yaml')) {
    return `misslsf-clash-${Date.now().toString().slice(-4)}-v1.yaml`;
  }
  return cleaned;
}

/**
 * Builds a Mihomo/Clash Meta YAML strictly from live-verified prepared nodes + local tab-memory private keys,
 * then parses the generated text back to verify structural integrity and zero injected fields.
 */
export function buildAndVerifyMihomoYAML(preparedResp, localKeypairsByRef, authorizedRefsSet) {
  if (!preparedResp || !Array.isArray(preparedResp.nodes) || preparedResp.nodes.length === 0) {
    throw new Error('没有可导出的就绪节点');
  }

  const usedProxyNames = new Set();
  const proxyNames = [];
  const lines = ['proxies:'];

  for (let i = 0; i < preparedResp.nodes.length; i++) {
    const nd = preparedResp.nodes[i];
    if (!authorizedRefsSet.has(nd.nodeRef)) {
      throw new Error('检测到未在本次授权范围内的节点，已中止导出');
    }
    const localKP = localKeypairsByRef.get(nd.nodeRef);
    if (!localKP || !isValidKey32Base64(localKP.privateKey)) {
      throw new Error('本机内存密钥已丢失，无法组装配置，请联系机主重新签发');
    }
    if (nd.expectedClientPublicKey && nd.expectedClientPublicKey !== localKP.publicKey) {
      throw new Error('本地公钥与服务端批准公钥不匹配，已中止导出');
    }
    if (!isValidKey32Base64(nd.serverPublicKey)) {
      throw new Error('节点服务端公钥无效');
    }
    const host = validateHost(nd.endpointHost);
    const port = Number(nd.endpointPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('节点端口无效');
    }
    const clientIP = parseSingleHostIPv4(nd.assignedTunnelIp);
    const mtu = Number.isInteger(Number(nd.mtu)) && Number(nd.mtu) >= 1200 && Number(nd.mtu) <= 1500
      ? Number(nd.mtu)
      : 1420;

    let baseAlias = cleanControlChars(nd.nodeAlias || nd.nodeRef || `node-${i + 1}`)
      .replace(/[\/\\:*?"<>|]/g, '-');
    if (!baseAlias) baseAlias = `node-${i + 1}`;
    let proxyName = `misslsf-${baseAlias}`;
    let suffix = 2;
    while (usedProxyNames.has(proxyName)) {
      proxyName = `misslsf-${baseAlias}-${suffix++}`;
    }
    usedProxyNames.add(proxyName);
    proxyNames.push(proxyName);

    lines.push(`  - name: ${yamlQuote(proxyName)}`);
    lines.push('    type: wireguard');
    lines.push(`    server: ${yamlQuote(host)}`);
    lines.push(`    port: ${port}`);
    lines.push(`    ip: ${yamlQuote(clientIP)}`);
    lines.push(`    private-key: ${yamlQuote(localKP.privateKey)}`);
    lines.push(`    public-key: ${yamlQuote(nd.serverPublicKey)}`);
    lines.push('    remote-dns-resolve: true');
    lines.push('    udp: true');
    lines.push(`    mtu: ${mtu}`);
  }

  const groupName = 'misslsf-VPN';
  lines.push('');
  lines.push('proxy-groups:');
  lines.push(`  - name: ${yamlQuote(groupName)}`);
  lines.push('    type: select');
  lines.push('    proxies:');
  for (const name of proxyNames) {
    lines.push(`      - ${yamlQuote(name)}`);
  }
  lines.push('');
  lines.push('rules:');
  lines.push(`  - MATCH,${groupName}`);
  lines.push('');

  const yamlText = lines.join('\n');
  verifyRoundTripYAML(yamlText, proxyNames, groupName);
  return {
    yaml: yamlText,
    filename: sanitizeFilename(preparedResp.suggestedFilename),
    nodeCount: proxyNames.length,
    proxyNames
  };
}

function unquoteYaml(val) {
  const t = val.trim();
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    return t.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  return t;
}

// Re-parses the generated YAML and validates structure, references, and absence of dangerous keys.
export function verifyRoundTripYAML(yamlText, expectedProxyNames, expectedGroupName) {
  const lines = yamlText.split('\n');
  let section = '';
  const parsedProxies = [];
  const parsedGroupMembers = [];
  let parsedGroupName = '';

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    if (!rawLine.startsWith(' ')) {
      const topKey = rawLine.split(':')[0].trim().toLowerCase();
      if (FORBIDDEN_TOP_KEYS.has(topKey)) {
        throw new Error(`安全校验拦截禁止字段: ${topKey}`);
      }
      if (topKey !== 'proxies' && topKey !== 'proxy-groups' && topKey !== 'rules') {
        throw new Error(`检测到未授权顶级字段: ${topKey}`);
      }
      section = topKey;
      continue;
    }
    const trimmed = rawLine.trim();
    if (section === 'proxies' && trimmed.startsWith('- name:')) {
      parsedProxies.push(unquoteYaml(trimmed.slice('- name:'.length)));
    } else if (section === 'proxy-groups' && trimmed.startsWith('- name:')) {
      parsedGroupName = unquoteYaml(trimmed.slice('- name:'.length));
    } else if (section === 'proxy-groups' && trimmed.startsWith('- ') && !trimmed.startsWith('- name:')) {
      parsedGroupMembers.push(unquoteYaml(trimmed.slice(2)));
    }
  }

  if (parsedProxies.length !== expectedProxyNames.length) {
    throw new Error('YAML 回读校验失败：节点数量不一致');
  }
  const proxySet = new Set(parsedProxies);
  if (proxySet.size !== parsedProxies.length) {
    throw new Error('YAML 回读校验失败：存在重复节点名称');
  }
  for (const n of expectedProxyNames) {
    if (!proxySet.has(n)) throw new Error('YAML 回读校验失败：缺少授权节点');
  }
  if (parsedGroupName !== expectedGroupName) {
    throw new Error('YAML 回读校验失败：代理分组名称不匹配');
  }
  for (const m of parsedGroupMembers) {
    if (!proxySet.has(m)) throw new Error('YAML 回读校验失败：代理分组引用了不存在的节点');
  }
}
