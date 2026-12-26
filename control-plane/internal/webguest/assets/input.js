export function parseInvitation(text, origin) {
  let raw = text.trim();
  const prefix = '在准备使用的手机或电脑上打开 ';
  if (raw.startsWith(prefix)) {
    const lines = raw.split(/\r?\n/).map(s => s.trim());
    if (lines.length !== 3 || lines[0] !== prefix + origin + '/join' ||
        !/^邀请码[ \t　]+/.test(lines[1]) ||
        !/^(5|10) 分钟内输入，点「生成配置」。仅限一台设备，请勿转发。$/.test(lines[2])) return '';
    raw = lines[1].slice(3);
  }
  if (!/^[a-zA-Z0-9\s-]+$/.test(raw)) return '';
  const code = raw.toUpperCase().replace(/[\s-]/g, '');
  return /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{12}$/.test(code) && code !== 'DEMOONLYTEST' ? code : '';
}
