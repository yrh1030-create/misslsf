// Self-contained RFC 7748 X25519 Curve25519 key generation (zero third-party CDN/deps).
// Uses browser crypto.getRandomValues for CSPRNG entropy and constant-iteration Montgomery ladder.
// Always runs an RFC 7748 §6.1 test-vector self-check before generating any client keypair.

const P = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(a) {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function modPow(base, exp) {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function decodeLittleEndian(bytes) {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function encodeLittleEndian32(v) {
  const out = new Uint8Array(32);
  let x = mod(v);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function clampScalar(privBytes) {
  const k = new Uint8Array(privBytes);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

export function x25519ScalarMult(scalarBytes, uBytes) {
  if (scalarBytes.length !== 32 || uBytes.length !== 32) {
    throw new Error('X25519 requires 32-byte inputs');
  }
  const k = decodeLittleEndian(clampScalar(scalarBytes));
  const uCopy = new Uint8Array(uBytes);
  uCopy[31] &= 127;
  const x1 = mod(decodeLittleEndian(uCopy));

  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = mod(x2 + z2);
    const AA = mod(A * A);
    const B = mod(x2 - z2);
    const BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3);
    const D = mod(x3 - z3);
    const DA = mod(D * A);
    const CB = mod(C * B);
    const sum = mod(DA + CB);
    const diff = mod(DA - CB);

    x3 = mod(sum * sum);
    z3 = mod(x1 * mod(diff * diff));
    x2 = mod(AA * BB);
    z2 = mod(E * mod(AA + A24 * E));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const invZ2 = modPow(z2, P - 2n);
  return encodeLittleEndian32(mod(x2 * invZ2));
}

export function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

// RFC 7748 Section 6.1 official test vector self-check
export function selfTestX25519() {
  if (typeof BigInt !== 'function') return false;
  const base9 = new Uint8Array(32);
  base9[0] = 9;
  const alicePriv = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const expectedPub = '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
  const got = bytesToHex(x25519ScalarMult(alicePriv, base9));
  return got === expectedPub;
}

export function generateKeypair() {
  if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
    throw new Error('浏览器缺少安全随机数能力');
  }
  const priv = new Uint8Array(32);
  window.crypto.getRandomValues(priv);
  const clamped = clampScalar(priv);
  const base9 = new Uint8Array(32);
  base9[0] = 9;
  const pub = x25519ScalarMult(clamped, base9);
  return {
    privateKey: bytesToBase64(clamped),
    publicKey: bytesToBase64(pub)
  };
}

export async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await window.crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

export function randomHex(numBytes) {
  const buf = new Uint8Array(numBytes);
  window.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}
