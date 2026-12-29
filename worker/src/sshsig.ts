/**
 * Pure WebCrypto signature verifiers for Colophon (Cloudflare Workers & Node 24+).
 *
 * CNSA 2.0-aligned algorithm floor (P-256 and RSA < 3072 explicitly rejected):
 * - OpenSSH SSHSIG: ssh-ed25519, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521,
 *                   ssh-rsa (>= 3072-bit) with rsa-sha2-512 / rsa-sha2-256
 * - Post-quantum (FIPS 204 via WebCrypto `webcrypto_modern_algorithms`):
 *                   ML-DSA-65, ML-DSA-87
 */

const MAGIC = new TextEncoder().encode('SSHSIG');
// 3072 bits
const MIN_RSA_MODULUS_BYTES = 384;

class Reader {
  private readonly buf: Uint8Array;
  private view: DataView;
  private offset = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  readBytes(len: number): Uint8Array {
    if (this.offset + len > this.buf.byteLength) {
      throw new Error('SSHSIG truncated');
    }
    const out = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return out;
  }

  readUint32(): number {
    if (this.offset + 4 > this.buf.byteLength) {
      throw new Error('SSHSIG truncated uint32');
    }
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return v;
  }

  readString(): Uint8Array {
    const len = this.readUint32();
    return this.readBytes(len);
  }

  readUtf8(): string {
    return new TextDecoder().decode(this.readString());
  }
}

function encodeString(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + bytes.byteLength);
  new DataView(out.buffer).setUint32(0, bytes.byteLength, false);
  out.set(bytes, 4);
  return out;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replaceAll(/\s+/gu, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.codePointAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCodePoint(bytes[i]);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}

function stripLeadingZero(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.byteLength - 1 && bytes[i] === 0) {
    i++;
  }
  return bytes.subarray(i);
}

function leftPad(bytes: Uint8Array, size: number): Uint8Array {
  const trimmed = stripLeadingZero(bytes);
  if (trimmed.byteLength > size) {
    throw new Error('integer exceeds target coordinate size');
  }
  const out = new Uint8Array(size);
  out.set(trimmed, size - trimmed.byteLength);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function parseSshPubkeyLine(pubkeyLine: string): { keyType: string; blob: Uint8Array } {
  const parts = pubkeyLine.trim().split(/\s+/u);
  if (parts.length < 2) {
    throw new Error('Invalid SSH public key line');
  }
  return { keyType: parts[0], blob: base64ToBytes(parts[1]) };
}

export async function sshPubkeyFingerprint(pubkeyLine: string): Promise<string> {
  const { blob } = parseSshPubkeyLine(pubkeyLine);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', blob));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/u, '')}`;
}

export async function bytesFingerprint(raw: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/u, '')}`;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).toSorted();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',') + '}';
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function verifyMlDsa(params: {
  alg: 'ML-DSA-65' | 'ML-DSA-87';
  spkiB64: string;
  sigBytes: Uint8Array;
  message: Uint8Array;
}): Promise<boolean> {
  try {
    const spki = base64ToBytes(params.spkiB64);
    const key = await crypto.subtle.importKey('spki', spki, params.alg, false, ['verify']);
    return await crypto.subtle.verify(params.alg, key, params.sigBytes, params.message);
  } catch {
    return false;
  }
}

export async function verifySshSig(params: {
  message: Uint8Array;
  signatureArmored: string;
  pubkeyLine: string;
  namespace: string;
}): Promise<boolean> {
  const match = params.signatureArmored.match(
    /-----BEGIN SSH SIGNATURE-----([\s\S]+?)-----END SSH SIGNATURE-----/u,
  );
  if (!match) return false;

  const raw = base64ToBytes(match[1]);
  const r = new Reader(raw);

  const magic = r.readBytes(6);
  if (!bytesEqual(magic, MAGIC)) return false;

  const version = r.readUint32();
  if (version !== 1) return false;

  const sigPubkeyBlob = r.readString();
  const namespace = r.readUtf8();
  const reserved = r.readString();
  const hashAlg = r.readUtf8();
  const sigBlob = r.readString();

  if (namespace !== params.namespace) return false;

  const { blob: expectedPubkeyBlob } = parseSshPubkeyLine(params.pubkeyLine);
  if (!bytesEqual(sigPubkeyBlob, expectedPubkeyBlob)) return false;

  let webCryptoHash: 'SHA-512' | 'SHA-256';
  if (hashAlg === 'sha512') {
    webCryptoHash = 'SHA-512';
  } else if (hashAlg === 'sha256') {
    webCryptoHash = 'SHA-256';
  } else {
    return false;
  }

  const msgHash = new Uint8Array(await crypto.subtle.digest(webCryptoHash, params.message));
  const enc = new TextEncoder();
  const signedData = concatBytes(
    MAGIC,
    encodeString(enc.encode(namespace)),
    encodeString(reserved),
    encodeString(enc.encode(hashAlg)),
    encodeString(msgHash),
  );

  const sr = new Reader(sigBlob);
  const sigType = sr.readUtf8();
  const sigBytes = sr.readString();

  const pr = new Reader(sigPubkeyBlob);
  const pkType = pr.readUtf8();

  if (pkType === 'ssh-ed25519' && sigType === 'ssh-ed25519') {
    const rawKey = pr.readString();
    const cryptoKey = await crypto.subtle.importKey('raw', rawKey, { name: 'Ed25519' }, false, [
      'verify',
    ]);
    return crypto.subtle.verify('Ed25519', cryptoKey, sigBytes, signedData);
  }

  // P-384 and P-521 only (P-256 explicitly excluded per CNSA 2.0 floor).
  if (
    (pkType === 'ecdsa-sha2-nistp384' && sigType === 'ecdsa-sha2-nistp384') ||
    (pkType === 'ecdsa-sha2-nistp521' && sigType === 'ecdsa-sha2-nistp521')
  ) {
    const curveId = pr.readUtf8();
    // Uncompressed SEC1 point 0x04 || x || y.
    const qBytes = pr.readString();
    const isP384 = pkType === 'ecdsa-sha2-nistp384';
    const expectedCurve = isP384 ? 'nistp384' : 'nistp521';
    const coordSize = isP384 ? 48 : 66;
    if (
      curveId !== expectedCurve ||
      qBytes.byteLength !== 1 + 2 * coordSize ||
      qBytes[0] !== 0x04
    ) {
      return false;
    }

    const ecSigReader = new Reader(sigBytes);
    const rBytes = leftPad(ecSigReader.readString(), coordSize);
    const sBytes = leftPad(ecSigReader.readString(), coordSize);
    const ieeeP1363Sig = concatBytes(rBytes, sBytes);

    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      qBytes,
      { name: 'ECDSA', namedCurve: isP384 ? 'P-384' : 'P-521' },
      false,
      ['verify'],
    );
    return crypto.subtle.verify(
      { name: 'ECDSA', hash: isP384 ? 'SHA-384' : 'SHA-512' },
      cryptoKey,
      ieeeP1363Sig,
      signedData,
    );
  }

  if (pkType === 'ssh-rsa' && (sigType === 'rsa-sha2-512' || sigType === 'rsa-sha2-256')) {
    const eBytes = stripLeadingZero(pr.readString());
    const nBytes = stripLeadingZero(pr.readString());
    // Reject RSA < 3072 bits.
    if (nBytes.byteLength < MIN_RSA_MODULUS_BYTES) {
      return false;
    }
    const rsaHash = sigType === 'rsa-sha2-512' ? 'SHA-512' : 'SHA-256';
    const jwk: JsonWebKey = {
      kty: 'RSA',
      e: bytesToBase64Url(eBytes),
      n: bytesToBase64Url(nBytes),
      ext: true,
    };
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: rsaHash },
      false,
      ['verify'],
    );
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sigBytes, signedData);
  }

  return false;
}
