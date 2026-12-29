/**
 * Pure WebCrypto SSHSIG + DSSE verification for Colophon v1.
 *
 * Mirrors worker/src/sshsig.ts and worker/src/dsse.ts:
 * - OpenSSH SSHSIG (namespace pinned to "colophon"):
 *   ssh-ed25519, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521,
 *   ssh-rsa (>= 3072-bit) with rsa-sha2-512 / rsa-sha2-256
 * - Post-quantum FIPS 204 via WebCrypto: ML-DSA-65, ML-DSA-87
 *
 * CNSA 2.0-aligned floor: P-256 and RSA < 3072-bit are explicitly rejected.
 */

const MAGIC = new TextEncoder().encode('SSHSIG');
// 3072 bits
const MIN_RSA_MODULUS_BYTES = 384;

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const SSHSIG_NAMESPACE = 'colophon';
export const MAX_ENVELOPE_BYTES = 32_768;
export const MAX_SUBJECTS = 10;
export const MAX_RELATIONS = 20;

const HEX64 = /^[0-9a-f]{64}$/u;

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.offset = 0;
  }

  readBytes(len) {
    if (len < 0 || this.offset + len > this.buf.byteLength) {
      throw new Error('SSHSIG truncated');
    }
    const out = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return out;
  }

  readUint32() {
    if (this.offset + 4 > this.buf.byteLength) {
      throw new Error('SSHSIG truncated uint32');
    }
    const v = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return v;
  }

  readString() {
    const len = this.readUint32();
    return this.readBytes(len);
  }

  readUtf8() {
    return new TextDecoder().decode(this.readString());
  }
}

function encodeString(bytes) {
  const out = new Uint8Array(4 + bytes.byteLength);
  new DataView(out.buffer).setUint32(0, bytes.byteLength, false);
  out.set(bytes, 4);
  return out;
}

function concatBytes(...chunks) {
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function base64ToBytes(b64) {
  const clean = b64.replaceAll(/\s+/gu, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.codePointAt(i);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCodePoint(bytes[i]);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}

function stripLeadingZero(bytes) {
  let i = 0;
  while (i < bytes.byteLength - 1 && bytes[i] === 0) {
    i++;
  }
  return bytes.subarray(i);
}

function leftPad(bytes, size) {
  const trimmed = stripLeadingZero(bytes);
  if (trimmed.byteLength > size) {
    throw new Error('integer exceeds target coordinate size');
  }
  const out = new Uint8Array(size);
  out.set(trimmed, size - trimmed.byteLength);
  return out;
}

function bytesEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function parseSshPubkeyLine(pubkeyLine) {
  const parts = pubkeyLine.trim().split(/\s+/u);
  if (parts.length < 2) {
    throw new Error('Invalid SSH public key line');
  }
  return { keyType: parts[0], blob: base64ToBytes(parts[1]) };
}

export async function sshPubkeyFingerprint(pubkeyLine) {
  const { blob } = parseSshPubkeyLine(pubkeyLine);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', blob));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/u, '')}`;
}

export async function bytesFingerprint(raw) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/u, '')}`;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  const obj = value;
  const keys = Object.keys(obj).toSorted();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',') + '}';
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** DSSE Pre-Authentication Encoding (PAE). */
export function dssePae(payloadType, payloadBytes) {
  const enc = new TextEncoder();
  const ptBytes = enc.encode(payloadType);
  const prefix = enc.encode(
    `DSSEv1 ${ptBytes.byteLength} ${payloadType} ${payloadBytes.byteLength} `,
  );
  const out = new Uint8Array(prefix.byteLength + payloadBytes.byteLength);
  out.set(prefix, 0);
  out.set(payloadBytes, prefix.byteLength);
  return out;
}

export function entryId(envelope) {
  return sha256Hex(canonicalJson(envelope));
}

export async function verifyMlDsa(params) {
  try {
    const spki = base64ToBytes(params.spkiB64);
    const key = await crypto.subtle.importKey('spki', spki, params.alg, false, ['verify']);
    return await crypto.subtle.verify(params.alg, key, params.sigBytes, params.message);
  } catch {
    return false;
  }
}

async function verifySshSigInner(params) {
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

  let webCryptoHash;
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
    const jwk = {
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

export async function verifySshSig(params) {
  try {
    return await verifySshSigInner(params);
  } catch {
    return false;
  }
}

/**
 * Validate and verify a Colophon v1 DSSE envelope with the same rules as
 * worker/src/dsse.ts. Returns the verified entry metadata or `{ ok: false, error }`.
 */
export async function verifyDsseEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { ok: false, error: 'invalid envelope' };
  }
  const serialized = canonicalJson(envelope);
  if (new TextEncoder().encode(serialized).byteLength > MAX_ENVELOPE_BYTES) {
    return { ok: false, error: `envelope exceeds ${MAX_ENVELOPE_BYTES} bytes` };
  }
  if (envelope.payloadType !== IN_TOTO_PAYLOAD_TYPE) {
    return { ok: false, error: `unsupported payloadType: ${envelope.payloadType}` };
  }
  if (
    typeof envelope.payload !== 'string' ||
    !Array.isArray(envelope.signatures) ||
    envelope.signatures.length !== 1
  ) {
    return { ok: false, error: 'v1 requires payload and exactly one signature' };
  }

  let payloadBytes;
  let statement;
  try {
    payloadBytes = base64ToBytes(envelope.payload);
    statement = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return { ok: false, error: 'invalid base64/JSON payload' };
  }

  if (!statement || typeof statement !== 'object' || statement._type !== IN_TOTO_STATEMENT_TYPE) {
    return { ok: false, error: 'unsupported statement _type' };
  }
  if (
    !Array.isArray(statement.subject) ||
    statement.subject.length === 0 ||
    statement.subject.length > MAX_SUBJECTS
  ) {
    return { ok: false, error: `subject[] must contain 1..${MAX_SUBJECTS} entries` };
  }

  const hashes = [];
  for (const s of statement.subject) {
    const h = s?.digest?.sha256 ?? '';
    if (typeof h !== 'string' || !HEX64.test(h)) {
      return { ok: false, error: 'subject digest.sha256 must be 64-hex' };
    }
    hashes.push(h);
  }

  const pred = statement.predicate;
  if (!pred || typeof pred !== 'object' || !pred.ts || Number.isNaN(Date.parse(pred.ts))) {
    return { ok: false, error: 'missing or invalid RFC3339 predicate.ts' };
  }
  if (pred.relations !== undefined) {
    if (!Array.isArray(pred.relations) || pred.relations.length > MAX_RELATIONS) {
      return { ok: false, error: `predicate.relations must be an array of <= ${MAX_RELATIONS}` };
    }
    for (const rel of pred.relations) {
      if (!rel?.type || typeof rel.type !== 'string' || !HEX64.test(rel.digest || '')) {
        return { ok: false, error: 'invalid predicate.relations entry' };
      }
    }
  }

  const pae = dssePae(envelope.payloadType, payloadBytes);
  const sigEntry = envelope.signatures[0];
  if (
    !sigEntry ||
    typeof sigEntry !== 'object' ||
    typeof sigEntry.keyid !== 'string' ||
    typeof sigEntry.sig !== 'string' ||
    !sigEntry.keyid ||
    !sigEntry.sig
  ) {
    return { ok: false, error: 'missing keyid or sig' };
  }

  let sigBytes;
  try {
    sigBytes = base64ToBytes(sigEntry.sig);
  } catch {
    return { ok: false, error: 'invalid base64 signature' };
  }

  // Native FIPS 204 ML-DSA-65 / ML-DSA-87 (`keyid: "ml-dsa-87:<base64-spki>"`)
  if (sigEntry.keyid.startsWith('ml-dsa-65:') || sigEntry.keyid.startsWith('ml-dsa-87:')) {
    const alg = sigEntry.keyid.startsWith('ml-dsa-87:') ? 'ML-DSA-87' : 'ML-DSA-65';
    const spkiB64 = sigEntry.keyid.slice(alg.length + 1);
    const ok = await verifyMlDsa({ alg, spkiB64, sigBytes, message: pae });
    if (!ok) return { ok: false, error: `invalid ${alg} signature` };
    let spki;
    try {
      spki = base64ToBytes(spkiB64);
    } catch {
      return { ok: false, error: 'invalid ML-DSA public key' };
    }
    return {
      ok: true,
      id: await sha256Hex(serialized),
      statement,
      hashes,
      signer: await bytesFingerprint(spki),
      keyid: sigEntry.keyid,
      keyType: alg,
      keyIdentity: null,
    };
  }

  const sigText = new TextDecoder().decode(sigBytes);
  if (!sigText.includes('BEGIN SSH SIGNATURE')) {
    return { ok: false, error: 'unsupported signature format' };
  }

  const sigOk = await verifySshSig({
    message: pae,
    signatureArmored: sigText,
    pubkeyLine: sigEntry.keyid,
    namespace: SSHSIG_NAMESPACE,
  });
  if (!sigOk) {
    return { ok: false, error: 'invalid or disallowed SSH signature algorithm' };
  }

  let keyIdentity;
  try {
    const parsed = parseSshPubkeyLine(sigEntry.keyid);
    keyIdentity = { keyType: parsed.keyType, blobB64: bytesToBase64(parsed.blob) };
  } catch {
    return { ok: false, error: 'invalid SSH public key' };
  }

  return {
    ok: true,
    id: await sha256Hex(serialized),
    statement,
    hashes,
    signer: await sshPubkeyFingerprint(sigEntry.keyid),
    keyid: sigEntry.keyid,
    keyType: keyIdentity.keyType,
    keyIdentity,
  };
}
