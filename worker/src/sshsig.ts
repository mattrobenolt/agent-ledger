/**
 * Pure WebCrypto OpenSSH SSHSIG (v1) verifier for Cloudflare Workers & Node 24+.
 * Supports ssh-ed25519 and ssh-rsa (rsa-sha2-512 / rsa-sha2-256).
 */

const MAGIC = new TextEncoder().encode("SSHSIG");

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
      throw new Error("SSHSIG truncated");
    }
    const out = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return out;
  }

  readUint32(): number {
    if (this.offset + 4 > this.buf.byteLength) {
      throw new Error("SSHSIG truncated uint32");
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
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function stripLeadingZero(bytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < bytes.byteLength - 1 && bytes[i] === 0) {
    i++;
  }
  return bytes.subarray(i);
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
  const parts = pubkeyLine.trim().split(/\s+/);
  if (parts.length < 2) {
    throw new Error("Invalid SSH public key line");
  }
  return { keyType: parts[0], blob: base64ToBytes(parts[1]) };
}

export async function sshPubkeyFingerprint(pubkeyLine: string): Promise<string> {
  const { blob } = parseSshPubkeyLine(pubkeyLine);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", blob));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/, "")}`;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",") + "}";
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function verifySshSig(params: {
  message: Uint8Array;
  signatureArmored: string;
  pubkeyLine: string;
  namespace: string;
}): Promise<boolean> {
  const match = params.signatureArmored.match(
    /-----BEGIN SSH SIGNATURE-----([\s\S]+?)-----END SSH SIGNATURE-----/,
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

  let webCryptoHash: "SHA-512" | "SHA-256";
  if (hashAlg === "sha512") {
    webCryptoHash = "SHA-512";
  } else if (hashAlg === "sha256") {
    webCryptoHash = "SHA-256";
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

  // Parse signature blob: string sigType, string sigBytes
  const sr = new Reader(sigBlob);
  const sigType = sr.readUtf8();
  const sigBytes = sr.readString();

  // Parse public key blob
  const pr = new Reader(sigPubkeyBlob);
  const pkType = pr.readUtf8();

  if (pkType === "ssh-ed25519" && sigType === "ssh-ed25519") {
    const rawKey = pr.readString();
    const cryptoKey = await crypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, [
      "verify",
    ]);
    return crypto.subtle.verify("Ed25519", cryptoKey, sigBytes, signedData);
  }

  if (pkType === "ssh-rsa" && (sigType === "rsa-sha2-512" || sigType === "rsa-sha2-256")) {
    const eBytes = stripLeadingZero(pr.readString());
    const nBytes = stripLeadingZero(pr.readString());
    const rsaHash = sigType === "rsa-sha2-512" ? "SHA-512" : "SHA-256";
    const jwk: JsonWebKey = {
      kty: "RSA",
      e: bytesToBase64Url(eBytes),
      n: bytesToBase64Url(nBytes),
      ext: true,
    };
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: rsaHash },
      false,
      ["verify"],
    );
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, sigBytes, signedData);
  }

  return false;
}
