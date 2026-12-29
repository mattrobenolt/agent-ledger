/**
 * DSSE (Dead Simple Signing Envelope) + opaque in-toto Statement v1 verification for Colophon.
 * Enforces size/shape caps, single-signature v1, CNSA 2.0-aligned SSHSIG, and FIPS 204 ML-DSA.
 */

import {
  base64ToBytes,
  bytesFingerprint,
  canonicalJson,
  sha256Hex,
  sshPubkeyFingerprint,
  verifyMlDsa,
  verifySshSig,
} from './sshsig.ts';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const SSHSIG_NAMESPACE = 'colophon';

export const MAX_ENVELOPE_BYTES = 32_768;
export const MAX_SUBJECTS = 10;
export const MAX_RELATIONS = 20;

export const SUPPORTED_ALGORITHMS = [
  'ML-DSA-87',
  'ML-DSA-65',
  'ecdsa-sha2-nistp521',
  'ecdsa-sha2-nistp384',
  'ssh-ed25519',
  'rsa-sha2-512 (>=3072)',
  'rsa-sha2-256 (>=3072)',
] as const;

export interface DsseSignature {
  keyid: string;
  sig: string;
}

export interface DsseEnvelope {
  payloadType: string;
  payload: string;
  signatures: DsseSignature[];
}

export interface InTotoSubject {
  name: string;
  digest: { sha256: string; [alg: string]: string };
}

export interface ProvenanceRelation {
  type: string;
  digest: string;
}

export interface OpaquePredicate {
  ts: string;
  session?: string;
  relations?: ProvenanceRelation[];
  sealed?: string;
  ext?: Record<string, unknown>;
}

export interface InTotoStatement {
  _type: string;
  subject: InTotoSubject[];
  predicateType: string;
  predicate: OpaquePredicate;
}

const HEX64 = /^[0-9a-f]{64}$/u;

export function dssePae(payloadType: string, payloadBytes: Uint8Array): Uint8Array {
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

export function decodeStatement(envelope: DsseEnvelope): InTotoStatement {
  const raw = base64ToBytes(envelope.payload);
  return JSON.parse(new TextDecoder().decode(raw)) as InTotoStatement;
}

export function entryId(envelope: DsseEnvelope): Promise<string> {
  return sha256Hex(canonicalJson(envelope));
}

export async function validateAndVerifyDsse(
  envelope: DsseEnvelope,
): Promise<
  | { ok: true; id: string; statement: InTotoStatement; hashes: string[]; signer: string }
  | { ok: false; error: string }
> {
  if (!envelope || typeof envelope !== 'object') {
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

  let payloadBytes: Uint8Array;
  let statement: InTotoStatement;
  try {
    payloadBytes = base64ToBytes(envelope.payload);
    statement = JSON.parse(new TextDecoder().decode(payloadBytes)) as InTotoStatement;
  } catch {
    return { ok: false, error: 'invalid base64/JSON payload' };
  }

  if (statement._type !== IN_TOTO_STATEMENT_TYPE) {
    return { ok: false, error: 'unsupported statement _type' };
  }
  if (
    !Array.isArray(statement.subject) ||
    statement.subject.length === 0 ||
    statement.subject.length > MAX_SUBJECTS
  ) {
    return { ok: false, error: `subject[] must contain 1..${MAX_SUBJECTS} entries` };
  }

  const hashes: string[] = [];
  for (const s of statement.subject) {
    const h = s?.digest?.sha256 ?? '';
    if (!HEX64.test(h)) {
      return { ok: false, error: 'subject digest.sha256 must be 64-hex' };
    }
    hashes.push(h);
  }

  const pred = statement.predicate;
  if (!pred?.ts || Number.isNaN(Date.parse(pred.ts))) {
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
  if (!sigEntry?.keyid || !sigEntry?.sig) {
    return { ok: false, error: 'missing keyid or sig' };
  }

  let sigBytes: Uint8Array;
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
    return {
      ok: true,
      id: await sha256Hex(serialized),
      statement,
      hashes,
      signer: await bytesFingerprint(base64ToBytes(spkiB64)),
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

  return {
    ok: true,
    id: await sha256Hex(serialized),
    statement,
    hashes,
    signer: await sshPubkeyFingerprint(sigEntry.keyid),
  };
}
