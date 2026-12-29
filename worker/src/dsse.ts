/**
 * DSSE (Dead Simple Signing Envelope) + opaque in-toto Statement v1 verification.
 * v1 enforces exactly one signature and derives the signer strictly from the verified SSHSIG blob.
 */

import { base64ToBytes, canonicalJson, sha256Hex, sshPubkeyFingerprint, verifySshSig } from "./sshsig.ts";

export const IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json";
export const SSHSIG_NAMESPACE = "agent-ledger";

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

const HEX64 = /^[0-9a-f]{64}$/;

export function dssePae(payloadType: string, payloadBytes: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const ptBytes = enc.encode(payloadType);
  const prefix = enc.encode(`DSSEv1 ${ptBytes.byteLength} ${payloadType} ${payloadBytes.byteLength} `);
  const out = new Uint8Array(prefix.byteLength + payloadBytes.byteLength);
  out.set(prefix, 0);
  out.set(payloadBytes, prefix.byteLength);
  return out;
}

export function decodeStatement(envelope: DsseEnvelope): InTotoStatement {
  const raw = base64ToBytes(envelope.payload);
  return JSON.parse(new TextDecoder().decode(raw)) as InTotoStatement;
}

export async function entryId(envelope: DsseEnvelope): Promise<string> {
  return sha256Hex(canonicalJson(envelope));
}

export async function validateAndVerifyDsse(
  envelope: DsseEnvelope,
): Promise<
  | { ok: true; id: string; statement: InTotoStatement; hashes: string[]; signer: string }
  | { ok: false; error: string }
> {
  if (!envelope || typeof envelope !== "object") {
    return { ok: false, error: "invalid envelope" };
  }
  if (envelope.payloadType !== IN_TOTO_PAYLOAD_TYPE) {
    return { ok: false, error: `unsupported payloadType: ${envelope.payloadType}` };
  }
  if (
    typeof envelope.payload !== "string" ||
    !Array.isArray(envelope.signatures) ||
    envelope.signatures.length !== 1
  ) {
    return { ok: false, error: "v1 requires payload and exactly one signature" };
  }

  let payloadBytes: Uint8Array;
  let statement: InTotoStatement;
  try {
    payloadBytes = base64ToBytes(envelope.payload);
    statement = JSON.parse(new TextDecoder().decode(payloadBytes)) as InTotoStatement;
  } catch {
    return { ok: false, error: "invalid base64/JSON payload" };
  }

  if (statement._type !== IN_TOTO_STATEMENT_TYPE) {
    return { ok: false, error: "unsupported statement _type" };
  }
  if (!Array.isArray(statement.subject) || statement.subject.length === 0) {
    return { ok: false, error: "missing subject[]" };
  }

  const hashes: string[] = [];
  for (const s of statement.subject) {
    const h = s?.digest?.sha256 ?? "";
    if (!HEX64.test(h)) {
      return { ok: false, error: "subject digest.sha256 must be 64-hex" };
    }
    hashes.push(h);
  }

  const pred = statement.predicate;
  if (!pred?.ts) {
    return { ok: false, error: "missing predicate.ts" };
  }
  if (pred.relations !== undefined) {
    if (!Array.isArray(pred.relations)) {
      return { ok: false, error: "predicate.relations must be an array" };
    }
    for (const rel of pred.relations) {
      if (!rel?.type || typeof rel.type !== "string" || !HEX64.test(rel.digest || "")) {
        return { ok: false, error: "invalid predicate.relations entry" };
      }
    }
  }

  const pae = dssePae(envelope.payloadType, payloadBytes);
  const sigEntry = envelope.signatures[0];
  if (!sigEntry?.keyid || !sigEntry?.sig) {
    return { ok: false, error: "missing keyid or sig" };
  }

  let sigText: string;
  try {
    sigText = new TextDecoder().decode(base64ToBytes(sigEntry.sig));
  } catch {
    return { ok: false, error: "invalid base64 signature" };
  }

  if (!sigText.includes("BEGIN SSH SIGNATURE")) {
    return { ok: false, error: "unsupported signature format" };
  }

  // verifySshSig checks byte-for-byte that SSHSIG's embedded pubkey matches sigEntry.keyid.
  const sigOk = await verifySshSig({
    message: pae,
    signatureArmored: sigText,
    pubkeyLine: sigEntry.keyid,
    namespace: SSHSIG_NAMESPACE,
  });
  if (!sigOk) {
    return { ok: false, error: "invalid DSSE SSH signature" };
  }

  return {
    ok: true,
    id: await entryId(envelope),
    statement,
    hashes,
    signer: await sshPubkeyFingerprint(sigEntry.keyid),
  };
}
