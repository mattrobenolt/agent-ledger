/**
 * DSSE (Dead Simple Signing Envelope) + in-toto Statement v1 parsing & verification.
 */

import { verifyPrincipalOwnsPubkey, type KeyCache } from "./keys.ts";
import { canonicalJson, sha256Hex, verifySshSig } from "./sshsig.ts";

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

export interface ProvenancePredicate {
  kind: string;
  actor: {
    principal: string;
    agent: string;
    name?: string;
    model?: string;
    session: string;
  };
  aliasOf?: string;
  ts: string;
  ext?: Record<string, unknown>;
}

export interface InTotoStatement {
  _type: string;
  subject: InTotoSubject[];
  predicateType: string;
  predicate: ProvenancePredicate;
}

const HEX64 = /^[0-9a-f]{64}$/;

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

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
  keyCache?: KeyCache,
): Promise<{ ok: true; id: string; statement: InTotoStatement; hashes: string[] } | { ok: false; error: string }> {
  if (!envelope || typeof envelope !== "object") {
    return { ok: false, error: "invalid envelope" };
  }
  if (envelope.payloadType !== IN_TOTO_PAYLOAD_TYPE) {
    return { ok: false, error: `unsupported payloadType: ${envelope.payloadType}` };
  }
  if (typeof envelope.payload !== "string" || !Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    return { ok: false, error: "missing payload or signatures" };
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
  if (!pred?.kind || !pred?.actor?.principal || !pred?.actor?.agent || !pred?.actor?.session || !pred?.ts) {
    return { ok: false, error: "missing predicate fields" };
  }
  if (pred.aliasOf && !HEX64.test(pred.aliasOf)) {
    return { ok: false, error: "predicate.aliasOf must be 64-hex" };
  }

  const pae = dssePae(envelope.payloadType, payloadBytes);
  let verifiedAny = false;

  for (const sigEntry of envelope.signatures) {
    if (!sigEntry?.keyid || !sigEntry?.sig) continue;
    let sigText: string;
    try {
      sigText = new TextDecoder().decode(base64ToBytes(sigEntry.sig));
    } catch {
      continue;
    }

    if (sigText.includes("BEGIN SSH SIGNATURE")) {
      const sigOk = await verifySshSig({
        message: pae,
        signatureArmored: sigText,
        pubkeyLine: sigEntry.keyid,
        namespace: SSHSIG_NAMESPACE,
      });
      if (!sigOk) continue;

      const ownerOk = await verifyPrincipalOwnsPubkey(pred.actor.principal, sigEntry.keyid, keyCache);
      if (!ownerOk) {
        return { ok: false, error: `pubkey not authorized for principal ${pred.actor.principal}` };
      }
      verifiedAny = true;
      break;
    }
  }

  if (!verifiedAny) {
    return { ok: false, error: "no valid signature in DSSE envelope" };
  }

  return {
    ok: true,
    id: await entryId(envelope),
    statement,
    hashes,
  };
}
