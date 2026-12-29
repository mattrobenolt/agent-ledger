import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE, dssePae, validateAndVerifyDsse } from "../src/dsse.ts";
import { canonicalJson, sha256Hex, sshPubkeyFingerprint, verifySshSig } from "../src/sshsig.ts";

function makeTempKey(keyType) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dsse-test-"));
  const keyPath = path.join(dir, "id_test");
  const genArgs = ["-t", keyType, "-N", "", "-f", keyPath, "-q"];
  if (keyType === "rsa") genArgs.push("-b", "2048");
  execFileSync("ssh-keygen", genArgs);
  const pubkey = fs.readFileSync(`${keyPath}.pub`, "utf8").trim().split(/\s+/).slice(0, 2).join(" ");
  return { dir, keyPath, pubkey };
}

for (const keyType of ["ed25519", "rsa"]) {
  test(`verifies DSSE + in-toto v1 envelope signed by OpenSSH (${keyType})`, async () => {
    const { dir, keyPath, pubkey } = makeTempKey(keyType);
    try {
      const fp = await sshPubkeyFingerprint(pubkey);
      const statement = {
        _type: IN_TOTO_STATEMENT_TYPE,
        subject: [
          { name: "primary", digest: { sha256: await sha256Hex("linear:comment:abc-123") } },
        ],
        predicateType: "https://agent-ledger.dev/provenance/v1",
        predicate: {
          kind: "linear.comment",
          actor: {
            principal: `ssh:${fp}`,
            agent: "pi",
            name: "steve",
            model: "gemini-4-neon",
            session: "01a2bed0-17d6-73af-a989-4ce2a8ed5504",
          },
          ts: "2026-12-28T23:10:00Z",
        },
      };

      const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
      const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
      const sigArmored = execFileSync("ssh-keygen", ["-Y", "sign", "-f", keyPath, "-n", "agent-ledger"], {
        input: pae,
      });

      const envelope = {
        payloadType: IN_TOTO_PAYLOAD_TYPE,
        payload: Buffer.from(payloadBytes).toString("base64"),
        signatures: [
          {
            keyid: pubkey,
            sig: Buffer.from(sigArmored.toString("utf8").trim()).toString("base64"),
          },
        ],
      };

      const res = await validateAndVerifyDsse(envelope);
      assert.equal(res.ok, true, `${keyType} DSSE envelope should verify: ${res.ok ? "" : res.error}`);

      // Cross-check Python signer -> Worker WebCrypto verifier byte-for-byte!
      const pyScript = `
import json, sys
from pathlib import Path
from agent_ledger.spec import build_statement
from agent_ledger.signing import sign_statement
stmt = build_statement(
    subject_uri="linear:issue:ENG-42",
    kind="linear.issue",
    principal=${JSON.stringify(`ssh:${fp}`)},
    agent="pi",
    agent_name="darrel",
    model="gemini-4-neon",
    session_id="01a2bed0-17d6-73af-a989-4ce2a8ed5504",
    ts="2026-12-28T23:15:00Z",
)
env = sign_statement(stmt, signing_key=Path(${JSON.stringify(keyPath)}))
print(json.dumps(env))
`;
      const pyOut = execFileSync("python3", ["-c", pyScript], {
        env: { ...process.env, PYTHONPATH: path.resolve(import.meta.dirname, "../../src") },
        encoding: "utf8",
      });
      const pyEnv = JSON.parse(pyOut);
      const pyRes = await validateAndVerifyDsse(pyEnv);
      assert.equal(pyRes.ok, true, `Python-signed (${keyType}) DSSE envelope must verify in Worker WebCrypto`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}
