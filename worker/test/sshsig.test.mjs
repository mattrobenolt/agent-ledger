import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  IN_TOTO_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  SSHSIG_NAMESPACE,
  dssePae,
  validateAndVerifyDsse,
} from '../src/dsse.ts';
import { canonicalJson, sha256Hex, sshPubkeyFingerprint } from '../src/sshsig.ts';

function makeTempKey(keyType, bits) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'colophon-dsse-'));
  const keyPath = path.join(dir, 'id_test');
  const genArgs = ['-t', keyType, '-N', '', '-f', keyPath, '-q'];
  if (bits) genArgs.push('-b', String(bits));
  execFileSync('ssh-keygen', genArgs);
  const pubkey = fs
    .readFileSync(`${keyPath}.pub`, 'utf8')
    .trim()
    .split(/\s+/u)
    .slice(0, 2)
    .join(' ');
  return { dir, keyPath, pubkey };
}

async function signEnvelope(keyPath, pubkey) {
  const statement = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [{ name: 'primary', digest: { sha256: await sha256Hex('linear:uuid:abc-123') } }],
    predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
    predicate: {
      session: '01a2bed0-17d6-73af-a989-4ce2a8ed5504',
      ts: '2026-12-28T23:10:00Z',
    },
  };
  const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
  const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const sigArmored = execFileSync(
    'ssh-keygen',
    ['-Y', 'sign', '-f', keyPath, '-n', SSHSIG_NAMESPACE],
    {
      input: pae,
    },
  );
  return {
    payloadType: IN_TOTO_PAYLOAD_TYPE,
    payload: Buffer.from(payloadBytes).toString('base64'),
    signatures: [
      {
        keyid: pubkey,
        sig: Buffer.from(sigArmored.toString('utf8').trim()).toString('base64'),
      },
    ],
  };
}

for (const [label, keyType, bits, expectOk] of [
  ['ed25519', 'ed25519', null, true],
  ['ecdsa-p384', 'ecdsa', 384, true],
  ['ecdsa-p521', 'ecdsa', 521, true],
  ['rsa-3072', 'rsa', 3072, true],
  ['ecdsa-p256 (rejected)', 'ecdsa', 256, false],
  ['rsa-2048 (rejected)', 'rsa', 2048, false],
]) {
  test(`DSSE SSHSIG policy: ${label}`, async () => {
    const { dir, keyPath, pubkey } = makeTempKey(keyType, bits);
    try {
      const env = await signEnvelope(keyPath, pubkey);
      const res = await validateAndVerifyDsse(env);
      assert.equal(
        res.ok,
        expectOk,
        `${label}: expected ok=${expectOk}, got ${JSON.stringify(res)}`,
      );
      if (expectOk && res.ok) {
        assert.equal(res.signer, await sshPubkeyFingerprint(pubkey));
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}
