/**
 * Standalone verification suite for the browser extension's WebCrypto DSSE / SSHSIG module.
 */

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
  canonicalJson,
  dssePae,
  sha256Hex,
  verifyDsseEnvelope,
} from './sshsig.js';

function makeTempKey(keyType, bits) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'colophon-ext-test-'));
  const keyPath = path.join(dir, 'id_test');
  const args = ['-t', keyType, '-N', '', '-f', keyPath, '-q'];
  if (bits) args.push('-b', String(bits));
  execFileSync('ssh-keygen', args);
  const pubkey = fs
    .readFileSync(`${keyPath}.pub`, 'utf8')
    .trim()
    .split(/\s+/u)
    .slice(0, 2)
    .join(' ');
  return { dir, keyPath, pubkey };
}

for (const [label, keyType, bits, expectOk] of [
  ['ed25519', 'ed25519', null, true],
  ['ecdsa-p384', 'ecdsa', 384, true],
  ['ecdsa-p521', 'ecdsa', 521, true],
  ['rsa-3072', 'rsa', 3072, true],
  ['ecdsa-p256 rejected', 'ecdsa', 256, false],
  ['rsa-2048 rejected', 'rsa', 2048, false],
]) {
  test(`browser sshsig.js: ${label}`, async () => {
    const { dir, keyPath, pubkey } = makeTempKey(keyType, bits);
    try {
      const statement = {
        _type: IN_TOTO_STATEMENT_TYPE,
        subject: [{ name: 'primary', digest: { sha256: await sha256Hex('github:pr:a/b#1') } }],
        predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
        predicate: { ts: '2026-12-29T00:00:00Z' },
      };
      const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
      const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
      const sig = execFileSync(
        'ssh-keygen',
        ['-Y', 'sign', '-f', keyPath, '-n', SSHSIG_NAMESPACE],
        {
          input: pae,
        },
      );
      const env = {
        payloadType: IN_TOTO_PAYLOAD_TYPE,
        payload: Buffer.from(payloadBytes).toString('base64'),
        signatures: [
          { keyid: pubkey, sig: Buffer.from(sig.toString('utf8').trim()).toString('base64') },
        ],
      };
      const res = await verifyDsseEnvelope(env);
      assert.equal(res.ok, expectOk);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('browser sshsig.js: FIPS 204 ML-DSA-87', async () => {
  const kp = await crypto.subtle.generateKey('ML-DSA-87', true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const statement = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [{ name: 'primary', digest: { sha256: await sha256Hex('pq:browser:1') } }],
    predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
    predicate: { ts: '2026-12-29T00:00:00Z' },
  };
  const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
  const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const sig = new Uint8Array(await crypto.subtle.sign('ML-DSA-87', kp.privateKey, pae));
  const env = {
    payloadType: IN_TOTO_PAYLOAD_TYPE,
    payload: Buffer.from(payloadBytes).toString('base64'),
    signatures: [
      {
        keyid: `ml-dsa-87:${Buffer.from(spki).toString('base64')}`,
        sig: Buffer.from(sig).toString('base64'),
      },
    ],
  };
  const res = await verifyDsseEnvelope(env);
  assert.equal(res.ok, true);
});
