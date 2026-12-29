import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  IN_TOTO_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  MAX_RELATIONS,
  MAX_SUBJECTS,
  SSHSIG_NAMESPACE,
  dssePae,
  validateAndVerifyDsse,
} from '../src/dsse.ts';
import { OPENAPI_SPEC } from '../src/openapi.ts';
import { canonicalJson, sha256Hex } from '../src/sshsig.ts';

function makeEd25519Key() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'colophon-api-test-'));
  const keyPath = path.join(dir, 'id_ed25519');
  execFileSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q']);
  const pubkey = fs
    .readFileSync(`${keyPath}.pub`, 'utf8')
    .trim()
    .split(/\s+/u)
    .slice(0, 2)
    .join(' ');
  return { dir, keyPath, pubkey };
}

function signStatement(keyPath, pubkey, statement) {
  const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
  const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const sigArmored = execFileSync(
    'ssh-keygen',
    ['-Y', 'sign', '-f', keyPath, '-n', SSHSIG_NAMESPACE],
    { input: pae },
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

test('DSSE validation enforces size, subject, relation, timestamp, and single-sig caps', async () => {
  const { dir, keyPath, pubkey } = makeEd25519Key();
  const other = makeEd25519Key();
  try {
    const validHash = await sha256Hex('git:commit:' + 'a'.repeat(40));

    // 1. > MAX_SUBJECTS rejected
    const tooManySubj = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: Array.from({ length: MAX_SUBJECTS + 1 }, (_, i) => ({
        name: `s${i}`,
        digest: { sha256: validHash },
      })),
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T00:00:00Z' },
    });
    const rSubj = await validateAndVerifyDsse(tooManySubj);
    assert.equal(rSubj.ok, false);

    // 2. > MAX_RELATIONS rejected
    const tooManyRels = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: validHash } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: {
        ts: '2026-12-29T00:00:00Z',
        relations: Array.from({ length: MAX_RELATIONS + 1 }, () => ({
          type: 'squashed_from',
          digest: validHash,
        })),
      },
    });
    const rRels = await validateAndVerifyDsse(tooManyRels);
    assert.equal(rRels.ok, false);

    // 3. Invalid timestamp rejected
    const badTs = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: validHash } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: 'not-a-timestamp' },
    });
    const rTs = await validateAndVerifyDsse(badTs);
    assert.equal(rTs.ok, false);

    // 4. Tampered keyid (different from SSHSIG embedded pubkey) rejected
    const good = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: validHash } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T00:00:00Z' },
    });
    good.signatures[0].keyid = other.pubkey;
    const rKeyid = await validateAndVerifyDsse(good);
    assert.equal(rKeyid.ok, false);

    // 5. Multi-signature envelope rejected in v1
    const multiSig = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: validHash } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T00:00:00Z' },
    });
    multiSig.signatures.push({ ...multiSig.signatures[0] });
    const rMulti = await validateAndVerifyDsse(multiSig);
    assert.equal(rMulti.ok, false);

    // 6. Oversized envelope (>32KB) rejected
    const huge = signStatement(keyPath, pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: validHash } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T00:00:00Z', ext: { blob: 'x'.repeat(40_000) } },
    });
    const rHuge = await validateAndVerifyDsse(huge);
    assert.equal(rHuge.ok, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(other.dir, { recursive: true, force: true });
  }
});

test('OPENAPI_SPEC exposes all v1 endpoints', () => {
  assert.equal(OPENAPI_SPEC.openapi, '3.1.0');
  for (const p of [
    '/api/v1/info',
    '/api/v1/log/entries',
    '/api/v1/log/entries/{id}',
    '/api/v1/index/retrieve',
  ]) {
    assert.ok(p in OPENAPI_SPEC.paths, `missing OpenAPI path ${p}`);
  }
});
