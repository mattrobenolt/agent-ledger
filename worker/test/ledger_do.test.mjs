/**
 * Full LedgerDO HTTP integration test suite backed by Node's built-in node:sqlite
 * and an in-memory R2Bucket shim. Exercises every route, status code, R2 fallback,
 * prefix lookup, and security invariant of the Durable Object.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import {
  IN_TOTO_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  SSHSIG_NAMESPACE,
  dssePae,
} from '../src/dsse.ts';
import { LedgerDO } from '../src/ledger_do.ts';
import { canonicalJson, sha256Hex } from '../src/sshsig.ts';

function makeSqlStorage() {
  const db = new DatabaseSync(':memory:');
  return {
    db,
    exec(query, ...params) {
      if (params.length === 0 && query.includes(';')) {
        db.exec(query);
        return { toArray: () => [] };
      }
      const stmt = db.prepare(query);
      if (/^\s*(?:SELECT|PRAGMA)\b/iu.test(query)) {
        const rows = stmt.all(...params);
        return { toArray: () => rows };
      }
      stmt.run(...params);
      return { toArray: () => [] };
    },
  };
}

function makeR2Bucket() {
  const map = new Map();
  return {
    map,
    async put(key, value) {
      map.set(key, { value: String(value), uploaded: new Date() });
    },
    async get(key) {
      const hit = map.get(key);
      if (!hit) return null;
      return {
        uploaded: hit.uploaded,
        async json() {
          return JSON.parse(hit.value);
        },
      };
    },
  };
}

function makeKey() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'colophon-do-test-'));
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

function signEnv(keyPath, pubkey, statement) {
  const payloadBytes = new TextEncoder().encode(canonicalJson(statement));
  const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const sig = execFileSync('ssh-keygen', ['-Y', 'sign', '-f', keyPath, '-n', SSHSIG_NAMESPACE], {
    input: pae,
  });
  return {
    payloadType: IN_TOTO_PAYLOAD_TYPE,
    payload: Buffer.from(payloadBytes).toString('base64'),
    signatures: [
      { keyid: pubkey, sig: Buffer.from(sig.toString('utf8').trim()).toString('base64') },
    ],
  };
}

test('LedgerDO end-to-end HTTP routes, prefix lookup, R2 fallback, and security gates', async () => {
  const sql = makeSqlStorage();
  const r2 = makeR2Bucket();
  const env = { LEDGER: /** @type {any} */ ({}), ARCHIVE: /** @type {any} */ (r2) };
  const doInst = new LedgerDO(/** @type {any} */ ({ storage: { sql } }), env);
  const key = makeKey();

  try {
    // 1. GET /api/v1/info
    const infoRes = await doInst.fetch(new Request('https://colophon.test/api/v1/info'));
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.service, 'colophon');
    assert.ok(info.algorithms.includes('ML-DSA-87'));

    // 2. POST /api/v1/log/entries (batch: 1 plain session + 1 sealed without session)
    const h1 = await sha256Hex('git:commit:' + '1'.repeat(40));
    const h2 = await sha256Hex('linear:uuid:sealed-1');
    const session = '01a2c099-aaaa-7bbb-8ccc-112233445566';

    const env1 = signEnv(key.keyPath, key.pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: h1 } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T01:00:00Z', session },
    });
    const env2 = signEnv(key.keyPath, key.pubkey, {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: [{ name: 'primary', digest: { sha256: h2 } }],
      predicateType: 'https://github.com/mattrobenolt/colophon/provenance/v1',
      predicate: { ts: '2026-12-29T01:05:00Z', sealed: 'YWdlLWZha2U=' },
    });

    const postRes = await doInst.fetch(
      new Request('https://colophon.test/api/v1/log/entries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entries: [env1, env2] }),
      }),
    );
    assert.equal(postRes.status, 200);
    const postData = await postRes.json();
    assert.equal(postData.ok, true);
    assert.equal(postData.accepted.length, 2);
    const [id1, id2] = postData.accepted;

    // Archived immutably in R2
    assert.ok(r2.map.has(`v1/entries/${id1}.json`));
    assert.ok(r2.map.has(`v1/entries/${id2}.json`));

    // 3. GET /api/v1/log/entries/:id (full, 12-hex prefix, invalid <12 hex, 404)
    const getPrefix = await doInst.fetch(
      new Request(`https://colophon.test/api/v1/log/entries/${id1.slice(0, 12)}`),
    );
    assert.equal(getPrefix.status, 200);
    assert.match(getPrefix.headers.get('Cache-Control') || '', /immutable/u);
    assert.equal((await getPrefix.json()).id, id1);

    const getShort = await doInst.fetch(
      new Request('https://colophon.test/api/v1/log/entries/abcd'),
    );
    assert.equal(getShort.status, 400);

    const getMiss = await doInst.fetch(
      new Request(`https://colophon.test/api/v1/log/entries/${'f'.repeat(12)}`),
    );
    assert.equal(getMiss.status, 404);

    // 4. R2 fallback when evicted from DO SQLite
    sql.db.prepare('DELETE FROM entries WHERE id = ?').run(id2);
    const r2Hit = await doInst.fetch(
      new Request(`https://colophon.test/api/v1/log/entries/${id2}`),
    );
    assert.equal(r2Hit.status, 200);
    assert.equal((await r2Hit.json()).id, id2);

    // 5. POST /api/v1/index/retrieve (hashes, session suffix, reject wildcards / empty / signer)
    const byHash = await doInst.fetch(
      new Request('https://colophon.test/api/v1/index/retrieve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hashes: [h1] }),
      }),
    );
    assert.equal(byHash.status, 200);
    assert.equal((await byHash.json()).results[h1][0].id, id1);

    const bySuffix = await doInst.fetch(
      new Request('https://colophon.test/api/v1/index/retrieve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session: '112233445566' }),
      }),
    );
    assert.equal(bySuffix.status, 200);
    assert.equal((await bySuffix.json()).entries[0].id, id1);

    for (const bad of [
      {},
      { hashes: [] },
      { signer: 'SHA256:abc' },
      { session: '%' },
      { session: 'short' },
    ]) {
      const badRes = await doInst.fetch(
        new Request('https://colophon.test/api/v1/index/retrieve', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(bad),
        }),
      );
      assert.equal(badRes.status, 400, `expected 400 for ${JSON.stringify(bad)}`);
    }

    // 6. GET /api/v1/log/recent is 404 by default, 200 with DEBUG_FEED=1
    const recentOff = await doInst.fetch(new Request('https://colophon.test/api/v1/log/recent'));
    assert.equal(recentOff.status, 404);

    env.DEBUG_FEED = '1';
    const recentOn = await doInst.fetch(new Request('https://colophon.test/api/v1/log/recent'));
    assert.equal(recentOn.status, 200);
    assert.equal((await recentOn.json()).entries.length, 1);
  } finally {
    fs.rmSync(key.dir, { recursive: true, force: true });
    sql.db.close();
  }
});
