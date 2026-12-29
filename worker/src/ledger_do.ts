/**
 * Durable Object backed by Cloudflare DO SQLite (direct exact-match index)
 * + R2 (immutable, content-addressed DSSE entry archive).
 *
 * Security invariants:
 * - No public /recent feed in production (DEBUG_FEED=1 only).
 * - No by-signer listing or empty {} queries on /api/v1/index/retrieve.
 * - No server-side relation traversal (clients traverse same-signer relations locally).
 */

import {
  SSHSIG_NAMESPACE,
  SUPPORTED_ALGORITHMS,
  validateAndVerifyDsse,
  type DsseEnvelope,
} from './dsse.ts';

export interface Env {
  LEDGER: DurableObjectNamespace;
  ARCHIVE: R2Bucket;
  DEBUG_FEED?: string;
}

export interface LogEntry {
  id: string;
  envelope: DsseEnvelope;
  ingestedAt: string;
}

const HEX64 = /^[0-9a-f]{64}$/u;

export class LedgerDO {
  private readonly env: Env;
  private sql: SqlStorage;
  private initialized = false;

  constructor(state: DurableObjectState, env: Env) {
    this.env = env;
    this.sql = state.storage.sql;
  }

  private ensureSchema(): void {
    if (this.initialized) return;

    const cols = this.sql
      .exec('PRAGMA table_info(entries)')
      .toArray()
      .map((r) => String((r as { name: string }).name));
    if (cols.length > 0 && !cols.includes('signer')) {
      this.sql.exec(
        'DROP TABLE IF EXISTS key_index; DROP TABLE IF EXISTS entries; DROP TABLE IF EXISTS key_cache;',
      );
    }

    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS entries (
        id            TEXT PRIMARY KEY,
        primary_hash  TEXT NOT NULL,
        signer        TEXT NOT NULL,
        session_id    TEXT NOT NULL,
        ts            TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        ingested_at   TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS key_index (
        lookup_hash TEXT NOT NULL,
        entry_id    TEXT NOT NULL,
        PRIMARY KEY (lookup_hash, entry_id)
      );

      CREATE INDEX IF NOT EXISTS idx_entries_session ON entries(session_id, ts DESC);
      CREATE INDEX IF NOT EXISTS idx_entries_ts ON entries(ts DESC);
    `);
    this.initialized = true;
  }

  private async ingestBatch(
    list: DsseEnvelope[],
  ): Promise<{ accepted: string[]; rejected: Array<{ error: string }> }> {
    const accepted: string[] = [];
    const rejected: Array<{ error: string }> = [];
    const checks = await Promise.all(list.map((env) => validateAndVerifyDsse(env)));
    const r2Puts: Array<Promise<unknown>> = [];
    const ingestedAt = new Date().toISOString();

    for (let i = 0; i < checks.length; i += 1) {
      const check = checks[i];
      if (!check.ok) {
        rejected.push({ error: check.error });
        continue;
      }
      const env = list[i];
      const { id, statement, hashes, signer } = check;
      const existing = this.sql.exec('SELECT 1 FROM entries WHERE id = ? LIMIT 1', id).toArray();
      if (existing.length > 0) {
        accepted.push(id);
        continue;
      }

      const pred = statement.predicate;
      const envelopeJson = JSON.stringify(env);

      if (this.env.ARCHIVE) {
        r2Puts.push(
          this.env.ARCHIVE.put(`v1/entries/${id}.json`, envelopeJson, {
            httpMetadata: { contentType: 'application/json; charset=utf-8' },
          }),
        );
      }

      this.sql.exec(
        `INSERT OR IGNORE INTO entries (
           id, primary_hash, signer, session_id, ts, envelope_json, ingested_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        id,
        hashes[0],
        signer,
        pred.session ?? '',
        pred.ts,
        envelopeJson,
        ingestedAt,
      );

      for (const h of new Set(hashes)) {
        this.sql.exec(
          'INSERT OR IGNORE INTO key_index (lookup_hash, entry_id) VALUES (?, ?)',
          h,
          id,
        );
      }
      accepted.push(id);
    }

    if (r2Puts.length > 0) {
      await Promise.all(r2Puts);
    }
    return { accepted, rejected };
  }

  /** Direct matches only — no server-side relation traversal. */
  private lookupHashDirect(hash: string): LogEntry[] {
    if (!HEX64.test(hash)) return [];
    const rows = this.sql
      .exec(
        `SELECT e.id, e.envelope_json, e.ingested_at
         FROM key_index k
         JOIN entries e ON e.id = k.entry_id
         WHERE k.lookup_hash = ?
         ORDER BY e.ts DESC`,
        hash,
      )
      .toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;

    return rows.map((r) => ({
      id: r.id,
      envelope: JSON.parse(r.envelope_json) as DsseEnvelope,
      ingestedAt: r.ingested_at,
    }));
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'POST' && path === '/api/v1/log/entries') {
      const body = (await request.json()) as { entries?: DsseEnvelope[] } | DsseEnvelope;
      const list =
        'entries' in body && Array.isArray(body.entries) ? body.entries : [body as DsseEnvelope];
      if (list.length > 100) {
        return jsonResponse({ error: 'max 100 entries per request' }, 400);
      }
      const { accepted, rejected } = await this.ingestBatch(list);
      const status = accepted.length === 0 && rejected.length > 0 ? 400 : 200;
      return jsonResponse({ ok: rejected.length === 0, accepted, rejected }, status);
    }

    if (request.method === 'GET' && path === '/api/v1/info') {
      return jsonResponse({
        service: 'colophon',
        version: 1,
        namespace: SSHSIG_NAMESPACE,
        algorithms: SUPPORTED_ALGORITHMS,
      });
    }

    if (request.method === 'GET' && path.startsWith('/api/v1/log/entries/')) {
      const id = decodeURIComponent(path.slice('/api/v1/log/entries/'.length)).toLowerCase();
      if (!/^[0-9a-f]{12,64}$/u.test(id)) {
        return jsonResponse({ error: 'entry id must be 12..64 lowercase hex characters' }, 400);
      }
      const rows = (
        id.length === 64
          ? this.sql.exec(
              'SELECT id, envelope_json, ingested_at FROM entries WHERE id = ? LIMIT 1',
              id,
            )
          : this.sql.exec(
              'SELECT id, envelope_json, ingested_at FROM entries WHERE id LIKE ? LIMIT 2',
              id + '%',
            )
      ).toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;
      if (rows.length > 1) {
        return jsonResponse({ error: 'ambiguous entry id prefix; provide more characters' }, 409);
      }
      if (rows.length === 1) {
        const r = rows[0];
        return jsonResponse(
          { id: r.id, envelope: JSON.parse(r.envelope_json), ingestedAt: r.ingested_at },
          200,
          { 'Cache-Control': 'public, max-age=31536000, immutable' },
        );
      }
      // Fallback to immutable R2 archive (full 64-hex IDs only)
      if (this.env.ARCHIVE && HEX64.test(id)) {
        const obj = await this.env.ARCHIVE.get(`v1/entries/${id}.json`);
        if (obj) {
          const envelope = (await obj.json()) as DsseEnvelope;
          return jsonResponse({ id, envelope, ingestedAt: obj.uploaded.toISOString() }, 200, {
            'Cache-Control': 'public, max-age=31536000, immutable',
          });
        }
      }
      return jsonResponse({ error: 'not found' }, 404);
    }

    if (request.method === 'POST' && path === '/api/v1/index/retrieve') {
      const body = (await request.json()) as {
        hashes?: string[];
        session?: string;
        limit?: number;
      };

      if (Array.isArray(body.hashes) && body.hashes.length > 0) {
        const results: Record<string, LogEntry[]> = {};
        for (const h of body.hashes.slice(0, 100)) {
          const norm = String(h).toLowerCase();
          const found = this.lookupHashDirect(norm);
          if (found.length > 0) results[norm] = found;
        }
        return jsonResponse({ results });
      }

      if (typeof body.session === 'string' && body.session.trim().length > 0) {
        const sid = body.session.trim();
        if (sid.length < 8 || /[%_]/u.test(sid)) {
          return jsonResponse(
            { error: 'session query must be at least 8 chars and contain no wildcards' },
            400,
          );
        }
        const limit = Math.min(Number(body.limit || 50), 200);
        const rows = this.sql
          .exec(
            "SELECT id, envelope_json, ingested_at FROM entries WHERE session_id != '' AND (session_id = ? OR session_id LIKE ? OR session_id LIKE ?) ORDER BY ts DESC LIMIT ?",
            sid,
            sid + '%',
            '%' + sid,
            limit,
          )
          .toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;

        return jsonResponse({
          entries: rows.map((r) => ({
            id: r.id,
            envelope: JSON.parse(r.envelope_json),
            ingestedAt: r.ingested_at,
          })),
        });
      }

      return jsonResponse({ error: 'must provide non-empty hashes[] or session' }, 400);
    }

    if (request.method === 'GET' && path === '/api/v1/log/recent') {
      if (this.env.DEBUG_FEED !== '1') {
        return jsonResponse(
          { error: 'public feed disabled; use POST /api/v1/index/retrieve' },
          404,
        );
      }
      const limit = Math.min(Number(url.searchParams.get('limit') || 50), 200);
      const rows = this.sql
        .exec('SELECT id, envelope_json, ingested_at FROM entries ORDER BY ts DESC LIMIT ?', limit)
        .toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;
      return jsonResponse({
        entries: rows.map((r) => ({
          id: r.id,
          envelope: JSON.parse(r.envelope_json),
          ingestedAt: r.ingested_at,
        })),
      });
    }

    return jsonResponse({ error: 'not found' }, 404);
  }
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      ...extraHeaders,
    },
  });
}
