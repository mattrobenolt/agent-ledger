/**
 * Durable Object backed by Cloudflare DO SQLite (for indexed queries)
 * + R2 (for immutable, content-addressed DSSE entry archival).
 */

import { type KeyCache } from "./keys.ts";
import { validateAndVerifyDsse, type DsseEnvelope } from "./dsse.ts";

export interface Env {
  LEDGER: DurableObjectNamespace;
  ARCHIVE: R2Bucket;
}

export interface LogEntry {
  id: string;
  envelope: DsseEnvelope;
  ingestedAt: string;
}

const HEX64 = /^[0-9a-f]{64}$/;

export class LedgerDO {
  private readonly state: DurableObjectState;
  private readonly env: Env;
  private sql: SqlStorage;
  private initialized = false;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS entries (
        id            TEXT PRIMARY KEY,
        primary_hash  TEXT NOT NULL,
        alias_of      TEXT,
        kind          TEXT NOT NULL,
        principal     TEXT NOT NULL,
        agent         TEXT NOT NULL,
        agent_name    TEXT,
        model         TEXT,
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
      CREATE INDEX IF NOT EXISTS idx_entries_principal ON entries(principal, ts DESC);
      CREATE INDEX IF NOT EXISTS idx_entries_ts ON entries(ts DESC);

      CREATE TABLE IF NOT EXISTS key_cache (
        principal  TEXT PRIMARY KEY,
        keys_json  TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
    `);
    this.initialized = true;
  }

  private keyCache(): KeyCache {
    return {
      get: (principal: string) => {
        const now = Math.floor(Date.now() / 1000);
        const rows = this.sql
          .exec("SELECT keys_json, expires_at FROM key_cache WHERE principal = ?", principal)
          .toArray();
        if (rows.length === 0) return null;
        const row = rows[0] as { keys_json: string; expires_at: number };
        if (row.expires_at < now) return null;
        return JSON.parse(row.keys_json) as string[];
      },
      set: (principal: string, keys: string[], ttlSeconds: number) => {
        const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
        this.sql.exec(
          `INSERT INTO key_cache (principal, keys_json, expires_at) VALUES (?, ?, ?)
           ON CONFLICT(principal) DO UPDATE SET keys_json = excluded.keys_json, expires_at = excluded.expires_at`,
          principal,
          JSON.stringify(keys),
          expiresAt,
        );
      },
    };
  }

  private async ingestOne(envelope: DsseEnvelope): Promise<{ ok: boolean; id?: string; error?: string }> {
    const check = await validateAndVerifyDsse(envelope, this.keyCache());
    if (!check.ok) return { ok: false, error: check.error };

    const { id, statement, hashes } = check;
    const pred = statement.predicate;
    const envelopeJson = JSON.stringify(envelope);
    const ingestedAt = new Date().toISOString();

    if (this.env.ARCHIVE) {
      await this.env.ARCHIVE.put(`v1/entries/${id}.json`, envelopeJson, {
        httpMetadata: { contentType: "application/json; charset=utf-8" },
      });
    }

    this.sql.exec(
      `INSERT OR IGNORE INTO entries (
         id, primary_hash, alias_of, kind, principal, agent, agent_name,
         model, session_id, ts, envelope_json, ingested_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      hashes[0],
      pred.aliasOf ?? null,
      pred.kind,
      pred.actor.principal,
      pred.actor.agent,
      pred.actor.name ?? null,
      pred.actor.model ?? null,
      pred.actor.session,
      pred.ts,
      envelopeJson,
      ingestedAt,
    );

    for (const h of new Set(hashes)) {
      this.sql.exec("INSERT OR IGNORE INTO key_index (lookup_hash, entry_id) VALUES (?, ?)", h, id);
    }

    return { ok: true, id };
  }

  private lookupHash(hash: string): LogEntry[] {
    if (!HEX64.test(hash)) return [];
    const seenIds = new Set<string>();
    const results: LogEntry[] = [];
    const queue: string[] = [hash];
    const visited = new Set<string>();

    while (queue.length > 0 && visited.size < 16) {
      const cur = queue.shift()!;
      if (visited.has(cur)) continue;
      visited.add(cur);

      const rows = this.sql
        .exec(
          `SELECT e.id, e.alias_of, e.envelope_json, e.ingested_at
           FROM key_index k
           JOIN entries e ON e.id = k.entry_id
           WHERE k.lookup_hash = ?
           ORDER BY e.ts DESC`,
          cur,
        )
        .toArray() as Array<{ id: string; alias_of: string | null; envelope_json: string; ingested_at: string }>;

      for (const r of rows) {
        if (!seenIds.has(r.id)) {
          seenIds.add(r.id);
          results.push({
            id: r.id,
            envelope: JSON.parse(r.envelope_json) as DsseEnvelope,
            ingestedAt: r.ingested_at,
          });
        }
        if (r.alias_of && !visited.has(r.alias_of)) {
          queue.push(r.alias_of);
        }
      }
    }

    return results;
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "POST" && path === "/api/v1/log/entries") {
      const body = (await request.json()) as { entries?: DsseEnvelope[] } | DsseEnvelope;
      const list = "entries" in body && Array.isArray(body.entries) ? body.entries : [body as DsseEnvelope];
      if (list.length > 100) {
        return jsonResponse({ error: "max 100 entries per request" }, 400);
      }
      const accepted: string[] = [];
      const rejected: Array<{ error: string }> = [];
      for (const env of list) {
        const res = await this.ingestOne(env);
        if (res.ok && res.id) accepted.push(res.id);
        else rejected.push({ error: res.error ?? "unknown error" });
      }
      const status = accepted.length === 0 && rejected.length > 0 ? 400 : 200;
      return jsonResponse({ ok: rejected.length === 0, accepted, rejected }, status);
    }

    if (request.method === "GET" && path.startsWith("/api/v1/log/entries/")) {
      const id = decodeURIComponent(path.slice("/api/v1/log/entries/".length)).toLowerCase();
      const rows = this.sql
        .exec("SELECT id, envelope_json, ingested_at FROM entries WHERE id = ? LIMIT 1", id)
        .toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;
      if (rows.length === 0) return jsonResponse({ error: "not found" }, 404);
      const r = rows[0];
      return jsonResponse(
        { id: r.id, envelope: JSON.parse(r.envelope_json), ingestedAt: r.ingested_at },
        200,
        { "Cache-Control": "public, max-age=31536000, immutable" },
      );
    }

    if (request.method === "POST" && path === "/api/v1/index/retrieve") {
      const body = (await request.json()) as {
        hashes?: string[];
        session?: string;
        principal?: string;
        name?: string;
        kind?: string;
        limit?: number;
      };

      if (Array.isArray(body.hashes)) {
        const results: Record<string, LogEntry[]> = {};
        for (const h of body.hashes.slice(0, 100)) {
          const norm = String(h).toLowerCase();
          const found = this.lookupHash(norm);
          if (found.length > 0) results[norm] = found;
        }
        return jsonResponse({ results });
      }

      const clauses: string[] = [];
      const args: unknown[] = [];
      if (body.session) {
        clauses.push("(session_id = ? OR session_id LIKE ?)");
        args.push(body.session, body.session + "%");
      }
      if (body.principal) {
        clauses.push("principal = ?");
        args.push(body.principal);
      }
      if (body.name) {
        clauses.push("agent_name = ?");
        args.push(body.name);
      }
      if (body.kind) {
        clauses.push("kind = ?");
        args.push(body.kind);
      }
      const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
      const limit = Math.min(Number(body.limit || 50), 200);
      args.push(limit);

      const rows = this.sql
        .exec(`SELECT id, envelope_json, ingested_at FROM entries ${where} ORDER BY ts DESC LIMIT ?`, ...args)
        .toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;

      return jsonResponse({
        entries: rows.map((r) => ({ id: r.id, envelope: JSON.parse(r.envelope_json), ingestedAt: r.ingested_at })),
      });
    }

    if (request.method === "GET" && path === "/api/v1/log/recent") {
      const limit = Math.min(Number(url.searchParams.get("limit") || 50), 200);
      const kind = url.searchParams.get("kind");
      const rows = (
        kind
          ? this.sql.exec("SELECT id, envelope_json, ingested_at FROM entries WHERE kind = ? ORDER BY ts DESC LIMIT ?", kind, limit)
          : this.sql.exec("SELECT id, envelope_json, ingested_at FROM entries ORDER BY ts DESC LIMIT ?", limit)
      ).toArray() as Array<{ id: string; envelope_json: string; ingested_at: string }>;
      return jsonResponse({
        entries: rows.map((r) => ({ id: r.id, envelope: JSON.parse(r.envelope_json), ingestedAt: r.ingested_at })),
      });
    }

    return jsonResponse({ error: "not found" }, 404);
  }
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      ...extraHeaders,
    },
  });
}
