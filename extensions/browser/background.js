/**
 * Colophon browser extension background worker.
 *
 * - Batches POST /api/v1/index/retrieve { hashes } to the configured ledger.
 * - Verifies each returned DSSE entry's SSHSIG signature cryptographically (WebCrypto).
 * - Fetches and caches https://github.com/<author>.keys in memory (1h TTL) to bind
 *   the verified signer key to the artifact author.
 */

import {
  bytesToBase64,
  canonicalJson,
  parseSshPubkeyLine,
  sha256Hex,
  verifyDsseEnvelope,
} from './sshsig.js';

const DEFAULT_SERVER_URL = 'https://colophon.m-a8f.workers.dev';
const GITHUB_KEYS_TTL_MS = 60 * 60 * 1000;
const GITHUB_KEYS_ERROR_TTL_MS = 60 * 1000;
const RETRIEVE_BATCH_MAX = 100;
const BATCH_WINDOW_MS = 20;
const MAX_ENTRIES_PER_HASH = 20;
const MAX_CACHE_ENTRIES = 2000;
const HEX64 = /^[0-9a-f]{64}$/u;
const AUTHOR_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/u;

function storageGet(defaults) {
  if (globalThis.browser?.storage?.local) {
    return globalThis.browser.storage.local.get(defaults);
  }
  return new Promise((resolve) => {
    chrome.storage.local.get(defaults, resolve);
  });
}

function normalizeServerUrl(raw) {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!value) return DEFAULT_SERVER_URL;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return DEFAULT_SERVER_URL;
    return value.replace(/\/+$/u, '');
  } catch {
    return DEFAULT_SERVER_URL;
  }
}

async function getConfig() {
  let stored = {};
  try {
    stored = await storageGet({ serverUrl: DEFAULT_SERVER_URL });
  } catch {
    stored = {};
  }
  return { serverUrl: normalizeServerUrl(stored?.serverUrl) };
}

function cacheSet(cache, key, value, max = MAX_CACHE_ENTRIES) {
  if (!cache.has(key) && cache.size >= max) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
}

// ---------------------------------------------------------------------------
// GitHub SSH public key cache (1h TTL, in-memory)
// ---------------------------------------------------------------------------

// Lowercase login -> { expiresAt, keys: Set<string>|null, error: string|null }.
const githubKeysCache = new Map();
const githubKeysInFlight = new Map();

function keyLineToNorm(line) {
  const parsed = parseSshPubkeyLine(line);
  return `${parsed.keyType} ${bytesToBase64(parsed.blob)}`;
}

function addKeyLines(keys, text) {
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    try {
      keys.add(keyLineToNorm(line));
    } catch {
      // Ignore malformed lines from upstream.
    }
  }
}

function addSigningKeys(keys, items) {
  if (!Array.isArray(items)) return;
  for (const item of items) {
    if (item && typeof item.key === 'string') {
      try {
        keys.add(keyLineToNorm(item.key));
      } catch {
        // Ignore malformed key entries.
      }
    }
  }
}

function getGithubKeys(author) {
  const login = String(author || '').trim();
  if (!AUTHOR_RE.test(login)) return { ok: false, error: 'invalid author' };
  const cacheKey = login.toLowerCase();

  const cached = githubKeysCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.error ? { ok: false, error: cached.error } : { ok: true, keys: cached.keys };
  }

  if (githubKeysInFlight.has(cacheKey)) {
    return githubKeysInFlight.get(cacheKey);
  }

  const promise = (async () => {
    try {
      const res = await fetch(`https://github.com/${encodeURIComponent(login)}.keys`, {
        credentials: 'omit',
        cache: 'no-store',
        headers: { Accept: 'text/plain' },
      });
      if (res.status === 404) {
        const keys = new Set();
        githubKeysCache.set(cacheKey, {
          expiresAt: Date.now() + GITHUB_KEYS_TTL_MS,
          keys,
          error: null,
        });
        return { ok: true, keys };
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const keys = new Set();
      addKeyLines(keys, await res.text());
      // Also check dedicated GitHub SSH signing keys (best-effort).
      try {
        const sRes = await fetch(
          `https://api.github.com/users/${encodeURIComponent(login)}/ssh_signing_keys`,
          {
            credentials: 'omit',
            cache: 'no-store',
            headers: { Accept: 'application/vnd.github+json' },
          },
        );
        if (sRes.ok) addSigningKeys(keys, await sRes.json());
      } catch {
        // Non-fatal: auth keys from .keys already populated.
      }
      githubKeysCache.set(cacheKey, {
        expiresAt: Date.now() + GITHUB_KEYS_TTL_MS,
        keys,
        error: null,
      });
      return { ok: true, keys };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      githubKeysCache.set(cacheKey, {
        expiresAt: Date.now() + GITHUB_KEYS_ERROR_TTL_MS,
        keys: null,
        error: message,
      });
      return { ok: false, error: message };
    } finally {
      githubKeysInFlight.delete(cacheKey);
    }
  })();

  githubKeysInFlight.set(cacheKey, promise);
  return promise;
}

// ---------------------------------------------------------------------------
// Entry verification
// ---------------------------------------------------------------------------

// Canonical envelope id -> verified core result.
const entryCache = new Map();

async function verifyEntryCore(entry) {
  if (!entry || typeof entry !== 'object') return { ok: false, error: 'invalid entry' };
  const envelope = entry.envelope;
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { ok: false, error: 'missing envelope' };
  }

  let computedId;
  try {
    computedId = await sha256Hex(canonicalJson(envelope));
  } catch {
    return { ok: false, error: 'unserializable envelope' };
  }
  if (typeof entry.id === 'string' && entry.id.toLowerCase() !== computedId) {
    return { ok: false, error: 'entry id mismatch' };
  }

  const cached = entryCache.get(computedId);
  if (cached) return cached;

  let verified;
  try {
    verified = await verifyDsseEnvelope(envelope);
  } catch (err) {
    verified = { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  if (!verified.ok) {
    const failure = { ok: false, error: verified.error };
    cacheSet(entryCache, computedId, failure);
    return failure;
  }

  const predicate = verified.statement.predicate;
  const rawExt = predicate.ext && typeof predicate.ext === 'object' ? predicate.ext : null;
  const ext = rawExt
    ? Object.fromEntries(
        Object.entries(rawExt)
          .filter(
            ([, v]) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean',
          )
          .slice(0, 8),
      )
    : null;
  const result = {
    ok: true,
    id: verified.id,
    ts: typeof predicate.ts === 'string' ? predicate.ts : String(predicate.ts),
    ingestedAt: typeof entry.ingestedAt === 'string' ? entry.ingestedAt : null,
    sealed: Boolean(predicate.sealed),
    ext: ext && Object.keys(ext).length > 0 ? ext : null,
    signer: verified.signer,
    keyType: verified.keyType,
    keyIdentity: verified.keyIdentity,
    hashes: verified.hashes,
  };
  cacheSet(entryCache, computedId, result);
  return result;
}

async function verifyEntryForAuthor(entry, hash, author) {
  const core = await verifyEntryCore(entry);
  if (!core.ok) return null;
  if (!Array.isArray(core.hashes) || !core.hashes.includes(hash)) return null;

  const login = typeof author === 'string' ? author.trim() : '';
  const authorValid = AUTHOR_RE.test(login);

  let keyMatch = null;
  let keyStatus = 'no-author';

  if (authorValid) {
    if (core.keyIdentity) {
      const lookup = await getGithubKeys(login);
      if (lookup.ok) {
        const candidate = `${core.keyIdentity.keyType} ${core.keyIdentity.blobB64}`;
        keyMatch = lookup.keys.has(candidate);
        keyStatus = keyMatch ? 'verified' : 'mismatch';
      } else {
        keyMatch = null;
        keyStatus = 'check-failed';
      }
    } else {
      keyMatch = false;
      keyStatus = 'non-ssh';
    }
  }

  return {
    id: core.id,
    ts: core.ts,
    ingestedAt: core.ingestedAt,
    sealed: core.sealed,
    ext: core.ext,
    signer: core.signer,
    keyType: core.keyType,
    author: authorValid ? login : null,
    keyMatch,
    keyStatus,
  };
}

// ---------------------------------------------------------------------------
// Batched /api/v1/index/retrieve
// ---------------------------------------------------------------------------

async function retrieveHashes(serverUrl, hashes) {
  try {
    const res = await fetch(`${serverUrl}/api/v1/index/retrieve`, {
      method: 'POST',
      credentials: 'omit',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ hashes }),
    });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    const data = await res.json();
    if (
      !data ||
      typeof data !== 'object' ||
      !data.results ||
      typeof data.results !== 'object' ||
      Array.isArray(data.results)
    ) {
      return { ok: false, error: 'invalid retrieve response' };
    }
    return { ok: true, results: data.results };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

let pendingBatch = [];
let batchTimer = null;

function enqueueLookup(items) {
  return new Promise((resolve) => {
    pendingBatch.push({ items: Array.isArray(items) ? items : [], resolve });
    if (batchTimer !== null) return;
    batchTimer = setTimeout(() => {
      batchTimer = null;
      const batch = pendingBatch;
      pendingBatch = [];
      flushBatch(batch).catch((err) => {
        const error = err instanceof Error ? err.message : String(err);
        for (const request of batch) request.resolve({ ok: false, error });
      });
    }, BATCH_WINDOW_MS);
  });
}

async function flushBatch(batch) {
  const itemsByRequest = batch.map((request) => request.items);
  const uniqueHashes = new Set();
  for (const items of itemsByRequest) {
    for (const item of items) {
      if (!item || typeof item !== 'object') continue;
      const hash = typeof item.hash === 'string' ? item.hash.toLowerCase() : '';
      if (HEX64.test(hash)) uniqueHashes.add(hash);
    }
  }

  const hashList = [...uniqueHashes];
  // Hash -> entries[].
  const mergedEntries = new Map();

  if (hashList.length > 0) {
    const { serverUrl } = await getConfig();
    for (let i = 0; i < hashList.length; i += RETRIEVE_BATCH_MAX) {
      const chunk = hashList.slice(i, i + RETRIEVE_BATCH_MAX);
      const response = await retrieveHashes(serverUrl, chunk);
      if (!response.ok) throw new Error(response.error || 'retrieve failed');
      for (const [hash, entries] of Object.entries(response.results)) {
        if (!Array.isArray(entries)) continue;
        const norm = hash.toLowerCase();
        if (!HEX64.test(norm)) continue;
        const list = mergedEntries.get(norm) || [];
        list.push(...entries);
        mergedEntries.set(norm, list);
      }
    }
  }

  const responses = await Promise.all(
    itemsByRequest.map(async (items) => {
      const results = {};
      await Promise.all(
        items.map(async (item) => {
          if (!item || typeof item !== 'object') return;
          if (typeof item.id !== 'string' && typeof item.id !== 'number') return;
          const resultKey = String(item.id);
          const hash = typeof item.hash === 'string' ? item.hash.toLowerCase() : '';
          if (!HEX64.test(hash)) {
            results[resultKey] = [];
            return;
          }
          const entries = mergedEntries.get(hash) || [];
          const verified = [];
          const seen = new Set();
          for (const entry of entries.slice(0, MAX_ENTRIES_PER_HASH)) {
            let result = null;
            try {
              result = await verifyEntryForAuthor(entry, hash, item.author);
            } catch {
              result = null;
            }
            if (result && !seen.has(result.id)) {
              seen.add(result.id);
              verified.push(result);
            }
          }
          results[resultKey] = verified;
        }),
      );
      return { ok: true, results };
    }),
  );

  for (let i = 0; i < batch.length; i++) {
    batch[i].resolve(responses[i]);
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== 'object' || message.type !== 'colophon:lookup') {
    return false;
  }
  enqueueLookup(message.items).then(
    (response) => sendResponse(response),
    (err) => sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
  );
  return true;
});
