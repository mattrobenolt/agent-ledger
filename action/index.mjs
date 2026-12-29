/**
 * Colophon GitHub Action — zero-dependency Node 24 verifier for PRs and issues.
 * Hashes PR/issue + commit identifiers, queries Colophon, verifies DSSE SSHSIG
 * signatures against GitHub keys, writes a Job Summary, and optionally labels.
 */

import fs from 'node:fs';
import { verifyDsseEnvelope } from './sshsig.mjs';

const SERVER_URL = (
  process.env.COLOPHON_SERVER_URL || 'https://colophon.m-a8f.workers.dev'
).replace(/\/+$/u, '');
const NAMESPACE_KEY = process.env.COLOPHON_NAMESPACE_KEY || '';
const LABEL = (process.env.COLOPHON_LABEL || '').trim();
const GH_TOKEN = process.env.GITHUB_TOKEN || '';
const EVENT_PATH = process.env.GITHUB_EVENT_PATH || '';
const SUMMARY_PATH = process.env.GITHUB_STEP_SUMMARY || '';
const OUTPUT_PATH = process.env.GITHUB_OUTPUT || '';

async function digestUri(uri) {
  const bytes = new TextEncoder().encode(uri);
  let buf;
  if (NAMESPACE_KEY) {
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(NAMESPACE_KEY),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    buf = await crypto.subtle.sign('HMAC', key, bytes);
  } else {
    buf = await crypto.subtle.digest('SHA-256', bytes);
  }
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const keyCache = new Map();

function normalizeKeyLine(line) {
  const parts = line.trim().split(/\s+/u);
  return parts.length >= 2 ? `${parts[0]} ${parts[1]}` : null;
}

function addKeyLine(keys, line) {
  const normalized = normalizeKeyLine(line);
  if (normalized) keys.add(normalized);
}

async function fetchGithubKeys(login) {
  if (!login) return new Set();
  const k = login.toLowerCase();
  if (keyCache.has(k)) return keyCache.get(k);

  const keys = new Set();

  try {
    const res = await fetch(`https://github.com/${encodeURIComponent(login)}.keys`, {
      headers: { 'User-Agent': 'colophon-action/0.1' },
    });
    if (res.ok) {
      for (const line of (await res.text()).split(/\r?\n/u)) {
        addKeyLine(keys, line);
      }
    }
  } catch {
    // non-fatal
  }

  try {
    const headers = {
      'User-Agent': 'colophon-action/0.1',
      Accept: 'application/vnd.github+json',
    };
    if (GH_TOKEN) headers.Authorization = `Bearer ${GH_TOKEN}`;
    const res = await fetch(
      `https://api.github.com/users/${encodeURIComponent(login)}/ssh_signing_keys`,
      { headers },
    );
    if (res.ok) {
      const items = await res.json();
      const signingKeys = Array.isArray(items) ? items : [];
      for (const item of signingKeys) {
        if (item?.key) addKeyLine(keys, item.key);
      }
    }
  } catch {
    // non-fatal
  }

  keyCache.set(k, keys);
  return keys;
}

async function ghApi(path, init = {}) {
  const headers = {
    'User-Agent': 'colophon-action/0.1',
    Accept: 'application/vnd.github+json',
    ...(GH_TOKEN ? { Authorization: `Bearer ${GH_TOKEN}` } : {}),
    ...init.headers,
  };
  const res = await fetch(`https://api.github.com${path}`, { ...init, headers });
  if (!res.ok) {
    throw new Error(`GitHub API ${path} returned HTTP ${res.status}`);
  }
  return res.json();
}

async function verifyEntries(entries, expectedHashes, authorLogin) {
  const expected = new Set(expectedHashes);
  const authorKeys = authorLogin ? await fetchGithubKeys(authorLogin) : new Set();
  let bestUnverified = null;
  let validClaims = 0;

  for (const item of entries || []) {
    const env = item?.envelope;
    if (!env) continue;
    const res = await verifyDsseEnvelope(env);
    if (!res.ok) continue;
    if (!res.hashes.some((h) => expected.has(h))) continue;

    validClaims += 1;
    const pubkey = env.signatures?.[0]?.keyid || '';
    const normKey = normalizeKeyLine(pubkey) || '';
    const keyMatch = Boolean(authorLogin && normKey && authorKeys.has(normKey));
    const pred = res.statement.predicate || {};
    const ext = pred.ext && typeof pred.ext === 'object' ? pred.ext : {};
    const record = {
      verified: keyMatch,
      sigValid: true,
      id: res.id,
      signer: res.signer,
      ts: pred.ts,
      sealed: Boolean(pred.sealed),
      agent: ext.agent || null,
      model: ext.model || null,
      claims: validClaims,
    };
    if (keyMatch) {
      return record;
    }
    if (!bestUnverified) {
      bestUnverified = record;
    }
  }
  if (bestUnverified) {
    bestUnverified.claims = validClaims;
  }
  return bestUnverified;
}

function formatActor(v) {
  if (!v) return '—';
  const parts = [v.agent, v.model].filter(Boolean);
  return parts.length > 0 ? `\`${parts.join(' · ')}\`` : v.sealed ? '*(sealed)*' : '*(attested)*';
}

function writeOutput(name, value) {
  if (!OUTPUT_PATH) return;
  fs.appendFileSync(OUTPUT_PATH, `${name}=${value}\n`, 'utf8');
}

async function main() {
  if (!EVENT_PATH || !fs.existsSync(EVENT_PATH)) {
    throw new Error('GITHUB_EVENT_PATH is not set or missing');
  }
  const event = JSON.parse(fs.readFileSync(EVENT_PATH, 'utf8'));
  const repoFull = (event.repository?.full_name || '').toLowerCase();
  const pr = event.pull_request || null;
  const issue = pr ? null : event.issue || null;
  const subjectObj = pr || issue;

  if (!repoFull || !subjectObj) {
    console.log('Colophon action: no pull_request or issue in event payload, skipping.');
    writeOutput('attested', 'false');
    writeOutput('verified_commits', '0');
    writeOutput('total_commits', '0');
    return;
  }

  const kind = pr ? 'pr' : 'issue';
  const number = subjectObj.number;
  const nodeId = subjectObj.node_id || '';
  const author = subjectObj.user?.login || '';

  const targets = [];
  const mainHashes = [await digestUri(`github:${kind}:${repoFull}#${number}`)];
  if (nodeId) mainHashes.unshift(await digestUri(`github:node:${nodeId}`));
  targets.push({
    label: `${kind.toUpperCase()} #${number}`,
    author,
    hashes: mainHashes,
  });

  let commits = [];
  if (pr) {
    try {
      commits = await ghApi(`/repos/${repoFull}/pulls/${number}/commits?per_page=100`);
    } catch (err) {
      console.warn(`Could not fetch PR commits: ${err.message}`);
    }
    for (const c of commits) {
      const sha = c.sha;
      const cAuthor = c.author?.login || '';
      targets.push({
        label: `\`${sha.slice(0, 8)}\` ${(c.commit?.message || '').split('\n')[0].slice(0, 60)}`,
        author: cAuthor,
        hashes: [await digestUri(`git:commit:${sha.toLowerCase()}`)],
        isCommit: true,
      });
    }
  }

  const allHashes = [...new Set(targets.flatMap((t) => t.hashes))].slice(0, 100);
  const resp = await fetch(`${SERVER_URL}/api/v1/index/retrieve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'colophon-action/0.1' },
    body: JSON.stringify({ hashes: allHashes }),
  });
  if (!resp.ok) {
    throw new Error(`Colophon retrieve failed: HTTP ${resp.status}`);
  }
  const { results = {} } = await resp.json();

  const rows = [];
  let anyAttested = false;
  let verifiedCommits = 0;

  for (const t of targets) {
    const matchedEntries = t.hashes.flatMap((h) => results[h] || []);
    const v = await verifyEntries(matchedEntries, t.hashes, t.author);
    if (v?.verified) {
      anyAttested = true;
      if (t.isCommit) verifiedCommits += 1;
    }
    const status = v
      ? v.verified
        ? `✓ Verified (@${t.author})`
        : t.author
          ? '⚠ Signed (key mismatch)'
          : '⚠ Signed (no GitHub author)'
      : '— Unattested';
    rows.push(
      `| ${t.label} | ${status} | ${formatActor(v)} | ${v ? `\`${v.id.slice(0, 12)}\`` : '—'} |`,
    );
  }

  const summary = [
    '## Colophon Provenance',
    '',
    '| Artifact | Status | Tool / Model | Entry |',
    '|---|---|---|---|',
    ...rows,
    '',
    `Verified against \`${SERVER_URL}\`.`,
  ].join('\n');

  console.log(summary);
  if (SUMMARY_PATH) {
    fs.appendFileSync(SUMMARY_PATH, summary + '\n', 'utf8');
  }

  writeOutput('attested', anyAttested ? 'true' : 'false');
  writeOutput('verified_commits', String(verifiedCommits));
  writeOutput('total_commits', String(commits.length));

  if (anyAttested && LABEL && GH_TOKEN) {
    try {
      await ghApi(`/repos/${repoFull}/issues/${number}/labels`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ labels: [LABEL] }),
      });
      console.log(`Applied label: ${LABEL}`);
    } catch (err) {
      console.warn(`Could not apply label ${LABEL}: ${err.message}`);
    }
  }
}

try {
  await main();
} catch (err) {
  console.error(err);
  process.exit(1);
}
