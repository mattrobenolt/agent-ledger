/**
 * Minimal, server-rendered HTML pages for Colophon (2005-simple web).
 * - GET /         Lookup CTA + plain explanation of Colophon
 * - GET /e/:id    Deep-linkable, shareable view of a single attestation
 * - GET /docs     Plain HTML API reference + OpenAPI 3.1 link
 */

import { decodeStatement, SSHSIG_NAMESPACE, SUPPORTED_ALGORITHMS } from './dsse.ts';
import type { LogEntry } from './ledger_do.ts';

const BASE_CSS = `
  :root { color-scheme: light dark; }
  body {
    max-width: 720px;
    margin: 40px auto;
    padding: 0 18px 64px;
    font: 14px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    color: CanvasText;
    background: Canvas;
  }
  code, pre, input, .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  header { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 28px; border-bottom: 1px solid color-mix(in srgb, CanvasText 15%, transparent); padding-bottom: 12px; }
  header h1 { font-size: 18px; margin: 0; }
  header h1 a { color: inherit; text-decoration: none; }
  nav { display: flex; gap: 14px; font-size: 13px; }
  a { color: LinkText; }
  h2 { font-size: 15px; margin: 28px 0 8px; }
  p { margin: 8px 0 12px; }
  .muted { opacity: 0.68; font-size: 13px; }
  form { display: flex; gap: 8px; margin: 12px 0 8px; }
  input[type="text"] {
    flex: 1;
    padding: 8px 10px;
    font-size: 13px;
    border: 1px solid color-mix(in srgb, CanvasText 28%, transparent);
    border-radius: 4px;
    background: transparent;
    color: inherit;
  }
  button {
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    border: 1px solid color-mix(in srgb, CanvasText 28%, transparent);
    border-radius: 4px;
    background: color-mix(in srgb, CanvasText 10%, transparent);
    color: inherit;
  }
  .examples { font-size: 12px; margin-bottom: 16px; }
  .examples a { margin-right: 10px; }
  table.kv { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 13px; }
  table.kv th, table.kv td { text-align: left; padding: 6px 8px; border-bottom: 1px solid color-mix(in srgb, CanvasText 12%, transparent); vertical-align: top; }
  table.kv th { width: 110px; opacity: 0.68; font-weight: 500; white-space: nowrap; }
  table.kv td { word-break: break-all; }
  .box { border: 1px solid color-mix(in srgb, CanvasText 18%, transparent); border-radius: 4px; padding: 12px 14px; margin: 12px 0; }
  pre { overflow-x: auto; padding: 10px 12px; border: 1px solid color-mix(in srgb, CanvasText 15%, transparent); border-radius: 4px; font-size: 12px; line-height: 1.45; }
  footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid color-mix(in srgb, CanvasText 15%, transparent); font-size: 12px; opacity: 0.7; }
`;

function esc(s: string): string {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function layout(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${esc(title)}</title>
<style>${BASE_CSS}</style>
</head>
<body>
<header>
  <h1><a href="/">colophon</a></h1>
  <nav>
    <a href="/">Lookup</a>
    <a href="/docs">API Docs</a>
    <a href="/api/v1/openapi.json">OpenAPI</a>
    <a href="https://github.com/mattrobenolt/colophon">GitHub</a>
  </nav>
</header>
${body}
<footer>
  DSSE + in-toto Statement v1 · <a href="/api/v1/info">/api/v1/info</a>
</footer>
</body>
</html>`;
}

export const HOME_HTML = layout(
  'Colophon — Provenance Lookup',
  `
<form id="lookup">
  <input id="q" type="text" placeholder="Entry ID, commit SHA, GitHub PR/issue URL, owner/repo#num, or URI" autofocus />
  <button type="submit">Lookup</button>
</form>
<div class="examples muted">
  Examples:
  <a href="/e/d370e000ec39">entry d370e000ec39</a>
  <a href="#q=https%3A%2F%2Fgithub.com%2Fmattrobenolt%2Fcolophon%2Fpull%2F3" class="ex" data-q="https://github.com/mattrobenolt/colophon/pull/3">PR #3</a>
  <a href="#q=ecd3d5dded35743c4420e4e83d25e0f4b6a15e7f" class="ex" data-q="ecd3d5dded35743c4420e4e83d25e0f4b6a15e7f">commit ecd3d5d</a>
</div>
<div id="status" class="muted mono"></div>
<div id="results"></div>

<h2>What is Colophon?</h2>
<p>
  When coding agents open pull requests, file issues, and push commits under your personal account,
  attribution gets lost. Coworkers assume you hold the context, and you have no way to trace an
  artifact back to the agent session that created it.
</p>
<p>
  Colophon is a lookup-only provenance store built on <strong>DSSE</strong> and
  <strong>in-toto Statement v1</strong>. Tools stamp artifacts with signed attestations keyed by
  hashed identifiers (commits, PRs, issues, comments, Linear tickets, or any custom URI).
  Each viewer enriches the result locally using whatever access they already have:
</p>
<ul>
  <li><strong>Coworkers &amp; CI</strong> verify the signing key against GitHub keys to confirm an agent authored a PR or commit, plus any opt-in metadata like tool and model.</li>
  <li><strong>You &amp; your agents</strong> decrypt the optional <code>age</code>-sealed payload locally to recover the session ID, jump straight to the transcript, or resume the session with <code>colo open</code>.</li>
</ul>
<p>
  Install the CLI: <code>uv tool install "git+https://github.com/mattrobenolt/colophon#subdirectory=cli"</code>
  or read the <a href="/docs">API documentation</a>.
</p>

<script>
async function sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function resolveInput(raw) {
  const t = raw.trim();
  if (/^[0-9a-f]{12,39}$/iu.test(t)) return { type: 'entry', id: t.toLowerCase() };
  if (/^[0-9a-f]{64}$/iu.test(t)) return { type: 'hash', hashes: [t.toLowerCase()], label: t.toLowerCase() };
  const ghUrl = t.match(/https?:\\/\\/github\\.com\\/([^\\/\\s]+)\\/([^\\/\\s]+)\\/(issues|pull)\\/(\\d+)(?:#([^\\s]+))?/u);
  if (ghUrl) {
    const repo = (ghUrl[1] + '/' + ghUrl[2]).toLowerCase();
    const num = ghUrl[4], frag = ghUrl[5];
    const k = frag ? (frag.startsWith('pullrequestreview-') ? 'review' : 'comment') : (ghUrl[3] === 'pull' ? 'pr' : 'issue');
    const uri = 'github:' + k + ':' + repo + '#' + num + (frag ? ':' + frag : '');
    return { type: 'hash', hashes: [await sha256(uri)], label: uri };
  }
  const ref = t.match(/^([^\\/\\s]+\\/[^#\\s]+)#(\\d+)$/u);
  if (ref) {
    const repo = ref[1].toLowerCase(), num = ref[2];
    const u1 = 'github:pr:' + repo + '#' + num, u2 = 'github:issue:' + repo + '#' + num;
    return { type: 'hash', hashes: [await sha256(u1), await sha256(u2)], label: repo + '#' + num };
  }
  if (/^[0-9a-f]{40}$/iu.test(t)) {
    const uri = 'git:commit:' + t.toLowerCase();
    return { type: 'hash', hashes: [await sha256(uri)], label: uri };
  }
  return { type: 'hash', hashes: [await sha256(t)], label: t };
}

function renderEntryBox(entry) {
  const stmt = JSON.parse(atob(entry.envelope.payload));
  const p = stmt.predicate || {};
  const ext = p.ext || {};
  const actor = [ext.agent, ext.model].filter(Boolean).join(' · ');
  const shortId = entry.id.slice(0, 12);
  return '<div class="box">' +
    '<div><strong><a href="/e/' + shortId + '">entry ' + shortId + '</a></strong> ' +
    '<span class="muted">· ' + (p.ts || entry.ingestedAt || '') + '</span></div>' +
    (actor ? '<div class="mono" style="margin-top:4px">actor: ' + actor + '</div>' : '') +
    '<div class="muted mono" style="margin-top:4px">session: ' + (p.session || (p.sealed ? '(age-sealed)' : '(none)')) +
    ' · <a href="/e/' + shortId + '">inspect</a> · <a href="/api/v1/log/entries/' + entry.id + '">raw dsse</a></div>' +
    '</div>';
}

async function runLookup(raw, updateUrl = true) {
  const status = document.getElementById('status');
  const out = document.getElementById('results');
  const trimmed = raw.trim();
  if (!trimmed) return;
  const parsed = await resolveInput(trimmed);
  if (parsed.type === 'entry') {
    location.href = '/e/' + encodeURIComponent(parsed.id);
    return;
  }
  if (updateUrl) {
    history.replaceState(null, '', '/#q=' + encodeURIComponent(trimmed));
  }
  status.textContent = 'Hashed ' + parsed.label + ' → ' + parsed.hashes[0].slice(0, 16) + '…';
  const res = await fetch('/api/v1/index/retrieve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ hashes: parsed.hashes }),
  });
  const data = await res.json();
  const found = Object.values(data.results || {}).flat();
  out.innerHTML = found.length
    ? found.map(renderEntryBox).join('')
    : '<p class="muted">No attestation found for ' + parsed.hashes[0].slice(0, 16) + '…</p>';
}

function initialQuery() {
  const hash = location.hash.startsWith('#') ? location.hash.slice(1) : '';
  const fromHash = new URLSearchParams(hash).get('q');
  if (fromHash) return fromHash;
  return new URLSearchParams(location.search).get('q') || '';
}

document.getElementById('lookup').addEventListener('submit', (e) => {
  e.preventDefault();
  runLookup(document.getElementById('q').value, true);
});
document.querySelectorAll('a.ex').forEach((a) => {
  a.addEventListener('click', (e) => {
    e.preventDefault();
    document.getElementById('q').value = a.dataset.q;
    runLookup(a.dataset.q, true);
  });
});

const startQ = initialQuery();
if (startQ) {
  document.getElementById('q').value = startQ;
  runLookup(startQ, false);
}
window.addEventListener('hashchange', () => {
  const q = initialQuery();
  if (q) {
    document.getElementById('q').value = q;
    runLookup(q, false);
  }
});
</script>
`,
);

export function renderEntryPage(entry: LogEntry, signerFp: string): string {
  const stmt = decodeStatement(entry.envelope);
  const p = stmt.predicate;
  const ext = p.ext && typeof p.ext === 'object' ? p.ext : null;
  const shortId = entry.id.slice(0, 12);

  const rows: Array<[string, string]> = [
    ['entry', `<span class="mono">${esc(entry.id)}</span>`],
    ['timestamp', `<span class="mono">${esc(p.ts)}</span>`],
    ['ingested', `<span class="mono">${esc(entry.ingestedAt)}</span>`],
    ['signer', `<span class="mono">${esc(signerFp)}</span>`],
    [
      'session',
      p.session
        ? `<span class="mono">${esc(p.session)}</span>`
        : p.sealed
          ? '<span class="muted">(age-sealed)</span>'
          : '<span class="muted">(none)</span>',
    ],
  ];

  if (ext) {
    for (const [k, v] of Object.entries(ext)) {
      rows.push([esc(k), `<strong class="mono">${esc(String(v))}</strong>`]);
    }
  }

  for (const s of stmt.subject) {
    rows.push([`subject (${esc(s.name)})`, `<span class="mono">${esc(s.digest.sha256)}</span>`]);
  }

  for (const rel of p.relations ?? []) {
    rows.push([`relation (${esc(rel.type)})`, `<span class="mono">${esc(rel.digest)}</span>`]);
  }

  const trs = rows.map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('\n');

  return layout(
    `Colophon Entry ${shortId}`,
    `
<h2>Entry <span class="mono">${esc(shortId)}</span></h2>
<table class="kv">
${trs}
</table>
<p class="muted">
  <a href="/api/v1/log/entries/${esc(entry.id)}">Raw DSSE JSON</a> ·
  Verify locally: <code>colo verify ${esc(shortId)} --github-user &lt;author&gt;</code> ·
  Inspect locally: <code>colo inspect ${esc(shortId)}</code>
</p>
`,
  );
}

export function renderNotFoundPage(id: string, status: number, message: string): string {
  return layout(
    `Entry ${id} — ${status}`,
    `
<h2>Entry <span class="mono">${esc(id)}</span></h2>
<p>${esc(message)}</p>
<p><a href="/">Back to lookup</a></p>
`,
  );
}

export const DOCS_HTML = layout(
  'Colophon API Documentation',
  `
<h2>API Reference (v1)</h2>
<p>
  Machine-readable spec: <a href="/api/v1/openapi.json"><code>GET /api/v1/openapi.json</code></a> (OpenAPI 3.1.0).
  Full wire specification: <a href="https://github.com/mattrobenolt/colophon/blob/main/docs/SPEC.md"><code>docs/SPEC.md</code></a>.
</p>

<h2>GET /api/v1/info</h2>
<p>Returns service version, SSHSIG namespace (<code>${esc(SSHSIG_NAMESPACE)}</code>), and accepted algorithms:</p>
<pre>${esc(JSON.stringify(SUPPORTED_ALGORITHMS, null, 2))}</pre>

<h2>POST /api/v1/log/entries</h2>
<p>Submit one DSSE envelope (or <code>{ "entries": [...] }</code>, up to 100). Each envelope must contain one valid signature over DSSE PAE bytes for an in-toto Statement v1.</p>
<pre>curl -X POST https://colophon.m-a8f.workers.dev/api/v1/log/entries \\
  -H 'Content-Type: application/json' \\
  -d '{"payloadType":"application/vnd.in-toto+json","payload":"...","signatures":[{"keyid":"...","sig":"..."}]}'</pre>

<h2>GET /api/v1/log/entries/:id</h2>
<p>Fetch one immutable DSSE entry by full 64-hex content hash or unambiguous 12+ hex prefix. Returns <code>409</code> if ambiguous, <code>404</code> if not found.</p>
<pre>curl https://colophon.m-a8f.workers.dev/api/v1/log/entries/d370e000ec39</pre>

<h2>POST /api/v1/index/retrieve</h2>
<p>Exact-match direct lookup by hashed subject URIs (up to 100) or an unsealed session ID (&ge; 8 chars, no wildcards).</p>
<pre>curl -X POST https://colophon.m-a8f.workers.dev/api/v1/index/retrieve \\
  -H 'Content-Type: application/json' \\
  -d '{"hashes":["c2fe4ade807eccc6d756a147dccbd2ec0f9be8285574c545316e6ac8f64f0059"]}'</pre>

<h2>GET /e/:id</h2>
<p>Shareable HTML view of a single attestation by 12..64 hex entry ID.</p>
`,
);
