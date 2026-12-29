/**
 * Interactive live demo & lookup-only web explorer for Colophon.
 * Demonstrates the 3-lens contextual enrichment model on real live data,
 * plus client-side SHA-256 lookup against /api/v1/index/retrieve.
 */

export const EXPLORER_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Colophon — Cryptographic Provenance for AI-Authored Work</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0d1117;
    --card: #161b22;
    --card2: #0f141b;
    --border: #30363d;
    --fg: #e6edf3;
    --muted: #8b949e;
    --blue: #58a6ff;
    --green: #3fb950;
    --purple: #bc8cff;
    --amber: #d29922;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--fg); }
  code, pre, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  main { max-width: 920px; margin: 40px auto 80px; padding: 0 20px; }
  header { margin-bottom: 32px; }
  h1 { font-size: 26px; margin: 0 0 8px; letter-spacing: -0.02em; }
  .tagline { color: var(--muted); font-size: 15px; margin: 0; max-width: 680px; }
  .section { margin-top: 36px; }
  .section-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin: 0 0 12px; font-weight: 600; }

  /* Interactive 3-lens switcher */
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; }
  .tab { padding: 8px 14px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); color: var(--muted); cursor: pointer; font-size: 13px; font-weight: 600; transition: all .15s; }
  .tab:hover { color: var(--fg); border-color: #484f58; }
  .tab.active[data-lens="public"] { color: var(--blue); border-color: var(--blue); background: rgba(88,166,255,.08); }
  .tab.active[data-lens="colleague"] { color: var(--green); border-color: var(--green); background: rgba(63,185,80,.08); }
  .tab.active[data-lens="owner"] { color: var(--purple); border-color: var(--purple); background: rgba(188,140,255,.08); }

  .stage { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }
  .stage-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .pill-blue { background: rgba(88,166,255,.12); color: var(--blue); border: 1px solid rgba(88,166,255,.35); }
  .pill-green { background: rgba(63,185,80,.12); color: var(--green); border: 1px solid rgba(63,185,80,.35); }
  .pill-purple { background: rgba(188,140,255,.12); color: var(--purple); border: 1px solid rgba(188,140,255,.35); }
  .pill-amber { background: rgba(210,153,34,.12); color: var(--amber); border: 1px solid rgba(210,153,34,.35); }

  pre.code { background: var(--card2); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; overflow-x: auto; font-size: 12px; line-height: 1.5; margin: 10px 0 0; color: #c9d1d9; }
  .gh-mock { background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin-top: 10px; }
  .gh-title { font-size: 15px; font-weight: 600; margin: 0 0 6px; }
  .gh-meta { font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .kv { display: grid; grid-template-columns: 110px 1fr; gap: 6px 12px; font-size: 12.5px; margin-top: 12px; }
  .kv .k { color: var(--muted); }
  .note { color: var(--muted); font-size: 13px; margin: 12px 0 0; }

  /* Live lookup */
  form { display: flex; gap: 8px; margin-bottom: 10px; }
  input { flex: 1; padding: 10px 12px; background: var(--card); border: 1px solid var(--border); color: var(--fg); border-radius: 6px; font: 13px ui-monospace, SFMono-Regular, Menlo, monospace; }
  input:focus { outline: none; border-color: var(--blue); }
  button.primary { padding: 10px 18px; background: var(--blue); color: #0d1117; border: 0; border-radius: 6px; font-size: 13px; font-weight: 700; cursor: pointer; }
  .examples { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; align-items: center; }
  .ex-btn { background: transparent; border: 1px solid var(--border); color: var(--muted); padding: 4px 9px; border-radius: 5px; font: 11.5px ui-monospace, SFMono-Regular, Menlo, monospace; cursor: pointer; }
  .ex-btn:hover { color: var(--fg); border-color: var(--blue); }
  .result-card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin-top: 10px; }
  .row { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; align-items: center; }
  a { color: var(--blue); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .muted { color: var(--muted); font-size: 12px; }
  footer { margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--border); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<main>
  <header>
    <h1>Colophon</h1>
    <p class="tagline">Lookup-only cryptographic provenance for AI-authored work. One signed DSSE record on the server; every viewer enriches it using only the context they already have access to.</p>
  </header>

  <section class="section">
    <div class="section-label">Interactive Demo — Same DSSE Entry, Three Viewers</div>
    <div class="tabs">
      <button class="tab active" data-lens="public">1. Public Observer (Stranger)</button>
      <button class="tab" data-lens="colleague">2. Colleague / GitHub Extension</button>
      <button class="tab" data-lens="owner">3. You &amp; Your Agents</button>
    </div>
    <div class="stage" id="lens-stage"></div>
  </section>

  <section class="section">
    <div class="section-label">Live Lookup Against This Worker (Hashed Client-Side in WebCrypto)</div>
    <form id="lookup">
      <input id="q" placeholder="commit SHA, https://github.com/owner/repo/pull/1, or linear:uuid:..." />
      <button class="primary" type="submit">Lookup</button>
    </form>
    <div class="examples">
      <span class="muted">Try live entries:</span>
      <button class="ex-btn" data-q="https://github.com/mattrobenolt/agent-ledger/pull/1">PR #1</button>
      <button class="ex-btn" data-q="17da8f2ad7b7c0077b3978484f237877293685d7">Squash commit 17da8f2</button>
      <button class="ex-btn" data-q="41f37b16da9e4d37810cc45e3e12f9b8c7c12345">Unknown SHA (miss)</button>
    </div>
    <div id="lookup-status" class="muted"></div>
    <div id="lookup-results"></div>
  </section>

  <footer>
    <span>DSSE + in-toto v1 · OpenSSH SSHSIG (P-384/521, Ed25519, RSA≥3072) + FIPS 204 ML-DSA-65/87</span>
    <span><a href="/api/v1/info">/api/v1/info</a> · <a href="https://github.com/mattrobenolt/agent-ledger">GitHub</a></span>
  </footer>
</main>
<script>
const LENSES = {
  public: () => \`
    <div class="stage-head">
      <div><strong>What the public Colophon server actually holds</strong></div>
      <span class="pill pill-blue">Lookup-only · /recent → 404</span>
    </div>
    <pre class="code mono">{
  "_type": "https://in-toto.io/Statement/v1",
  "predicateType": "https://colophon.dev/provenance/v1",
  "subject": [{ "name": "primary", "digest": { "sha256": "7d3a4083bfd7c4c1...6c503ee" } }],
  "predicate": {
    "session": "01a2bf3f-f5c0-7641-ac7d-ec921a290520",   // or age-encrypted ciphertext
    "ts": "2026-12-29T03:57:55Z"
  }
}</pre>
    <p class="note">Zero repo names, zero commit messages, zero usernames, zero public feed. A stranger cannot enumerate activity or guess private work.</p>
  \`,
  colleague: () => \`
    <div class="stage-head">
      <div><strong>What a colleague or GitHub browser extension sees</strong></div>
      <span class="pill pill-green">✓ Verified against github.com/mattrobenolt.keys</span>
    </div>
    <div class="gh-mock">
      <div class="gh-title">feat: GitHub enrichment &amp; client-side relations traversal <span class="muted">#1</span></div>
      <div class="gh-meta">
        <span class="pill pill-purple">Merged</span>
        <span>@mattrobenolt merged commit <code class="mono">17da8f2</code> into <code class="mono">main</code></span>
        <span class="pill pill-green">✓ Agent-authored · signed by @mattrobenolt</span>
      </div>
      <div class="kv mono">
        <div class="k">lookup</div><div>sha256("github:pr:mattrobenolt/agent-ledger#1") → hit</div>
        <div class="k">key check</div><div>signer SHA256:y5h8gnh… ∈ github.com/mattrobenolt.keys</div>
        <div class="k">continuity</div><div>squash commit 17da8f2 → via squashed_from → PR #1</div>
      </div>
    </div>
    <p class="note">GitHub and coworkers never need access to your laptop or session logs. They immediately know an agent opened the PR instead of assuming you hold the context.</p>
  \`,
  owner: () => \`
    <div class="stage-head">
      <div><strong>What you &amp; your agents see locally</strong></div>
      <span class="pill pill-purple">Local transcript + age unseal</span>
    </div>
    <div class="kv mono">
      <div class="k">session</div><div>01a2bf3f-f5c0-7641-ac7d-ec921a290520</div>
      <div class="k">pi log</div><div>~/.pi/agent/sessions/--agent-ledger--/2026-12-29..._01a2bf3f.jsonl</div>
      <div class="k">model</div><div>google/gemini-4-neon</div>
      <div class="k">cwd</div><div>/Users/matt/code/agent-ledger</div>
      <div class="k">workflow</div><div style="color:var(--purple)">Issue closed / PR reviewed → resume session 01a2bf3f with full context</div>
    </div>
    <p class="note">Your local CLI resolves the opaque session GUID straight to the exact conversation log on disk — and closes the loop when an issue an agent filed gets resolved.</p>
  \`
};

function setLens(name) {
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.lens === name));
  document.getElementById("lens-stage").innerHTML = LENSES[name]();
}
document.querySelectorAll(".tab").forEach(b => b.addEventListener("click", () => setLens(b.dataset.lens)));
setLens("public");

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function candidateHashes(raw) {
  const t = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(t)) return [{ uri: "(raw digest)", hash: t.toLowerCase() }];
  const ghUrl = t.match(/https?:\\/\\/github\\.com\\/([^\\/\\s]+)\\/([^\\/\\s]+)\\/(issues|pull)\\/(\\d+)(?:#([^\\s]+))?/);
  if (ghUrl) {
    const repo = (ghUrl[1] + "/" + ghUrl[2]).toLowerCase();
    const num = ghUrl[4], frag = ghUrl[5];
    const k = frag ? (frag.startsWith("pullrequestreview-") ? "review" : "comment") : (ghUrl[3] === "pull" ? "pr" : "issue");
    const uri = "github:" + k + ":" + repo + "#" + num + (frag ? ":" + frag : "");
    return [{ uri, hash: await sha256(uri) }];
  }
  const ref = t.match(/^([^\\/\\s]+\\/[^#\\s]+)#(\\d+)$/);
  if (ref) {
    const repo = ref[1].toLowerCase(), num = ref[2];
    const u1 = "github:pr:" + repo + "#" + num, u2 = "github:issue:" + repo + "#" + num;
    return [{ uri: u1, hash: await sha256(u1) }, { uri: u2, hash: await sha256(u2) }];
  }
  if (/^[0-9a-f]{40}$/i.test(t)) {
    const uri = "git:commit:" + t.toLowerCase();
    return [{ uri, hash: await sha256(uri) }];
  }
  return [{ uri: t, hash: await sha256(t) }];
}

async function runLookup(raw) {
  const status = document.getElementById("lookup-status");
  const out = document.getElementById("lookup-results");
  if (!raw.trim()) return;
  const cands = await candidateHashes(raw);
  status.textContent = "Client hashed " + cands[0].uri + " → " + cands[0].hash.slice(0, 24) + "… (server never saw the plaintext input)";
  const res = await fetch("/api/v1/index/retrieve", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ hashes: cands.map(c => c.hash) }),
  });
  const data = await res.json();
  const found = Object.values(data.results || {}).flat();
  if (!found.length) {
    out.innerHTML = '<div class="result-card muted">No attestation found for digest ' + cands[0].hash.slice(0, 24) + '…</div>';
    return;
  }
  out.innerHTML = found.map(entry => {
    const stmt = JSON.parse(atob(entry.envelope.payload));
    const p = stmt.predicate;
    const rels = (p.relations || []).map(r => r.type + " → " + r.digest.slice(0, 14) + "…").join(", ");
    return '<div class="result-card">' +
      '<div class="row">' +
      '<div><span class="pill pill-green">✓ Signed DSSE entry</span> <code class="mono" style="margin-left:8px">' + entry.id.slice(0, 16) + '…</code></div>' +
      '<div class="muted mono">ingested ' + entry.ingestedAt + '</div></div>' +
      '<div class="kv mono">' +
      '<div class="k">session</div><div>' + (p.session || (p.sealed ? "(age-sealed)" : "(omitted)")) + '</div>' +
      '<div class="k">subject</div><div>' + stmt.subject[0].digest.sha256.slice(0, 32) + '…</div>' +
      (rels ? '<div class="k">relations</div><div>' + rels + '</div>' : '') +
      '<div class="k">raw dsse</div><div><a href="/api/v1/log/entries/' + entry.id + '">/api/v1/log/entries/' + entry.id.slice(0, 12) + '…</a></div>' +
      '</div></div>';
  }).join("");
}

document.getElementById("lookup").addEventListener("submit", e => {
  e.preventDefault();
  runLookup(document.getElementById("q").value);
});
document.querySelectorAll(".ex-btn").forEach(b => b.addEventListener("click", () => {
  document.getElementById("q").value = b.dataset.q;
  runLookup(b.dataset.q);
}));
</script>
</body>
</html>`;
