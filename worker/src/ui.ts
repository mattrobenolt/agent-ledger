/**
 * Minimal public web explorer for Agent Ledger (DSSE + in-toto v1).
 * Hashes lookup inputs client-side with WebCrypto SHA-256 before hitting /api/v1/index/retrieve.
 */

export const EXPLORER_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Agent Ledger</title>
<style>
  :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; }
  body { margin:0; font:14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; background:var(--bg); color:var(--fg); }
  main { max-width:960px; margin:32px auto; padding:0 16px; }
  h1 { font-size:18px; margin:0 0 6px; }
  p.sub { color:var(--muted); margin:0 0 20px; }
  form { display:flex; gap:8px; margin-bottom:24px; }
  input { flex:1; padding:10px 12px; background:var(--card); border:1px solid var(--border); color:var(--fg); border-radius:6px; font:inherit; }
  button { padding:10px 16px; background:var(--accent); color:#0d1117; border:0; border-radius:6px; font:inherit; font-weight:600; cursor:pointer; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:12px 14px; margin-bottom:10px; }
  .row { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .tag { display:inline-block; padding:1px 6px; border:1px solid var(--border); border-radius:4px; color:var(--accent); font-size:12px; }
  .muted { color:var(--muted); font-size:12px; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  h2 { font-size:14px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; margin:24px 0 10px; }
</style>
</head>
<body>
<main>
  <h1>Agent Ledger</h1>
  <p class="sub">Public blind-indexed DSSE / in-toto attribution log. Paste a commit SHA, GitHub URL, owner/repo#num, or opaque URI (hashed locally in your browser).</p>
  <form id="lookup">
    <input id="q" placeholder="commit SHA, https://github.com/owner/repo/pull/42, or linear:issue:ENG-12" />
    <button type="submit">Lookup</button>
  </form>
  <div id="lookup-results"></div>
  <h2 id="stream-title">Recent Entries</h2>
  <div id="stream"></div>
</main>
<script>
async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function candidateHashes(raw) {
  const t = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(t)) return [t.toLowerCase()];
  const ghUrl = t.match(/https?:\\/\\/github\\.com\\/([^\\/\\s]+)\\/([^\\/\\s]+)\\/(issues|pull)\\/(\\d+)(?:#([^\\s]+))?/);
  if (ghUrl) {
    const repo = (ghUrl[1] + "/" + ghUrl[2]).toLowerCase();
    const num = ghUrl[4], frag = ghUrl[5];
    if (frag) {
      const k = frag.startsWith("pullrequestreview-") ? "review" : "comment";
      return [await sha256("github:" + k + ":" + repo + "#" + num + ":" + frag)];
    }
    const k = ghUrl[3] === "pull" ? "pr" : "issue";
    return [await sha256("github:" + k + ":" + repo + "#" + num)];
  }
  const ref = t.match(/^([^\\/\\s]+\\/[^#\\s]+)#(\\d+)$/);
  if (ref) {
    const repo = ref[1].toLowerCase(), num = ref[2];
    return [await sha256("github:pr:" + repo + "#" + num), await sha256("github:issue:" + repo + "#" + num)];
  }
  if (/^[0-9a-f]{40}$/i.test(t)) return [await sha256("git:commit:" + t.toLowerCase())];
  return [await sha256(t)];
}

function renderCard(entry) {
  const stmt = JSON.parse(atob(entry.envelope.payload));
  const p = stmt.predicate, a = p.actor;
  const subj = (stmt.subject[0] && stmt.subject[0].digest && stmt.subject[0].digest.sha256) || "";
  const who = a.name ? a.name + " (" + a.agent + ")" : a.agent;
  return '<div class="card">' +
    '<div class="row"><div><span class="tag">' + p.kind + '</span> <strong>' + who + '</strong> ' +
    (a.model ? '<span class="muted">' + a.model + '</span>' : '') + '</div>' +
    '<div class="muted">' + p.ts + '</div></div>' +
    '<div class="muted" style="margin-top:6px">principal: <a href="#principal=' + encodeURIComponent(a.principal) + '">' + a.principal + '</a> · ' +
    'session: <a href="#session=' + encodeURIComponent(a.session) + '">' + a.session.slice(0, 8) + '</a> · ' +
    'subject: ' + subj.slice(0, 16) + '… · <a href="/api/v1/log/entries/' + entry.id + '">dsse</a></div></div>';
}

async function loadStream() {
  const hash = location.hash;
  let res, title = "Recent Entries";
  if (hash.startsWith("#session=")) {
    const s = decodeURIComponent(hash.slice(9));
    title = "Session " + s;
    res = await fetch("/api/v1/index/retrieve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ session: s }) });
  } else if (hash.startsWith("#principal=")) {
    const pr = decodeURIComponent(hash.slice(11));
    title = "Principal " + pr;
    res = await fetch("/api/v1/index/retrieve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ principal: pr }) });
  } else {
    res = await fetch("/api/v1/log/recent?limit=30");
  }
  document.getElementById("stream-title").textContent = title;
  const data = await res.json();
  const el = document.getElementById("stream");
  el.innerHTML = (data.entries || []).length ? data.entries.map(renderCard).join("") : '<p class="muted">No entries yet.</p>';
}

document.getElementById("lookup").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("q").value;
  if (!q.trim()) return;
  const hashes = await candidateHashes(q);
  const res = await fetch("/api/v1/index/retrieve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hashes }) });
  const data = await res.json();
  const found = Object.values(data.results || {}).flat();
  const el = document.getElementById("lookup-results");
  el.innerHTML = found.length ? found.map(renderCard).join("") : '<p class="muted">No entry found for hash ' + hashes[0].slice(0, 16) + '…</p>';
});

window.addEventListener("hashchange", loadStream);
loadStream();
</script>
</body>
</html>`;
