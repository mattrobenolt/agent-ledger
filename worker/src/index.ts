import { LedgerDO, type Env, type LogEntry } from './ledger_do.ts';
import { OPENAPI_SPEC } from './openapi.ts';
import { sshPubkeyFingerprint } from './sshsig.ts';
import { DOCS_HTML, HOME_HTML, renderEntryPage, renderNotFoundPage } from './ui.ts';

export { LedgerDO };

async function signerFingerprint(entry: LogEntry): Promise<string> {
  const keyid = entry.envelope.signatures?.[0]?.keyid ?? '';
  if (!keyid) return 'unknown';
  try {
    return await sshPubkeyFingerprint(keyid);
  } catch {
    return keyid.slice(0, 32);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        },
      });
    }

    const url = new URL(request.url);
    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      return new Response(HOME_HTML, {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }

    if (request.method === 'GET' && (url.pathname === '/docs' || url.pathname === '/docs/')) {
      return new Response(DOCS_HTML, {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }

    if (request.method === 'GET' && url.pathname === '/api/v1/openapi.json') {
      return new Response(JSON.stringify(OPENAPI_SPEC, null, 2), {
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Access-Control-Allow-Origin': '*',
        },
      });
    }

    if (request.method === 'GET' && url.pathname.startsWith('/e/')) {
      const rawId = decodeURIComponent(url.pathname.slice('/e/'.length)).trim().toLowerCase();
      const id = env.LEDGER.idFromName('global');
      const stub = env.LEDGER.get(id);
      const apiRes = await stub.fetch(
        new Request(new URL(`/api/v1/log/entries/${encodeURIComponent(rawId)}`, url.origin)),
      );
      if (!apiRes.ok) {
        const err = (await apiRes.json().catch(() => ({ error: 'Not found' }))) as {
          error?: string;
        };
        return new Response(renderNotFoundPage(rawId, apiRes.status, err.error ?? 'Not found'), {
          status: apiRes.status,
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        });
      }
      const entry = (await apiRes.json()) as LogEntry;
      const fp = await signerFingerprint(entry);
      return new Response(renderEntryPage(entry, fp), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }

    if (url.pathname.startsWith('/api/v1/')) {
      const id = env.LEDGER.idFromName('global');
      const stub = env.LEDGER.get(id);
      return stub.fetch(request);
    }

    return new Response('Not Found', { status: 404 });
  },
};
