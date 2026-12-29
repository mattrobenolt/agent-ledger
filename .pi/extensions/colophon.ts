import {
  isBashToolResult,
  type ExtensionAPI,
  type ExtensionContext,
} from '@earendil-works/pi-coding-agent';
import type { TextContent } from '@earendil-works/pi-ai';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const GH_URL_RE = /https?:\/\/github\.com\/[^/\s]+\/[^/\s]+\/(?:pull|issues)\/\d+/gu;
const READ_CMD_RE = /\b(?:gh\s+(?:pr|issue)\s+(?:view|diff|checks)|git\s+(?:show|log))\b/u;
const GITHUB_TOOLS = new Set(['github_pr', 'github_issue', 'github_review']);

function resolveShimDir(): string {
  const candidates = [
    process.env.COLOPHON_BIN_DIR,
    process.env.COLOPHON_SHIM_DIR,
    // .pi/extensions/colophon.ts in a repo -> repo/.shims (just install bin_dir=.shims)
    path.resolve(import.meta.dirname, '../../.shims'),
    // ~/.pi/agent/extensions/colophon.ts -> ~/.pi/agent/bin
    path.resolve(import.meta.dirname, '../bin'),
    path.join(os.homedir(), '.pi/agent/bin'),
    path.join(os.homedir(), '.local/share/colophon/shims'),
  ].filter((dir): dir is string => typeof dir === 'string' && dir.length > 0);
  return candidates.find((dir) => fs.existsSync(path.join(dir, 'colo'))) ?? candidates[0];
}

function prependPath(dir: string): void {
  if (!fs.existsSync(dir)) return;
  const current = process.env.PATH ?? '';
  const parts = current.split(path.delimiter).filter(Boolean);
  if (parts[0] === dir) return;
  process.env.PATH = [dir, ...parts.filter((p) => p !== dir)].join(path.delimiter);
}

interface ColophonRecord {
  id: string;
  source: string;
  verified: boolean;
  sealed?: boolean;
  signer: string;
  session: string | null;
  ts: string;
  local?: {
    pi_session_file?: string;
    unsealed?: {
      agent?: string;
      model?: string;
      name?: string;
      session?: string;
    };
    github?: {
      author?: string;
      author_key_verified?: boolean;
      state?: string;
      title?: string;
    };
  };
}

interface Attestation {
  subject: string;
  alias?: string;
}

function runColo(
  coloBin: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeout = 10_000,
): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      coloBin,
      args,
      { env, timeout, maxBuffer: 4 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(String(stderr).trim() || error.message));
          return;
        }
        resolve(String(stdout));
      },
    );
  });
}

async function lookupColophon(
  coloBin: string,
  target: string,
  env: NodeJS.ProcessEnv,
): Promise<ColophonRecord[]> {
  try {
    const parsed = JSON.parse(await runColo(coloBin, ['who', target, '--json'], env, 6000));
    return Array.isArray(parsed) ? (parsed as ColophonRecord[]) : [];
  } catch {
    return [];
  }
}

function formatAnnotation(target: string, records: ColophonRecord[]): string {
  const lines = [`\n[colophon] Provenance detected for ${target}:`];
  for (const r of records.slice(0, 3)) {
    const unsealed = r.local?.unsealed;
    const agent = unsealed?.agent ?? 'agent';
    const model = unsealed?.model ? ` (${unsealed.model})` : '';
    const ghAuth = r.local?.github?.author
      ? ` · github=@${r.local.github.author}${r.local.github.author_key_verified ? ' (key verified)' : ''}`
      : '';
    lines.push(
      `  - verified=${r.verified} sealed=${Boolean(r.sealed)} actor=${agent}${model} session=${r.session ?? 'sealed'} ts=${r.ts}${ghAuth}`,
    );
    if (r.local?.pi_session_file) {
      lines.push(`    local transcript: ${r.local.pi_session_file}`);
    }
  }
  return lines.join('\n');
}

// The github_* tools write through the REST API, so the git/gh PATH shims
// never see them. Derive subject URIs from their structured results instead.
function asRecord(value: unknown): Record<string, any> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, any>)
    : null;
}

function positiveNumber(value: unknown): number | null {
  const n =
    typeof value === 'number' ? value : typeof value === 'string' ? Number(value.trim()) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function numberFromUrl(url: unknown): number | null {
  if (typeof url !== 'string') return null;
  const match = url.match(/\/(?:pull|issues)\/(\d+)(?:[#/?]|$)/u);
  return match ? positiveNumber(match[1]) : null;
}

function fragmentFromUrl(url: unknown): string | null {
  if (typeof url !== 'string') return null;
  const idx = url.indexOf('#');
  const fragment = idx >= 0 ? url.slice(idx + 1).trim() : '';
  return fragment || null;
}

function nodeAttestations(nodeId: unknown, locator: string): Attestation[] {
  return typeof nodeId === 'string' && nodeId.trim()
    ? [{ subject: `github:node:${nodeId.trim()}`, alias: locator }]
    : [{ subject: locator }];
}

function pullAttestations(repo: string, value: unknown): Attestation[] {
  const pull = asRecord(value);
  if (!pull) return [];
  const number = positiveNumber(pull.number) ?? numberFromUrl(pull.html_url);
  if (!number) return [];
  return nodeAttestations(pull.node_id, `github:pr:${repo}#${number}`);
}

function issueAttestations(repo: string, value: unknown): Attestation[] {
  const issue = asRecord(value);
  if (!issue) return [];
  const number = positiveNumber(issue.number) ?? numberFromUrl(issue.html_url);
  if (!number) return [];
  return nodeAttestations(issue.node_id, `github:issue:${repo}#${number}`);
}

function commentAttestations(
  repo: string,
  number: number | null,
  value: unknown,
  fallbackPrefix: string,
): Attestation[] {
  const comment = asRecord(value);
  if (!comment || !number) return [];
  const id = positiveNumber(comment.id);
  const fragment = fragmentFromUrl(comment.html_url) ?? (id ? `${fallbackPrefix}${id}` : null);
  if (!fragment) return [];
  return nodeAttestations(comment.node_id, `github:comment:${repo}#${number}:${fragment}`);
}

function reviewAttestations(repo: string, number: number | null, value: unknown): Attestation[] {
  const review = asRecord(value);
  if (!review || !number) return [];
  const id = positiveNumber(review.id);
  const fragment = fragmentFromUrl(review.html_url) ?? (id ? `pullrequestreview-${id}` : null);
  if (!fragment) return [];
  return nodeAttestations(review.node_id, `github:review:${repo}#${number}:${fragment}`);
}

function githubAttestations(
  toolName: string,
  input: Record<string, unknown>,
  details: unknown,
): Attestation[] {
  const d = asRecord(details);
  if (!d) return [];
  const repoValue = typeof d.repo === 'string' ? d.repo : input.repo;
  const repo =
    typeof repoValue === 'string' && repoValue.includes('/') ? repoValue.trim().toLowerCase() : '';
  if (!repo) return [];
  const action =
    typeof d.action === 'string' ? d.action : typeof input.action === 'string' ? input.action : '';

  if (toolName === 'github_pr') {
    if (action === 'create') return pullAttestations(repo, d.pull);
    if (action === 'create_stack' && Array.isArray(d.created)) {
      return d.created.flatMap((pull) => pullAttestations(repo, pull));
    }
    if (action === 'comment') {
      const number =
        positiveNumber(input.pr_number) ?? numberFromUrl(asRecord(d.comment)?.html_url);
      return commentAttestations(repo, number, d.comment, 'issuecomment-');
    }
  }

  if (toolName === 'github_issue') {
    if (action === 'create') return issueAttestations(repo, d.issue);
    if (action === 'comment') {
      const number =
        positiveNumber(input.issue_number) ?? numberFromUrl(asRecord(d.comment)?.html_url);
      return commentAttestations(repo, number, d.comment, 'issuecomment-');
    }
  }

  if (toolName === 'github_review') {
    if (action === 'submit') {
      const number = positiveNumber(input.pr_number) ?? numberFromUrl(asRecord(d.review)?.html_url);
      return reviewAttestations(repo, number, d.review);
    }
    if (action === 'comment' || action === 'reply') {
      const number =
        positiveNumber(input.pr_number) ?? numberFromUrl(asRecord(d.comment)?.html_url);
      return commentAttestations(repo, number, d.comment, 'discussion_r');
    }
  }

  return [];
}

function githubReadTargets(
  toolName: string,
  input: Record<string, unknown>,
  details: unknown,
): { target: string; label: string }[] {
  const d = asRecord(details);
  if (!d) return [];
  const action = typeof d.action === 'string' ? d.action : input.action;
  let artifact: Record<string, any> | null = null;
  if (toolName === 'github_pr' && (action === 'view' || action === 'inspect')) {
    artifact = asRecord(d.pull);
  } else if (toolName === 'github_issue' && action === 'view') {
    artifact = asRecord(d.issue);
  }
  if (!artifact) return [];
  const nodeId = typeof artifact.node_id === 'string' ? artifact.node_id.trim() : '';
  const url = typeof artifact.html_url === 'string' ? artifact.html_url : '';
  const target = nodeId ? `github:node:${nodeId}` : url;
  if (!target) return [];
  return [{ target, label: url || target }];
}

function colophonEnv(ctx: ExtensionContext): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    COLOPHON_AGENT: 'pi',
    PI_SESSION_ID: ctx.sessionManager.getSessionId(),
  };
  if (ctx.model) {
    env.PI_MODEL = ctx.model.id;
    env.PI_PROVIDER = ctx.model.provider;
  }
  const sessionFile = ctx.sessionManager.getSessionFile();
  if (sessionFile) env.PI_SESSION_FILE = sessionFile;
  else delete env.PI_SESSION_FILE;
  return env;
}

async function recordAttestation(
  coloBin: string,
  env: NodeJS.ProcessEnv,
  item: Attestation,
): Promise<void> {
  const args = ['attest', item.subject];
  if (item.alias) args.push('--alias', `locator=${item.alias}`);
  try {
    await runColo(coloBin, args, env);
  } catch (error) {
    if (process.env.COLOPHON_DEBUG === '1') {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[colophon] attest failed for ${item.subject}: ${message}`);
    }
  }
}

export default function colophonExtension(pi: ExtensionAPI): void {
  const shimDir = resolveShimDir();
  const coloBin = path.join(shimDir, 'colo');

  const configureEnv = (ctx: ExtensionContext) => {
    prependPath(shimDir);
    process.env.COLOPHON_AGENT = 'pi';
    process.env.COLOPHON_SESSION_ID = ctx.sessionManager.getSessionId();
  };

  pi.on('session_start', (_event, ctx) => {
    configureEnv(ctx);
  });

  pi.on('before_agent_start', (event, ctx) => {
    configureEnv(ctx);
    const note = [
      '',
      'Colophon provenance is active in this session.',
      '- Your git commits, gh PR/issue actions, and github_pr/github_issue/github_review writes are automatically attested and age-sealed.',
      '- When you inspect a PR, issue, or commit, [colophon] annotations show whether an agent session created it and link its local transcript (.jsonl) when available. You can also run `colo who <ref>` or `colo git log`.',
    ].join('\n');
    return { systemPrompt: `${event.systemPrompt}${note}` };
  });

  pi.on('tool_result', async (event, ctx) => {
    if (event.isError || !fs.existsSync(coloBin)) return;
    const env = colophonEnv(ctx);

    if (isBashToolResult(event)) {
      const cmd = typeof event.input.command === 'string' ? event.input.command : '';
      if (!READ_CMD_RE.test(cmd)) return;

      const text = event.content
        .filter((c): c is TextContent => c.type === 'text')
        .map((c) => c.text)
        .join('\n');

      const urls = [...new Set(text.match(GH_URL_RE) ?? [])].slice(0, 2);
      if (urls.length === 0) return;

      const annotations: string[] = [];
      for (const url of urls) {
        const records = await lookupColophon(coloBin, url, env);
        if (records.length > 0) {
          annotations.push(formatAnnotation(url, records));
        }
      }

      if (annotations.length === 0) return;

      return {
        content: [...event.content, { type: 'text', text: annotations.join('\n') }],
      };
    }

    if (!GITHUB_TOOLS.has(event.toolName)) return;

    const attestations = githubAttestations(event.toolName, event.input, event.details);
    if (attestations.length > 0) {
      await Promise.all(attestations.map((item) => recordAttestation(coloBin, env, item)));
    }

    const annotations: string[] = [];
    for (const { target, label } of githubReadTargets(event.toolName, event.input, event.details)) {
      const records = await lookupColophon(coloBin, target, env);
      if (records.length > 0) {
        annotations.push(formatAnnotation(label, records));
      }
    }

    if (annotations.length === 0) return;

    return {
      content: [...event.content, { type: 'text', text: annotations.join('\n') }],
    };
  });

  pi.registerCommand('colophon', {
    description: 'Show or toggle Colophon settings (public-meta on|off, seal on|off)',
    async handler(args, ctx) {
      const bin = resolveColoBin();
      if (!bin) {
        ctx.ui.notify('colo binary not found on PATH', 'error');
        return;
      }
      const parts = args.trim().split(/\s+/u).filter(Boolean);
      const sub = parts[0] ?? 'status';

      if (sub === 'public-meta' || sub === 'seal') {
        const val = parts[1];
        if (val !== 'on' && val !== 'off') {
          ctx.ui.notify(`Usage: /colophon ${sub} on|off`, 'warning');
          return;
        }
        const cfgKey = sub === 'public-meta' ? 'public_meta' : 'seal';
        const envKey = sub === 'public-meta' ? 'COLOPHON_PUBLIC_META' : 'COLOPHON_SEAL';
        try {
          await execFileAsync(bin, ['config', 'set', cfgKey, val === 'on' ? 'true' : 'false'], {
            timeout: 4000,
          });
          process.env[envKey] = val === 'on' ? '1' : '0';
          ctx.ui.notify(`Colophon ${sub} set to ${val} (saved to config.toml)`, 'info');
        } catch (err) {
          ctx.ui.notify(`Failed to update Colophon config: ${String(err)}`, 'error');
        }
        return;
      }

      try {
        const { stdout } = await execFileAsync(bin, ['config', 'list'], { timeout: 4000 });
        ctx.ui.notify(stdout.trim() || 'Colophon active (default settings)', 'info');
      } catch (err) {
        ctx.ui.notify(`Colophon status failed: ${String(err)}`, 'error');
      }
    },
  });
}
