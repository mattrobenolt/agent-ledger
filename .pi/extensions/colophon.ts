import {
  isBashToolResult,
  type ExtensionAPI,
  type TextContent,
} from "@earendil-works/pi-coding-agent";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const GH_URL_RE = /https?:\/\/github\.com\/[^/\s]+\/[^/\s]+\/(?:pull|issues)\/\d+/g;
const READ_CMD_RE = /\b(?:gh\s+(?:pr|issue)\s+(?:view|diff|checks)|git\s+(?:show|log))\b/;

function resolveShimDir(): string {
  // .pi/extensions/colophon.ts -> repo root is two levels up
  const repoRoot = path.resolve(import.meta.dirname, "../..");
  return path.join(repoRoot, ".shims");
}

function prependPath(dir: string): void {
  if (!fs.existsSync(dir)) return;
  const current = process.env.PATH ?? "";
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

function lookupColophon(coloBin: string, target: string): ColophonRecord[] {
  try {
    const out = execFileSync(coloBin, ["who", target, "--json"], {
      encoding: "utf8",
      timeout: 6000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const parsed = JSON.parse(out);
    return Array.isArray(parsed) ? (parsed as ColophonRecord[]) : [];
  } catch {
    return [];
  }
}

function formatAnnotation(target: string, records: ColophonRecord[]): string {
  const lines = [`\n[colophon] Provenance detected for ${target}:`];
  for (const r of records.slice(0, 3)) {
    const unsealed = r.local?.unsealed;
    const agent = unsealed?.agent ?? "agent";
    const model = unsealed?.model ? ` (${unsealed.model})` : "";
    const ghAuth = r.local?.github?.author
      ? ` · github=@${r.local.github.author}${r.local.github.author_key_verified ? " (key verified)" : ""}`
      : "";
    lines.push(
      `  - verified=${r.verified} sealed=${Boolean(r.sealed)} actor=${agent}${model} session=${r.session ?? "sealed"} ts=${r.ts}${ghAuth}`,
    );
    if (r.local?.pi_session_file) {
      lines.push(`    local transcript: ${r.local.pi_session_file}`);
    }
  }
  return lines.join("\n");
}

export default function colophonExtension(pi: ExtensionAPI): void {
  const shimDir = resolveShimDir();
  const coloBin = path.join(shimDir, "colo");

  const configureEnv = (sessionId: string | undefined) => {
    prependPath(shimDir);
    process.env.COLOPHON_AGENT = "pi";
    if (sessionId) {
      process.env.COLOPHON_SESSION_ID = sessionId;
    }
  };

  pi.on("session_start", (_event, ctx) => {
    configureEnv(ctx.sessionManager.getSessionId());
  });

  pi.on("before_agent_start", (event, ctx) => {
    configureEnv(ctx.sessionManager.getSessionId());
    const note = [
      "",
      "Colophon provenance is active in this session.",
      "- Your git commits and gh PR/issue actions are automatically attested and age-sealed.",
      "- When you inspect a PR, issue, or commit, [colophon] annotations show whether an agent session created it and link its local transcript (.jsonl) when available. You can also run `colo who <ref>` or `colo git log`.",
    ].join("\n");
    return { systemPrompt: `${event.systemPrompt}${note}` };
  });

  pi.on("tool_result", (event) => {
    if (!isBashToolResult(event) || event.isError) return;
    if (!fs.existsSync(coloBin)) return;

    const cmd = typeof event.input.command === "string" ? event.input.command : "";
    if (!READ_CMD_RE.test(cmd)) return;

    const text = event.content
      .filter((c): c is TextContent => c.type === "text")
      .map((c) => c.text)
      .join("\n");

    const urls = [...new Set(text.match(GH_URL_RE) ?? [])].slice(0, 2);
    if (urls.length === 0) return;

    const annotations: string[] = [];
    for (const url of urls) {
      const records = lookupColophon(coloBin, url);
      if (records.length > 0) {
        annotations.push(formatAnnotation(url, records));
      }
    }

    if (annotations.length === 0) return;

    return {
      content: [
        ...event.content,
        { type: "text", text: annotations.join("\n") },
      ],
    };
  });
}
