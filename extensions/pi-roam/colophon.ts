// Colophon provenance for a session's shells.
//
// This device: sets PI_ROAM_SESSION_ID (this session), COLOPHON_AGENT=pi-roam and puts the colophon shims dir first on
// PATH in the worker process. This device's ExecutionEnv builds its child env from process.env, and subagents share
// the session's worker, so every git/gh command the session's agents (and their subagents) run goes through colophon's
// shims: commits and PR/issue writes are attested, sealed and synced.
//
// Remote machines (SSH hosts, pi-env daemons): a command runs with the daemon's login-shell env, not the worker's
// process.env, so the extension wraps the bash tool and gives every command's exec options the session env
// (ShellExecOptions.env is merged over the daemon's env) and a PATH with the colophon shims dir ahead of the machine's
// own; the machine's PATH is read once per env by a probe command. (BASH_ENV would be the other way to put the shims
// on PATH, but bash ignores it when SSH_CLIENT is set and bash was built with ssh-session support, as NixOS's is.)
//
// The prompt section tells the agents provenance is active.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { Context } from "@earendil-works/pi-roam/v1";
import {
	createCodingTools,
	defineExtension,
	type ExecutionEnv,
	section,
	type ToolExecutionApi,
	type ToolRegistration,
	wrapTool,
} from "@earendil-works/pi-roam/v1/worker";
import { colophonPlugin } from "./plugin.ts";

/** The session whose worker this is, while its colophon env is in force. */
let activeSession: string | undefined;

/** The Pi page's address for the session, when its port is known. */
let activeSessionUrl: string | undefined;

/** The colophon shims directory (`$XDG_DATA_HOME/colophon/shims`, `~/.local/share/colophon/shims` by default). */
export function shimDir(): string {
	const data = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
	return join(data, "colophon", "shims");
}

/**
 * The session's page in this Pi: `http://localhost:<port>/at/w/<session>`. The port is the Pi's own `port.json`, two
 * folders above the worker's private directory (`.../pis/<pi>/workers/<session>`). `undefined` when it can't be read.
 */
export function sessionUrlOf(workerDir: string, session: string): string | undefined {
	try {
		const { port } = JSON.parse(readFileSync(join(workerDir, "..", "..", "port.json"), "utf8")) as {
			port?: unknown;
		};
		if (typeof port === "number" && Number.isInteger(port) && port > 0 && port <= 65535) {
			return `http://localhost:${port}/at/w/${session}`;
		}
	} catch {
		// No port.json (or unreadable): no session link.
	}
	return undefined;
}

/** Give this session's shells the colophon env: this device's process.env, and the wrapped bash tool's exec env. */
export function colophonEnv(session: string, sessionUrl?: string): void {
	activeSession = session;
	activeSessionUrl = sessionUrl;
	if (!existsSync(shimDir())) return;
	process.env.PI_ROAM_SESSION_ID = session;
	process.env.COLOPHON_AGENT = "pi-roam";
	if (sessionUrl !== undefined) process.env.PI_ROAM_SESSION_URL = sessionUrl;
	const parts = (process.env.PATH ?? "").split(":").filter(Boolean);
	if (parts[0] !== shimDir()) process.env.PATH = [shimDir(), ...parts.filter((part) => part !== shimDir())].join(":");
}

const COLOPHON_TEXT =
	"Colophon provenance is active in this session: git commits and gh PR/issue writes from your shell are " +
	"automatically attested and sealed (the colophon shims are on PATH, PI_ROAM_SESSION_ID is set). " +
	"`colo who <ref>` looks up provenance for a commit, PR or issue.";

type ExecOptions = Parameters<ExecutionEnv["exec"]>[1];
type ExecResult = Awaited<ReturnType<ExecutionEnv["exec"]>>;

/** The PATH of each env (by FileSystem id), read once by a probe command; `null` when it could not be read. */
const envPaths = new Map<string, string | null>();

/** The machine's own PATH, read by running a command there without any env of ours. */
async function pathOf(env: ExecutionEnv, context: Context): Promise<string | null> {
	const known = envPaths.get(env.id);
	if (known !== undefined) return known;
	let text = "";
	const result = await env.exec(
		'printf %s "$PATH"',
		{
			cwd: env.cwd,
			onOutput: (chunk, _context, info) => {
				if (info.stream === "stdout") text += chunk;
			},
		},
		context,
	);
	if (!result.ok || result.value.exitCode !== 0 || text === "") return null;
	envPaths.set(env.id, text);
	return text;
}

/** The colophon shims directory on `env`'s machine (`~/.local/share/colophon/shims`), or `null`. */
async function shimDirOf(env: ExecutionEnv, context: Context): Promise<string | null> {
	const home = await env.absolutePath("~", context);
	if (!home.ok) return null;
	const dir = await env.joinPath([home.value, ".local", "share", "colophon", "shims"], context);
	return dir.ok ? dir.value : null;
}

/** Runs a command with the session env and the shims on PATH added to its exec options. */
async function execWithColophon(
	env: ExecutionEnv,
	command: Parameters<ExecutionEnv["exec"]>[0],
	options: ExecOptions,
	context: Context,
): Promise<ExecResult> {
	const extra: Record<string, string> = {};
	if (activeSession !== undefined) {
		extra.PI_ROAM_SESSION_ID = activeSession;
		extra.COLOPHON_AGENT = "pi-roam";
		if (activeSessionUrl !== undefined) extra.PI_ROAM_SESSION_URL = activeSessionUrl;
	}
	const path = await pathOf(env, context);
	const shims = await shimDirOf(env, context);
	if (path !== null && shims !== null && !path.split(":").includes(shims)) extra.PATH = `${shims}:${path}`;
	return env.exec(command, { ...options, env: { ...options?.env, ...extra } }, context);
}

/** `api` with its env's `exec` adding the colophon env to every command. */
export function withColophon(api: ToolExecutionApi): ToolExecutionApi {
	const env = api.env;
	if (env === undefined) return api;
	const wrapped = new Proxy(env, {
		get(target, property) {
			if (property === "exec") {
				return (command: Parameters<ExecutionEnv["exec"]>[0], options: ExecOptions, context: Context) =>
					execWithColophon(target, command, options, context);
			}
			const value = Reflect.get(target, property, target);
			return typeof value === "function" ? value.bind(target) : value;
		},
	});
	return { ...api, env: wrapped };
}

/** The bash tool with the colophon env on its executions. */
function wrapBash(tool: ToolRegistration): ToolRegistration {
	return {
		...tool,
		execute: (args, api, context) => tool.execute(args, withColophon(api), context),
	};
}

const bashTool = createCodingTools().tools?.find((tool) => tool.name === "bash");

/** The prompt section that tells the agents colophon is active, and the bash wrapper for remote shells. */
export const COLOPHON = defineExtension({
	name: colophonPlugin.id("colophon"),
	sections: [section("colophon", () => COLOPHON_TEXT)],
	wraps: bashTool === undefined ? [] : [wrapTool(bashTool as ToolRegistration, wrapBash)],
});
