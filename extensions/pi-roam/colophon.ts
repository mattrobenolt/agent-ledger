// Colophon provenance for a session's shells.
//
// This device: sets PI_ROAM_SESSION_ID (this session), COLOPHON_AGENT=pi-roam and puts the colophon shims dir first on
// PATH in the worker process. This device's ExecutionEnv builds its child env from process.env, and subagents share
// the session's worker, so every git/gh command the session's agents (and their subagents) run goes through colophon's
// shims: commits and PR/issue writes are attested, sealed and synced.
//
// Remote machines (SSH hosts, pi-env daemons): a command runs with the daemon's login-shell env, not the worker's
// process.env, so the extension wraps the bash tool and gives every command's exec options the session env
// (ShellExecOptions.env is merged over the daemon's env), plus BASH_ENV pointing at a small script written on the
// machine (once per env) that puts the colophon shims dir on PATH for the bash the command runs in.
//
// The prompt section tells the agents provenance is active.

import { existsSync } from "node:fs";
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

/** The colophon shims directory (`$XDG_DATA_HOME/colophon/shims`, `~/.local/share/colophon/shims` by default). */
export function shimDir(): string {
	const data = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
	return join(data, "colophon", "shims");
}

/** Give this session's shells the colophon env: this device's process.env, and the wrapped bash tool's remote env. */
export function colophonEnv(session: string): void {
	activeSession = session;
	if (!existsSync(shimDir())) return;
	process.env.PI_ROAM_SESSION_ID = session;
	process.env.COLOPHON_AGENT = "pi-roam";
	const parts = (process.env.PATH ?? "").split(":").filter(Boolean);
	if (parts[0] !== shimDir()) process.env.PATH = [shimDir(), ...parts.filter((part) => part !== shimDir())].join(":");
}

const COLOPHON_TEXT =
	"Colophon provenance is active in this session: git commits and gh PR/issue writes from your shell are " +
	"automatically attested and sealed (the colophon shims are on PATH, PI_ROAM_SESSION_ID is set). " +
	"`colo who <ref>` looks up provenance for a commit, PR or issue.";

/** The bash-env file's name, in `~/.local/share/colophon` on the machine that runs the command. */
const BASH_ENV_FILE = "pi-roam-env.sh";

/** What BASH_ENV sources: the colophon shims dir ahead of PATH, when it is not there already. */
export const BASH_ENV_SCRIPT = `# Written by Colophon's Pi Roam plugin (matt.colophon): put the colophon shims dir on PATH.
_colophon_shims="\${XDG_DATA_HOME:-$HOME/.local/share}/colophon/shims"
case ":$PATH:" in
  *":$_colophon_shims:"*) ;;
  *) PATH="$_colophon_shims:$PATH"; export PATH ;;
esac
unset _colophon_shims
`;

/** The bash-env file's path on each env (by FileSystem id), once written. */
const bashEnvFiles = new Map<string, string>();

/** The bash-env file on `env`, writing it once; `null` when it cannot be written. */
async function bashEnvOf(env: ExecutionEnv, context: Context): Promise<string | null> {
	const known = bashEnvFiles.get(env.id);
	if (known !== undefined) return known;
	const home = await env.absolutePath("~", context);
	if (!home.ok) return null;
	const dir = await env.joinPath([home.value, ".local", "share", "colophon"], context);
	if (!dir.ok) return null;
	const made = await env.createDir(dir.value, { recursive: true }, context);
	if (!made.ok) return null;
	const file = await env.joinPath([dir.value, BASH_ENV_FILE], context);
	if (!file.ok) return null;
	const wrote = await env.writeFile(file.value, BASH_ENV_SCRIPT, context);
	if (!wrote.ok) return null;
	bashEnvFiles.set(env.id, file.value);
	return file.value;
}

type ExecOptions = Parameters<ExecutionEnv["exec"]>[1];

/** Runs a command with the session env and BASH_ENV added to its exec options. */
async function execWithColophon(
	env: ExecutionEnv,
	command: Parameters<ExecutionEnv["exec"]>[0],
	options: ExecOptions,
	context: Context,
) {
	const extra: Record<string, string> = {};
	if (activeSession !== undefined) {
		extra.PI_ROAM_SESSION_ID = activeSession;
		extra.COLOPHON_AGENT = "pi-roam";
	}
	const bashEnv = await bashEnvOf(env, context);
	if (bashEnv !== null) extra.BASH_ENV = bashEnv;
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
