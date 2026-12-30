// Colophon provenance for a session's shells.
//
// Sets PI_ROAM_SESSION_ID (this session), COLOPHON_AGENT=pi-roam and puts the colophon shims dir first on PATH in the
// worker process. This device's ExecutionEnv builds its child env from process.env, and subagents share the session's
// worker, so every git/gh command the session's agents (and their subagents) run goes through colophon's shims: commits
// and PR/issue writes are attested, sealed and synced. The prompt section tells the agents so.

import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { defineExtension, section } from "@earendil-works/pi-roam/v1/worker";
import { colophonPlugin } from "./plugin.ts";

/** The colophon shims directory (`$XDG_DATA_HOME/colophon/shims`, `~/.local/share/colophon/shims` by default). */
export function shimDir(): string {
	const data = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
	return join(data, "colophon", "shims");
}

/** Give this session's shells the colophon env; no-op when the shims are not installed. */
export function colophonEnv(session: string): void {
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

/** The prompt section that tells the agents colophon is active. */
export const COLOPHON = defineExtension({
	name: colophonPlugin.id("colophon"),
	sections: [section("colophon", () => COLOPHON_TEXT)],
});
