import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { Context } from "@earendil-works/pi-roam/v1";
import type { ToolExecutionApi } from "@earendil-works/pi-roam/v1/worker";
import { BASH_ENV_SCRIPT, colophonEnv, shimDir, withColophon } from "../colophon.ts";

const TOUCHED = ["XDG_DATA_HOME", "PATH", "PI_ROAM_SESSION_ID", "COLOPHON_AGENT"] as const;

/** Runs `body` with the colophon env vars saved and restored, and `XDG_DATA_HOME` in a fresh folder. */
function withDataHome(body: (data: string) => void): void {
	const saved = new Map(TOUCHED.map((key) => [key, process.env[key]]));
	const data = mkdtempSync(join(tmpdir(), "colophon-pi-roam-"));
	process.env.XDG_DATA_HOME = data;
	try {
		body(data);
	} finally {
		for (const [key, value] of saved) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
	}
}

test("no shims installed: nothing changes", () => {
	withDataHome(() => {
		delete process.env.PI_ROAM_SESSION_ID;
		delete process.env.COLOPHON_AGENT;
		process.env.PATH = "/usr/bin";
		colophonEnv("session-1");
		assert.equal(process.env.PI_ROAM_SESSION_ID, undefined);
		assert.equal(process.env.COLOPHON_AGENT, undefined);
		assert.equal(process.env.PATH, "/usr/bin");
	});
});

test("shims installed: session id, agent and the shims dir first on PATH, once", () => {
	withDataHome((data) => {
		mkdirSync(join(data, "colophon", "shims"), { recursive: true });
		process.env.PATH = `/usr/bin:${shimDir()}:/bin`;
		colophonEnv("session-1");
		assert.equal(process.env.PI_ROAM_SESSION_ID, "session-1");
		assert.equal(process.env.COLOPHON_AGENT, "pi-roam");
		assert.equal(process.env.PATH, `${shimDir()}:/usr/bin:/bin`);
		colophonEnv("session-2");
		assert.equal(process.env.PI_ROAM_SESSION_ID, "session-2");
		assert.equal(process.env.PATH, `${shimDir()}:/usr/bin:/bin`, "prepended once");
	});
});

/** A fake ExecutionEnv recording its exec calls and written files; other members are not used. */
function fakeEnv(id: string) {
	const execs: { command: unknown; options: { env?: Record<string, string> } | undefined }[] = [];
	const files = new Map<string, string>();
	const env = {
		id,
		cwd: "/work",
		absolutePath: async (path: string) => ({ ok: true, value: path === "~" ? "/home/tester" : path }),
		joinPath: async (parts: string[]) => ({ ok: true, value: parts.join("/") }),
		createDir: async () => ({ ok: true, value: undefined }),
		writeFile: async (path: string, content: string) => {
			files.set(path, content);
			return { ok: true, value: undefined };
		},
		exec: async (command: unknown, options: { env?: Record<string, string> } | undefined) => {
			execs.push({ command, options });
			return { ok: true, value: { exitCode: 0 } };
		},
	};
	return { env, execs, files };
}

test("wrapped bash exec adds the session env and BASH_ENV to the command's env", async () => {
	colophonEnv("session-remote");
	const { env, execs, files } = fakeEnv("test-env-1");
	const api = withColophon({ env } as unknown as ToolExecutionApi);
	assert.equal(api.env?.id, "test-env-1", "other env members pass through");
	const context = {} as Context;
	const result = await api.env?.exec("echo hi", { env: { FOO: "1" } }, context);
	assert.equal(result?.ok, true);
	assert.deepEqual(execs[0]?.options?.env, {
		FOO: "1",
		PI_ROAM_SESSION_ID: "session-remote",
		COLOPHON_AGENT: "pi-roam",
		BASH_ENV: "/home/tester/.local/share/colophon/pi-roam-env.sh",
	});
	assert.equal(files.get("/home/tester/.local/share/colophon/pi-roam-env.sh"), BASH_ENV_SCRIPT);
	await api.env?.exec("echo again", undefined, context);
	assert.equal(files.size, 1, "the bash-env file is written once");
});
