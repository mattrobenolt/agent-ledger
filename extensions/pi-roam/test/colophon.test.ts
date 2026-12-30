import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { Context } from "@earendil-works/pi-roam/v1";
import type { ToolExecutionApi } from "@earendil-works/pi-roam/v1/worker";
import { colophonEnv, sessionUrlOf, shimDir, withColophon } from "../colophon.ts";

const TOUCHED = ["XDG_DATA_HOME", "PATH", "PI_ROAM_SESSION_ID", "COLOPHON_AGENT", "PI_ROAM_SESSION_URL"] as const;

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
		colophonEnv("session-1", "http://localhost:8799/at/w/session-1");
		assert.equal(process.env.PI_ROAM_SESSION_ID, "session-1");
		assert.equal(process.env.COLOPHON_AGENT, "pi-roam");
		assert.equal(process.env.PI_ROAM_SESSION_URL, "http://localhost:8799/at/w/session-1");
		assert.equal(process.env.PATH, `${shimDir()}:/usr/bin:/bin`);
		colophonEnv("session-2");
		assert.equal(process.env.PI_ROAM_SESSION_ID, "session-2");
		assert.equal(process.env.PATH, `${shimDir()}:/usr/bin:/bin`, "prepended once");
	});
});

type FakeOptions = {
	env?: Record<string, string>;
	onOutput?: (text: string, context: unknown, info: { stream: "stdout" | "stderr" }) => void;
};

/** A fake ExecutionEnv answering the PATH probe and recording its exec calls; other members are not used. */
function fakeEnv(id: string, path: string) {
	const execs: { command: unknown; options: FakeOptions | undefined }[] = [];
	let probes = 0;
	const env = {
		id,
		cwd: "/work",
		absolutePath: async (p: string) => ({ ok: true, value: p === "~" ? "/home/tester" : p }),
		joinPath: async (parts: string[]) => ({ ok: true, value: parts.join("/") }),
		exec: async (command: unknown, options: FakeOptions | undefined, context: unknown) => {
			if (command === 'printf %s "$PATH"') {
				probes += 1;
				options?.onOutput?.(path, context, { stream: "stdout" });
				return { ok: true, value: { exitCode: 0 } };
			}
			execs.push({ command, options });
			return { ok: true, value: { exitCode: 0 } };
		},
	};
	return { env, execs, probes: () => probes };
}

const SHIMS = "/home/tester/.local/share/colophon/shims";

test("wrapped bash exec adds the session env and the shims ahead of the machine's PATH", async () => {
	colophonEnv("session-remote", "http://localhost:8799/at/w/session-remote");
	const { env, execs, probes } = fakeEnv("test-env-1", "/usr/bin:/bin");
	const api = withColophon({ env } as unknown as ToolExecutionApi);
	assert.equal(api.env?.id, "test-env-1", "other env members pass through");
	const context = {} as Context;
	const result = await api.env?.exec("echo hi", { env: { FOO: "1" } }, context);
	assert.equal(result?.ok, true);
	assert.deepEqual(execs[0]?.options?.env, {
		FOO: "1",
		PI_ROAM_SESSION_ID: "session-remote",
		COLOPHON_AGENT: "pi-roam",
		PI_ROAM_SESSION_URL: "http://localhost:8799/at/w/session-remote",
		PATH: `${SHIMS}:/usr/bin:/bin`,
	});
	await api.env?.exec("echo again", undefined, context);
	assert.equal(probes(), 1, "the PATH probe runs once per env");
});

test("the session's url is read from the Pi's port.json above the worker's directory", () => {
	const root = mkdtempSync(join(tmpdir(), "colophon-pi-"));
	const workerDir = join(root, "pis", "default", "workers", "session-1");
	mkdirSync(workerDir, { recursive: true });
	assert.equal(sessionUrlOf(workerDir, "session-1"), undefined, "no port.json: no url");
	writeFileSync(join(root, "pis", "default", "port.json"), JSON.stringify({ port: 8799 }));
	assert.equal(sessionUrlOf(workerDir, "session-1"), "http://localhost:8799/at/w/session-1");
});

test("a PATH with the shims dir already on it is left as it is", async () => {
	const { env, execs } = fakeEnv("test-env-2", `${SHIMS}:/usr/bin`);
	const api = withColophon({ env } as unknown as ToolExecutionApi);
	await api.env?.exec("echo hi", undefined, {} as Context);
	assert.equal(execs[0]?.options?.env?.PATH, undefined);
});
