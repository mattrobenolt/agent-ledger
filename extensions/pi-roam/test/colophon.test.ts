import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { colophonEnv, shimDir } from "../colophon.ts";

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
