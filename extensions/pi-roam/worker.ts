// The colophon plugin on a session's worker: gives the session's shells the colophon provenance env and tells the
// agents in the prompt that provenance is active.

import { contribute, defineFacet } from "@earendil-works/pi-roam/v1";
import { WorkerRuntime } from "@earendil-works/pi-roam/v1/worker";
import { HarnessPlugins } from "@earendil-works/pi-roam/v1/worker/harness";
import { COLOPHON, colophonEnv, sessionUrlOf } from "./colophon.ts";
import { colophonPlugin } from "./plugin.ts";

export default defineFacet((host, self) => {
	self.contribute(HarnessPlugins, [COLOPHON]);
	// A registry is read from an object's self (a facet's setup only contributes), so the env comes from a
	// host-lifetime object of its own.
	contribute(host, colophonPlugin.id("env"), (part) => {
		const runtime = part.registry(WorkerRuntime).value;
		colophonEnv(runtime.session, sessionUrlOf(runtime.dir, runtime.session));
	});
});
