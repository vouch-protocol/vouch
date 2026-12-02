// Vouch Protocol test revocation registry (Cloudflare Worker), served at
// https://revocation.vouch-protocol.com. It publishes a fixed status list and
// pre-issued samples with known outcomes, a live weekly status list for
// credentials anyone can mint and revoke, a DID-level revocation list, and
// DID documents for its test identities. It is a test registry: its lists
// cover only the test identities on this host and never any real credential.
//
// This file only wires the runtime: the canonical core (WASM), the routes in
// app.js and the Durable Object in registry.js. All keys come from one Worker
// secret, REVOCATION_SEED_B64.
import init, * as core from "@vouch-protocol-official/core-wasm";
import wasmModule from "@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm";
import { handle } from "./app.js";
import { RevocationRegistry, configureCore } from "./registry.js";

let ready;
async function loadCore() {
  if (!ready) ready = init({ module_or_path: wasmModule });
  await ready;
  return core;
}

configureCore(loadCore);

export { RevocationRegistry };

export default {
  async fetch(request, env) {
    return handle(request, env, await loadCore());
  },
};
