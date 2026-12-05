/**
 * Loads the Vouch Protocol WASM core in the browser.
 *
 * The build copies the published npm package @vouch-protocol-official/core-wasm
 * into /wasm (scripts/copy-wasm.mjs), and the module is fetched from there at
 * runtime, so the static export never bundles it and the binary is never
 * committed. This is the same loader the interactive demos use.
 */

export type VouchCore = {
  generateEd25519: () => string;
  issueCredential: (requestJson: string) => string;
  verifyProof: (credentialJson: string, publicB64: string) => boolean;
};

let corePromise: Promise<VouchCore> | null = null;

export function loadVouchCore(): Promise<VouchCore> {
  if (!corePromise) {
    corePromise = (async () => {
      // new Function keeps both the bundler and the type checker out of the way,
      // so the module is fetched straight from /wasm at runtime.
      const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<Record<string, unknown>>;
      const mod = await dynamicImport('/wasm/vouch_core_wasm.js');
      await (mod.default as () => Promise<unknown>)();
      return mod as unknown as VouchCore;
    })().catch((e) => {
      // Let a later click try again after a failed fetch.
      corePromise = null;
      throw e;
    });
  }
  return corePromise;
}
