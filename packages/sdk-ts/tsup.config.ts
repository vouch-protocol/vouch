import { defineConfig } from 'tsup';

// The core's JavaScript glue is bundled into both builds, so the CommonJS
// build never has to require an ES module. The .wasm file itself is read from
// the installed @vouch-protocol-official/core-wasm package (see src/core.ts).
export default defineConfig({
  noExternal: ['@vouch-protocol-official/core-wasm'],
});
