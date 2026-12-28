import { resolve } from 'node:path';

import { defineConfig } from 'tsup';

/**
 * Each entry loads its MCP SDK through `sdk-one.ts` or `sdk-two.ts`, which wait
 * for it at the top level so a missing SDK says how to install it. CommonJS
 * cannot wait at the top level, so its build takes the `.cjs.ts` file beside
 * each, which loads the SDK with `require`.
 */
export default defineConfig({
  entry: ['src/index.ts', 'src/server.ts'],
  format: ['cjs', 'esm'],
  dts: true,
  clean: true,
  esbuildPlugins: [
    {
      name: 'sdk-loader-per-format',
      setup(build) {
        if (build.initialOptions.format !== 'cjs') return;
        build.onResolve({ filter: /^\.\/sdk-(one|two)\.js$/ }, (args) => ({
          path: resolve(args.resolveDir, args.path.replace(/\.js$/, '.cjs.ts')),
        }));
      },
    },
  ],
});
