// @ts-check
// A checker for people working on the SDK. Nothing here ships: eslint and its
// plugins are devDependencies, and this file is not in package.json "files".
const { defineConfig } = require('eslint/config');
const js = require('@eslint/js');
const tseslint = require('typescript-eslint');

module.exports = defineConfig(
  {
    ignores: [
      'dist/',
      'node_modules/',
      'coverage/',
      'tests/.doc-examples/',
      // Written by scripts/reference/gen_help.py, not by hand.
      'src/help-data.ts',
      '**/*.js',
      '**/*.cjs',
      '**/*.mjs',
    ],
  },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ['**/*.ts'],
    languageOptions: {
      parserOptions: {
        project: './tsconfig.eslint.json',
        tsconfigRootDir: __dirname,
      },
    },
    linterOptions: {
      reportUnusedDisableDirectives: 'error',
    },
    rules: {
      // Rules that use the types to catch real bugs.
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        {
          argsIgnorePattern: '^_',
          varsIgnorePattern: '^_',
          caughtErrorsIgnorePattern: '^_',
          destructuredArrayIgnorePattern: '^_',
          ignoreRestSiblings: true,
        },
      ],
      // Answers from the core are plain JSON, and the public answer types say any on purpose.
      '@typescript-eslint/no-explicit-any': 'off',
      // Core errors are rewritten into the same message every language gives.
      'preserve-caught-error': 'off',
      // A fail-closed start such as `let ok = false` before a try is kept on purpose.
      'no-useless-assignment': 'off',
    },
  },
);
