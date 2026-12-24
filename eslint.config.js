import regexp from 'eslint-plugin-regexp';

export default [
  {
    files: ['packages/*/src/**/*.js'],
    plugins: { regexp },
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        process: 'readonly',
        Buffer: 'readonly',
        console: 'readonly',
        URL: 'readonly',
        URLSearchParams: 'readonly',
        TextEncoder: 'readonly',
        TextDecoder: 'readonly',
      },
    },
    rules: {
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
      'no-console': 'warn',
      'prefer-const': 'error',
      'no-var': 'error',
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      curly: ['error', 'all'],
      // shared's test helpers pull in node:test and optional Redis drivers;
      // a src import would inline them into a published bundle.
      'no-restricted-imports': ['error', { patterns: ['@exortek/shared/test-helpers/*'] }],
      'regexp/no-super-linear-backtracking': 'error',
      'regexp/no-super-linear-move': 'error',
      'regexp/no-misleading-capturing-group': 'error',
      'regexp/no-useless-quantifier': 'error',
      'regexp/optimal-quantifier-concatenation': 'error',
    },
  },
  {
    // Guards are bound once per package, in internal/guards.js (AGENTS.md).
    files: ['packages/*/src/**/*.js'],
    ignores: ['**/internal/guards.js', 'packages/shared/**'],
    rules: {
      'no-restricted-syntax': [
        'warn',
        {
          selector: "ImportDeclaration[source.value='@exortek/shared/asserts']",
          message: "Bind shared asserts in the package's internal/guards.js and import from there.",
        },
      ],
    },
  },
  {
    files: ['packages/*/tests/**/*.test.js', 'packages/shared/test-helpers/**/*.js', 'scripts/tests/**/*.test.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        process: 'readonly',
        Buffer: 'readonly',
        console: 'readonly',
        describe: 'readonly',
        it: 'readonly',
        test: 'readonly',
        before: 'readonly',
        after: 'readonly',
        beforeEach: 'readonly',
        afterEach: 'readonly',
      },
    },
    rules: {
      'no-console': 'off',
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },
  {
    ignores: ['**/dist/**', '**/node_modules/**'],
  },
];
