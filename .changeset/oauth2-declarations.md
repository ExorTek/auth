---
"@exortek/oauth2": patch
---

Fix the published TypeScript declarations, which named types they never declared.

- Every provider preset (`google`, `github`, `okta`, …) was declared as `(appOptions: ProviderAppOptions & Record<string, any>) => ResolvedProvider` with neither type in the file. With `skipLibCheck: false` a project failed to compile inside `node_modules`; with `skipLibCheck: true` both names became `any`, so a wrong or misspelt option and any member access on the result went unchecked. The presets are now typed as `ProviderFactory`: `clientId` must be a string, unknown options are refused, `okta` requires `issuer`, `facebook` takes `version`, and the result is a `ResolvedProvider`.
- `createOAuth().callback()` declared its `user` and `warnings` with undeclared names (`NormalizedUser`, `Warning`), and the server's `idTokenSigner` an undeclared `IdTokenInput`. They now resolve. `NormalizedUser` also lists `unverifiedEmail` (set when `security.unverifiedEmail` is `'omit'`) and `tenantId` (Entra presets).
- `onSuccess` / `onError` of the Express and Fastify login adapters were typed `(ctx: object) => unknown`, so `onSuccess: ({ res, user }) => …` did not compile under `strict`. They now receive the callback result plus the native request / response.
- The root entry exports the types `NormalizedUser`, `NormalizedUserFields`, `Warning`, `CallbackResult`, `ProviderAppOptions`, `ProviderDefinition`, `ProviderFactory` and `ResolvedProvider`. `defineProvider` takes the options type of a custom preset as a type parameter.

No runtime change. TypeScript code that passed options a preset does not accept now gets a compile error.
