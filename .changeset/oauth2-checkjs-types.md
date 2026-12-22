---
"@exortek/oauth2": patch
---

The published type declarations are now type-checked against the source. Several public types that used to resolve to `any` are now concrete: `ResolvedProvider`, the `jwksOptions` provider option (which pointed at a type `@exortek/jwks` does not export from its root) and the `stores` of `createServer`. `OAuthConfig.baseUrl` and `callback` are now optional, as they already were at runtime when every provider sets `redirectUri`. TypeScript code that relied on the loose types may need adjusting; runtime behaviour is unchanged.
