---
"@exortek/oauth2": patch
---

The published type declarations are now type-checked against the source. Several public types that used to resolve to `any` are now concrete: `ResolvedProvider`, the `jwksOptions` provider option and the `stores` of `createServer`. TypeScript code that relied on the loose types may need adjusting; runtime behaviour is unchanged.
