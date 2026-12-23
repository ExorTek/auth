---
"@exortek/apikey": patch
"@exortek/auth": patch
"@exortek/challenge": patch
"@exortek/crypto": patch
"@exortek/jwe": patch
"@exortek/jwk": patch
"@exortek/jwks": patch
"@exortek/jws": patch
"@exortek/jwt": patch
"@exortek/magic-link": patch
"@exortek/oauth2": patch
"@exortek/oidc": patch
"@exortek/opaque": patch
"@exortek/otp": patch
"@exortek/paseto": patch
"@exortek/passkey": patch
"@exortek/password": patch
"@exortek/security": patch
"@exortek/session": patch
"@exortek/ua": patch
---

Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
