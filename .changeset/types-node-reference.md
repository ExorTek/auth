---
"@exortek/apikey": patch
"@exortek/challenge": patch
"@exortek/crypto": patch
"@exortek/jwe": patch
"@exortek/jwk": patch
"@exortek/jwks": patch
"@exortek/jws": patch
"@exortek/jwt": patch
"@exortek/magic-link": patch
"@exortek/oauth2": patch
"@exortek/otp": patch
"@exortek/paseto": patch
"@exortek/passkey": patch
"@exortek/password": patch
"@exortek/security": patch
"@exortek/session": patch
---

The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

`@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.
