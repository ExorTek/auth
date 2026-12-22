---
'@exortek/security': patch
---

`headers()` now rejects configuration it cannot send, with `INVALID_ARGUMENT` at construction:

- Permissions-Policy feature names must match `/^[a-z][a-z0-9-]*$/` once kebab-cased. Origins must be non-empty strings of visible ASCII without quotes, backslashes, commas or semicolons. Pass origins unquoted; the builder adds the quotes.
- Static header values and CSP source values must be printable ASCII. Use the punycode form for internationalised host names.

Most of these previously booted and then failed every response with `ERR_INVALID_CHAR`, or emitted a broken header.
