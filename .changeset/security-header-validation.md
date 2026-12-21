---
'@exortek/security': patch
---

`headers()` now validates what it serialises. CSP directive names must match `/^[a-z][a-z0-9-]*$/` once kebab-cased, and CSP source values and static header values (`referrerPolicy`, `coop`, and the rest) must not contain control characters (CR, LF, NUL, DEL, tab). CSP source values still reject `;` and `,`.

Behaviour change: malformed input that was previously accepted (a CR in a CSP value, a bad directive name, a control character in a static header value) now fails closed with `SecurityError` / `INVALID_ARGUMENT` at build time. Valid configurations and all presets are unaffected.
