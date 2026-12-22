---
'@exortek/oauth2': minor
---

The `authenticateUser` hook now also receives `redirectUri`, `resource` (array) and the parsed `authorizationDetails`, so a consent screen can show what is being granted. New client option `skipConsent` (default `false`) reaches the hook as `ctx.skipConsent`; it is `false` for requests with `prompt=consent`, and dynamically registered clients never have it. Consent enforcement is described in the major entry.
