---
"@exortek/oidc": patch
---

The Express login handlers await an async `onSuccess`. Its rejection now reaches `onError`, as in the Fastify plugin, instead of the app's error handler on Express 5 or an unhandled rejection that ended the process on Express 4. An error that still escapes, such as one thrown by an async `onError`, goes to `next(err)`, and the flow cookie is not re-expired once `onSuccess` has sent the response.
