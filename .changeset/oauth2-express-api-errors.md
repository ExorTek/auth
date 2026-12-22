---
'@exortek/oauth2': major
'@exortek/auth': major
---

**Breaking:** in `mode: 'api'` the Express login adapter now answers a failed start or callback with JSON `{ error, error_description }` and the error's status, as the Fastify adapter does, instead of calling `next(err)`. Web mode is unchanged.

To keep the previous behaviour, pass `onError: ({ req, error }) => req.next(error)`.
