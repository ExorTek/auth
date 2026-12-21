---
'@exortek/apikey': patch
---

The in-memory store now deep-copies records on the way in and out, and `verifyApiKey` returns a frozen `scopes` array. Before, a handler that did `req.apiKey.scopes.push('admin:*')` permanently widened the stored key for every later request in single-process and test setups.
