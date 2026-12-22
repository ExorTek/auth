---
'@exortek/security': major
---

`safeRedirect` accepts only `https` absolute URLs by default. Before, the default was `['http', 'https']`, so `http://app.example.com/` passed for an allowlisted host and downgraded the user to cleartext. To keep the old behaviour, pass `allowedSchemes: ['http', 'https']`.
