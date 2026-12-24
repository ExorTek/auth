---
'@exortek/apikey': minor
---

`createApiKey` now accepts `/` in scope strings so path- and URL-style scopes such as `repo/read` and `https://api.example.com/read` pass validation.
