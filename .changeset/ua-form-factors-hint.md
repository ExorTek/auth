---
"@exortek/ua": patch
---

Read the `Sec-CH-UA-Form-Factors` client hint. It was parsed as a brand list, so every value was discarded and `device.type` never reflected the form factor. With client hints enabled, `device.type` can now be `tablet`, `mobile`, `xr`, `wearable`, `embedded` or `smarttv` as reported by the browser.
