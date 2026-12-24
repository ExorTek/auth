---
'@exortek/ua': patch
---

Tighten browser, mobile, XR and bot detection regexes to eliminate super-linear backtracking and misleading captures (e.g. requiring a delimiter between version tokens and `Electron/` or a word boundary after `Quest` models before `VR`).
