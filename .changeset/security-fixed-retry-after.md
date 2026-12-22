---
'@exortek/security': patch
---

`fixed` rate limiting now reports `reset` and `Retry-After` at the window boundary, where the budget actually returns. Before, they could overstate the wait by up to one window.
