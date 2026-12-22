---
'@exortek/ua': minor
---

The bot guard takes an opt-in `verify` option: a claimed Google, Bing, Apple or Yandex crawler is checked by
forward-confirmed reverse DNS, with a timeout and a bounded cache, and impostors are blocked. A failed lookup is let
through unless `verify.onError` is `'block'`.
