---
'@exortek/oauth2': minor
---

**Behaviour change.** The device grant now honours `resource` (RFC 8707): it is validated at the device endpoint (`invalid_target` on a bad value), stored with the request, and bound to the access token `aud` and the refresh family. An `openid`-scoped device grant on an OpenID Provider also returns an `id_token`. Before, `resource` was silently ignored and no `id_token` was issued.

A redeemed `device_code` record is now deleted (built-in stores, optional `delete(deviceCode)` on custom ones), so a replay answers `expired_token` instead of `invalid_grant`. `server.device.getByUserCode/approve/deny` accept the code in any case and with or without the hyphen. The device endpoint retries `user_code` generation when a live request already uses the candidate, instead of overwriting its reverse index.
