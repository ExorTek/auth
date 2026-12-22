---
'@exortek/session': minor
---

Trusted-device cookies carry a device id (`issue(userId, { deviceId })`, random when omitted), readable with
`readDeviceId(req, userId)`. The new `isDeviceRevoked(userId, deviceId)` hook forgets a single device. When it is set,
cookies issued before this release carry no device id and are refused.
