---
'@exortek/jws': patch
---

Fix: `sign` with `b64: false` now rejects compact payloads outside the RFC 7797 §5.2 alphabet (`%x20-2D / %x2F-7E`) with `INVALID_PAYLOAD`. Previously a non-UTF-8 payload was decoded lossily into the compact segment while the signature covered the raw bytes, producing a token no verifier could check. Use `signDetached` for other payloads.
