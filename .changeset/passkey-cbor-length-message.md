---
'@exortek/passkey': patch
---

The CBOR decoder no longer says a 64-bit length "exceeds Number.MAX_SAFE_INTEGER" when it does not. A byte string, text string, array or map whose u64 length overruns the input now fails with "exceeds remaining input"; one that would fit is still rejected, as before, with "uses a 64-bit encoding, which is not supported". The error class and code (`DECODE_ERROR`) are unchanged.
