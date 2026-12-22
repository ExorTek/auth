---
'@exortek/passkey': patch
---

The CBOR decoder accepts a string, array or map length encoded with a 64-bit argument when the input can hold it. RFC 8949 allows such non-minimal encodings, and an authenticator that emits one was refused with `DECODE_ERROR`. A 64-bit length larger than the remaining input is still refused before anything is allocated.
