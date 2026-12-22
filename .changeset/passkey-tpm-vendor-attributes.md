---
'@exortek/passkey': minor
---

`tpm` attestation results now carry `attestation.tpm` (`manufacturer`, `model`,
`firmwareVersion`), parsed from the AIK certificate's subjectAltName when
present. Nothing new is required of the certificate.
