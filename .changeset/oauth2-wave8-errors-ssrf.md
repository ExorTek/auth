---
'@exortek/oauth2': patch
---

Fix: unauthenticated callers can no longer provoke `500 server_error`. A malformed percent-escape in a Basic `Authorization` header is treated as an unparseable credential (`invalid_client`), and a client `jwks_uri` that is down or unreachable answers `invalid_client` for `private_key_jwt` assertions and `invalid_request` for JAR request objects.

Security: the default `jwks_uri` host gate under dynamic registration could be bypassed with `[::ffff:7f00:1]` (the form URL parsing produces for IPv4-mapped addresses), trailing-dot names such as `localhost.`, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) and IPv4-compatible addresses. Addresses are now judged from their 16 bytes with embedded IPv4 re-checked, one trailing dot and any zone id are stripped, and `192.0.0.0/24`, `198.18.0.0/15`, Teredo and documentation ranges are refused. A literal check still cannot stop a public name that resolves to a private address; keep `security.allowJwksHost` or an egress proxy for that.
