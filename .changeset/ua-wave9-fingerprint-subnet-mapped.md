---
'@exortek/ua': patch
---

Fingerprint `subnet` mode no longer puts every IPv4 client behind a dual-stack listener into one subnet. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) now use the IPv4 /24, IPv6 zone ids (`fe80::1%eth0`) are dropped, and a trailing dotted quad expands to two hex groups. With `includeIP`, a mapped address now fingerprints the same as its plain IPv4 form, so stored fingerprints for such clients change once.
