# RFC 10073 test vectors

`rfc10073-testvectors.json` is the test vector file RFC 10073 (Composite ML-DSA) cites as
[TestVectors]: `src/testvectors.json` of <https://github.com/lamps-wg/draft-composite-sigs> at
commit `f0627ab34acfe1aee0abce4bee91ed2b577eab76` (2026-01-07), unchanged.

SHA-256: `a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0`

The file gives one message (`m`), one context (`ctx`) and, for each algorithm, a public key, a
private key (raw and PKCS#8), a self-signed certificate, and a signature without and with the
context. `CompositeMlDsaRfcVectorTests` checks every composite entry; the three plain ML-DSA
entries are not composite and are ignored.
