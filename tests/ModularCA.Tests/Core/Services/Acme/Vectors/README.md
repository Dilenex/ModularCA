# RFC 9964 (ML-DSA for JOSE and COSE): the JOSE examples

`rfc9964-appendix-a1.json` holds the three examples of Appendix A.1 of RFC 9964 (May 2026,
<https://www.rfc-editor.org/rfc/rfc9964.txt>), taken from the RFC text on 2026-12-06 with the
folded lines joined and nothing else changed: for each of ML-DSA-44, ML-DSA-65 and ML-DSA-87 the
JWK as printed (`kty` `AKP`, `alg`, `pub`, `priv`, and its RFC 7638 thumbprint as `kid`), the
all-zero 32-byte seed in hex (`priv`), and a compact JWS signed with that key (`jws`).

`AcmeMlDsaAccountKeyTests` checks the thumbprints (RFC 9964 section 6: `alg`, `kty`, `pub`, in
that order), the public key derived from the seed, and the signatures. The RFC text itself is not
kept in the repository.
