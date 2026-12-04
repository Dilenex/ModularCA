# ML-KEM test vectors

Downloaded 2026-12-04 with the owner's permission; every file is unchanged.

| File | Source | SHA-256 |
|---|---|---|
| `acvp-ml-kem-keygen-fips203.json` | `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` of <https://github.com/usnistgov/ACVP-Server> at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `acvp-ml-kem-encapdecap-fips203.json` | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`, same repository and commit | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `rfc9935.txt` | <https://www.rfc-editor.org/rfc/rfc9935.txt> (ML-KEM in X.509 certificates) | `9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f` |
| `rfc9936.txt` | <https://www.rfc-editor.org/rfc/rfc9936.txt> (ML-KEM in CMS) | `7bbac39e518bed30b85fcfd1ba9d385219d4ad38dbd952f648649158920d86a5` |

The NIST files are the ACVP "internal projection": each test carries its inputs and the expected
answer. Key generation has 25 tests for each of ML-KEM-512, 768 and 1024 (seeds `d` and `z` to an
encapsulation key and a decapsulation key). The second file has, per parameter set, 25
encapsulation tests (key and randomness `m` to ciphertext and shared secret), 10 decapsulation
tests, and 10 each of the encapsulation-key and decapsulation-key checks of FIPS 203.

The RFC texts are kept whole. RFC 9935 Appendix C holds example private keys in each of the three
forms (seed, expanded, both), public keys and certificates for the three parameter sets. RFC 9936
Appendix C holds one worked example: an ML-KEM-512 public key, a CMS authenticated-enveloped-data
message to it, and the private key that opens it. A test reads the PEM blocks out of the text.

RFC 9936 section 2.2.1 fixes the pairing the product follows: HKDF with SHA-256 as the key
derivation function; AES-Wrap-128 for ML-KEM-512 and AES-Wrap-256 for ML-KEM-768 and ML-KEM-1024.
