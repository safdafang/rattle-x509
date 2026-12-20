# Security Policy

## Scope and status

`rattle-x509` is a formally verified zero-allocation ASN.1 DER parser and X.509 v3 certificate and chain validator built on Anthropic's research-preview Rattle compiler and AnTT proof assistant, backed by `safdafang/rattle-crypto` for strict Ed25519 signature verification and SHA-256/SHA-512 digests. Neither upstream Rattle nor this crate collection has undergone an independent third-party security audit. Do not rely on compiled outputs in high-stakes production environments without independent review.

## Reporting a vulnerability

If you discover a soundness bug, DER canonicalization bypass, RFC 5280 validation flaw, or differential mismatch against OpenSSL 3, please open a private security advisory on GitHub rather than filing a public issue.
