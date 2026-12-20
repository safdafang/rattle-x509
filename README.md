<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-x509: formally verified ASN.1 DER and X.509 v3 validator for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-x509/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-x509/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-x509/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-x509?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-6%2F6%20targets-1b7a4b" alt="Proved 6/6">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified zero-allocation ASN.1 DER parser and X.509 v3 chain validator for Rattle.</b><br>
  Strict ITU-T X.690 DER decoding, RFC 5280 certificate policy checks, and Ed25519 signature verification over<br>
  <a href="https://github.com/safdafang/rattle-crypto">rattle-crypto</a>, compiled under <code>#![total]</code> and checked in AnTT down to x86-64 verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#differential-testing">Differential testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

X.509 and ASN.1 parsers are a recurring source of high-severity vulnerabilities: non-canonical BER length malleability, indefinite-length or zero-length TLV infinite loops, unbounded recursion stack overflows on crafted nested sequences, accepted trailing bytes, algorithm substitution between `TBSCertificate` and outer `signatureAlgorithm`, ignored `BasicConstraints` or `pathLenConstraint`, silently skipped unknown critical extensions, and malleable elliptic-curve signatures.

**rattle-x509** implements a modular, zero-allocation ASN.1 DER and X.509 v3 verification stack in [Rattle](https://github.com/anthropics/rattle) backed by [`safdafang/rattle-crypto`](https://github.com/safdafang/rattle-crypto) (`v0.3.0`). Every crate builds under `#![targets("x86_64-linux")]` and `#![total]` with AnTT proofs, x86-64 machine-code verdicts, and zero `proved = False` escape hatches.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running contracts, AnTT proofs, x86-64 verdicts, OpenSSL 3 differential tests, and O3 benchmarks" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//der:x509_der` | ITU-T X.690 | Strict zero-copy DER reader and encoder: canonical TLV lengths, no indefinite/BER lengths, minimal `INTEGER`, strict `BOOLEAN`, padded `BIT STRING` check, canonical VLQ `OID`, `UTCTime`/`GeneralizedTime`, iterative `validate_der_tree` (`MAX_DER_DEPTH = 32`) |
| `//x509:x509_cert` | RFC 5280 / 8410 | Zero-allocation X.509 v3 `Certificate` and `TBSCertificate` parser, Ed25519/X25519 SPKI, `BasicConstraints`, `KeyUsage`, `SubjectAltName` (+ RFC 6125 DNS wildcard matching), duplicate extension rejection, SHA-256/SHA-512 fingerprints |
| `//verify:x509_verify` | RFC 5280 / 8032 | Fail-closed verification via explicit Unix timestamps (no system clock), `ed25519::verify_strict`, `isCA` / `keyCertSign` / `pathLenConstraint`, `verify_root`, `verify_chain_{2,3,4}`, `verify_chain_3_for_dns`, unknown critical extension refusal |
| `//:rattle_x509` | Umbrella | Re-exports `der`, `cert`, and `verify` with an end-to-end 3-tier Ed25519 PKI chain test |
| `//benches:x509_bench` | O3 binary | Proved `o3 = True` single-threaded benchmark (`us/op` and `ops/s`) for DER tree validation, X.509 parsing, and chain verification |
| `//tools/diff_oracle:x509_oracle` | O3 binary | Proved `o3 = True` stdin/stdout oracle used by CI to cross-check verdicts against OpenSSL 3 |

## Formal guarantees

Every target in this repository satisfies the static policy enforced in [CI](.github/workflows/ci.yml):

| Property | Where proved | Guarantee |
|---|---|---|
| Hygiene & memory safety | All 6 targets | Zero `unsafe`, zero AnTT `axiom`, zero `?` proof holes, zero `proved = False`; every slice index and cast is proved in bounds under `#![total]` |
| Strict DER cursor advancement | `//der:x509_der` (`read_tlv`, `StrictTlvChain`, `tlv_cursor_no_loop`, `tlv_walk_bounded`) | Every decoded TLV advances the cursor by at least 2 bytes (`pos + 2 <= value_start <= value_end <= end`), proving termination and impossibility of infinite loops even on zero-length elements |
| Hard ASN.1 nesting depth limit | `//der:x509_der` (`enter_constructed`, `validate_der_tree`, `der_tree_enter_descent`) | Iterative explicit-stack tree walker with `MAX_DER_DEPTH = 32` and strict linear measure `2 * (len - pos) + depth`; stack overflow is impossible |
| Canonical DER lengths & zero trailing bytes | `//der:x509_der` (`parse_length`, `write_length`, `read_exact_tlv`, `CanonicalDerLength`) | Long-form lengths are proved `>= 128` with non-zero first octet (`0x81..=0x84`); indefinite `0x80`, non-canonical BER, and trailing bytes are rejected |
| Bounds-safe zero-copy spans | `//x509:x509_cert` (`parse_certificate`, `ValidSpan`, `NonEmptySpan`) | Every extracted span (`tbs_span`, `serial_span`, `issuer_span`, `subject_span`, `san.entries_span`) is proved inside `0..buf.len()` |
| Fail-closed chain verification | `//verify:x509_verify` (`verify_validity`, `verify_issuer_policy`, `verify_cert_issued_by`, `fail_closed_*`) | Unknown critical extension, expired or not-yet-valid timestamp, non-CA issuer, violated `pathLenConstraint`, missing `keyCertSign`, or failed `ed25519::verify_strict` always returns `Err` |

## Benchmarks

Measured with `bazel run //benches:x509_bench` (`o3 = True`, single thread, Intel Core i7-10750H x86-64 inside Linux container):

| Operation | Latency | Throughput | Input |
|---|---:|---:|---|
| `der::validate_der_tree` | **0.27 us/op** | **3,628,671 ops/s** | 300 B v3 leaf cert |
| `cert::parse_certificate` | **0.59 us/op** | **1,692,920 ops/s** | 300 B v3 leaf cert (includes full DER validation) |
| `verify::verify_cert_signature` | **211.06 us/op** | **4,737 ops/s** | Single Ed25519 `verify_strict` over TBS |
| `verify::verify_chain_2` | **435.28 us/op** | **2,297 ops/s** | 2-cert chain (`leaf -> root`, 562 B) |
| `verify::verify_chain_3` | **626.84 us/op** | **1,595 ops/s** | 3-cert chain (`leaf -> intermediate -> root`, 836 B) |
| `verify::verify_chain_3_for_dns` | **639.70 us/op** | **1,563 ops/s** | 3-cert chain + RFC 6125 SAN DNS check (836 B) |

## Differential testing

CI executes [tools/diff_test.py](tools/diff_test.py) against **OpenSSL 3 (`libcrypto.so.3` and `openssl verify -x509_strict` CLI)**:

```sh
bazel build //tools/diff_oracle:x509_oracle
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/x509_oracle" --chains 200
```

Each CI run executes **1,644 differential, policy, BER-rejection, and fuzz checks** across 200 randomized 3-tier Ed25519/X25519 chains (600+ real OpenSSL 3 certificates), verifying 100% verdict agreement on:

- Valid 2-, 3-, and 4-cert chains with `UTCTime` (pre-2050) and `GeneralizedTime` (2050+), Ed25519 and X25519 subject keys, multi-RDN names, `BasicConstraints` (`pathlen:0/1/2/3`), `KeyUsage`, `SubjectAltName` (exact/wildcard DNS, IPv4, IPv6), and non-critical unknown extensions.
- Exact SHA-256 certificate fingerprints and raw 32-byte public keys.
- Negative cases: BER indefinite/non-canonical lengths, non-minimal integers, non-canonical booleans, dirty BIT STRING padding, depth bombs (`depth > 32`), trailing bytes, tampered `TBSCertificate` and signatures, algorithm substitution, RFC 8410 NULL parameters, expired and not-yet-valid boundary timestamps (`notBefore - 1`, `notAfter + 1`), non-CA issuers (`CA:FALSE`, missing `BasicConstraints`, missing `keyCertSign`), `pathLenConstraint` violations, duplicate extensions, unknown critical extensions, wrong trust anchors, SAN hostname mismatches, and 200 randomized byte-level fuzz mutations.

## Usage

Depend on `rattle_x509` in your `MODULE.bazel` and `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "tls_verify_demo",
    deps = [
        "@rattle//library/std",
        "@rattle_x509//:rattle_x509",
    ],
)
```

Verify a 3-certificate Ed25519 chain (`leaf -> intermediate -> root`) at an explicit Unix timestamp and check the leaf's SAN DNS name and SHA-256 fingerprint:

```rust
use rattle_x509::{cert, der, verify};

// Optional standalone strict DER check (canonical lengths, depth <= 32, zero trailing bytes)
let max_depth = der::validate_der_tree(leaf_der)?;

// Full chain validation with explicit Unix timestamp (no ambient system clock)
let leaf = verify::verify_chain_3_for_dns(
    leaf_der,
    intermediate_der,
    root_der,
    now_unix,
    b"api.example.com",
)?;

let fp_sha256 = cert::fingerprint_sha256(leaf_der);
```

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent third-party security audit. Do not rely on compiled outputs in high-stakes production environments without independent review. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
