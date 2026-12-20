# Contributing

Contributions that strengthen AnTT proofs, expand X.509 v3 extension support, or add OpenSSL 3 differential and adversarial test cases are welcome.

## Verification requirements

Every pull request must pass the full CI suite:

- No `unsafe` blocks in `.rt` sources.
- No `proved = False` or `unproved` attributes in `BUILD.bazel`.
- No `axiom` declarations or `?` holes in `.antt` files.
- All targets build and pass `bazel test //...` cleanly under `#![total]`.
- OpenSSL 3 differential, policy, BER-rejection, and fuzz tests (`tools/diff_test.py`) pass with zero mismatches and zero panics.
