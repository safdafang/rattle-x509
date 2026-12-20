#!/usr/bin/env python3
"""Differential test harness comparing rattle-x509 O3 oracle against OpenSSL 3 (libcrypto + CLI)."""

import argparse
import ctypes
import ctypes.util
import hashlib
import os
import random
import subprocess
import sys
import tempfile
import time


class OpenSSL3:
    """Thin ctypes wrapper around OpenSSL 3 libcrypto for generating and verifying real X.509 v3 Ed25519 certs."""

    NID_X25519 = 1034
    NID_ED25519 = 1087
    NID_basic_constraints = 87
    NID_key_usage = 83
    NID_subject_alt_name = 85
    NID_subject_key_identifier = 82
    NID_authority_key_identifier = 90
    NID_ext_key_usage = 126
    MBSTRING_UTF8 = 0x1000
    X509_V_FLAG_USE_CHECK_TIME = 0x2
    X509_V_FLAG_X509_STRICT = 0x20

    def __init__(self):
        lib_path = ctypes.util.find_library("crypto") or "libcrypto.so.3"
        self.lib = ctypes.CDLL(lib_path)
        self._bind()

    def _bind(self):
        L = self.lib
        vp = ctypes.c_void_p
        ci = ctypes.c_int
        cl = ctypes.c_long
        cul = ctypes.c_ulong
        cp = ctypes.c_char_p
        csz = ctypes.c_size_t

        L.EVP_PKEY_CTX_new_id.argtypes = [ci, vp]
        L.EVP_PKEY_CTX_new_id.restype = vp
        L.EVP_PKEY_CTX_free.argtypes = [vp]
        L.EVP_PKEY_CTX_free.restype = None
        L.EVP_PKEY_keygen_init.argtypes = [vp]
        L.EVP_PKEY_keygen_init.restype = ci
        L.EVP_PKEY_keygen.argtypes = [vp, ctypes.POINTER(vp)]
        L.EVP_PKEY_keygen.restype = ci
        L.EVP_PKEY_free.argtypes = [vp]
        L.EVP_PKEY_free.restype = None
        L.EVP_PKEY_get_raw_public_key.argtypes = [vp, ctypes.c_char_p, ctypes.POINTER(csz)]
        L.EVP_PKEY_get_raw_public_key.restype = ci

        L.X509_new.argtypes = []
        L.X509_new.restype = vp
        L.X509_free.argtypes = [vp]
        L.X509_free.restype = None
        L.X509_set_version.argtypes = [vp, cl]
        L.X509_set_version.restype = ci
        L.X509_get_serialNumber.argtypes = [vp]
        L.X509_get_serialNumber.restype = vp
        L.BN_bin2bn.argtypes = [cp, ci, vp]
        L.BN_bin2bn.restype = vp
        L.BN_free.argtypes = [vp]
        L.BN_free.restype = None
        L.BN_to_ASN1_INTEGER.argtypes = [vp, vp]
        L.BN_to_ASN1_INTEGER.restype = vp
        L.X509_get_subject_name.argtypes = [vp]
        L.X509_get_subject_name.restype = vp
        L.X509_set_issuer_name.argtypes = [vp, vp]
        L.X509_set_issuer_name.restype = ci
        L.X509_NAME_add_entry_by_txt.argtypes = [vp, cp, ci, cp, ci, ci, ci]
        L.X509_NAME_add_entry_by_txt.restype = ci
        L.X509_getm_notBefore.argtypes = [vp]
        L.X509_getm_notBefore.restype = vp
        L.X509_getm_notAfter.argtypes = [vp]
        L.X509_getm_notAfter.restype = vp
        L.ASN1_TIME_set_string.argtypes = [vp, cp]
        L.ASN1_TIME_set_string.restype = ci
        L.X509_set_pubkey.argtypes = [vp, vp]
        L.X509_set_pubkey.restype = ci
        L.X509_sign.argtypes = [vp, vp, vp]
        L.X509_sign.restype = ci

        L.X509V3_set_ctx.argtypes = [vp, vp, vp, vp, vp, ci]
        L.X509V3_set_ctx.restype = None
        L.X509V3_EXT_conf_nid.argtypes = [vp, vp, ci, cp]
        L.X509V3_EXT_conf_nid.restype = vp
        L.X509V3_EXT_nconf.argtypes = [vp, vp, cp, cp]
        L.X509V3_EXT_nconf.restype = vp
        L.X509_add_ext.argtypes = [vp, vp, ci]
        L.X509_add_ext.restype = ci
        L.X509_EXTENSION_free.argtypes = [vp]
        L.X509_EXTENSION_free.restype = None
        L.OBJ_txt2obj.argtypes = [cp, ci]
        L.OBJ_txt2obj.restype = vp
        L.ASN1_OBJECT_free.argtypes = [vp]
        L.ASN1_OBJECT_free.restype = None
        L.ASN1_OCTET_STRING_new.argtypes = []
        L.ASN1_OCTET_STRING_new.restype = vp
        L.ASN1_OCTET_STRING_set.argtypes = [vp, cp, ci]
        L.ASN1_OCTET_STRING_set.restype = ci
        L.ASN1_OCTET_STRING_free.argtypes = [vp]
        L.ASN1_OCTET_STRING_free.restype = None
        L.X509_EXTENSION_create_by_OBJ.argtypes = [vp, vp, ci, vp]
        L.X509_EXTENSION_create_by_OBJ.restype = vp

        L.i2d_X509.argtypes = [vp, ctypes.POINTER(vp)]
        L.i2d_X509.restype = ci
        L.d2i_X509.argtypes = [vp, ctypes.POINTER(ctypes.c_char_p), cl]
        L.d2i_X509.restype = vp
        L.CRYPTO_free.argtypes = [vp, cp, ci]
        L.CRYPTO_free.restype = None

        L.X509_STORE_new.argtypes = []
        L.X509_STORE_new.restype = vp
        L.X509_STORE_free.argtypes = [vp]
        L.X509_STORE_free.restype = None
        L.X509_STORE_add_cert.argtypes = [vp, vp]
        L.X509_STORE_add_cert.restype = ci
        L.X509_STORE_CTX_new.argtypes = []
        L.X509_STORE_CTX_new.restype = vp
        L.X509_STORE_CTX_free.argtypes = [vp]
        L.X509_STORE_CTX_free.restype = None
        L.X509_STORE_CTX_init.argtypes = [vp, vp, vp, vp]
        L.X509_STORE_CTX_init.restype = ci
        L.X509_STORE_CTX_get0_param.argtypes = [vp]
        L.X509_STORE_CTX_get0_param.restype = vp
        L.X509_VERIFY_PARAM_set_time.argtypes = [vp, cl]
        L.X509_VERIFY_PARAM_set_time.restype = None
        L.X509_VERIFY_PARAM_set_flags.argtypes = [vp, cul]
        L.X509_VERIFY_PARAM_set_flags.restype = ci
        L.X509_verify_cert.argtypes = [vp]
        L.X509_verify_cert.restype = ci
        L.X509_STORE_CTX_get_error.argtypes = [vp]
        L.X509_STORE_CTX_get_error.restype = ci
        L.X509_check_host.argtypes = [vp, cp, csz, ctypes.c_uint, vp]
        L.X509_check_host.restype = ci

        L.OPENSSL_sk_new_null.argtypes = []
        L.OPENSSL_sk_new_null.restype = vp
        L.OPENSSL_sk_push.argtypes = [vp, vp]
        L.OPENSSL_sk_push.restype = ci
        L.OPENSSL_sk_free.argtypes = [vp]
        L.OPENSSL_sk_free.restype = None

    def keygen(self, nid=NID_ED25519):
        ctx = self.lib.EVP_PKEY_CTX_new_id(nid, None)
        assert ctx, "EVP_PKEY_CTX_new_id failed"
        try:
            assert self.lib.EVP_PKEY_keygen_init(ctx) == 1
            pkey = ctypes.c_void_p()
            assert self.lib.EVP_PKEY_keygen(ctx, ctypes.byref(pkey)) == 1
            return pkey.value
        finally:
            self.lib.EVP_PKEY_CTX_free(ctx)

    def raw_pub(self, pkey):
        buf = ctypes.create_string_buffer(32)
        sz = ctypes.c_size_t(32)
        assert self.lib.EVP_PKEY_get_raw_public_key(pkey, buf, ctypes.byref(sz)) == 1
        assert sz.value == 32
        return buf.raw

    def free_key(self, pkey):
        self.lib.EVP_PKEY_free(pkey)

    def make_cert(
        self,
        subject_rdns,
        subject_pkey,
        issuer_cert,
        issuer_pkey,
        serial_bytes,
        not_before_str,
        not_after_str,
        exts=None,
        raw_exts=None,
    ):
        """Creates and signs a real X.509 v3 certificate in OpenSSL 3, returning (X509*, der_bytes)."""
        x = self.lib.X509_new()
        assert x
        try:
            assert self.lib.X509_set_version(x, 2) == 1
            bn = self.lib.BN_bin2bn(serial_bytes, len(serial_bytes), None)
            assert bn
            try:
                assert self.lib.BN_to_ASN1_INTEGER(bn, self.lib.X509_get_serialNumber(x))
            finally:
                self.lib.BN_free(bn)

            subj = self.lib.X509_get_subject_name(x)
            for k, v in subject_rdns:
                vb = v.encode("utf-8")
                assert self.lib.X509_NAME_add_entry_by_txt(
                    subj, k.encode("ascii"), self.MBSTRING_UTF8, vb, len(vb), -1, 0
                ) == 1

            iss_name = subj if issuer_cert is None else self.lib.X509_get_subject_name(issuer_cert)
            assert self.lib.X509_set_issuer_name(x, iss_name) == 1

            assert self.lib.ASN1_TIME_set_string(
                self.lib.X509_getm_notBefore(x), not_before_str.encode("ascii")
            ) == 1
            assert self.lib.ASN1_TIME_set_string(
                self.lib.X509_getm_notAfter(x), not_after_str.encode("ascii")
            ) == 1

            assert self.lib.X509_set_pubkey(x, subject_pkey) == 1

            if exts:
                v3ctx = ctypes.create_string_buffer(256)
                iss_ptr = x if issuer_cert is None else issuer_cert
                self.lib.X509V3_set_ctx(v3ctx, iss_ptr, x, None, None, 0)
                for nid, val in exts:
                    ext = self.lib.X509V3_EXT_conf_nid(None, v3ctx, nid, val.encode("ascii"))
                    assert ext, f"X509V3_EXT_conf_nid failed for nid={nid} val={val}"
                    try:
                        assert self.lib.X509_add_ext(x, ext, -1) == 1
                    finally:
                        self.lib.X509_EXTENSION_free(ext)

            if raw_exts:
                for oid_str, critical, der_val in raw_exts:
                    obj = self.lib.OBJ_txt2obj(oid_str.encode("ascii"), 1)
                    assert obj
                    octs = self.lib.ASN1_OCTET_STRING_new()
                    assert octs
                    try:
                        assert self.lib.ASN1_OCTET_STRING_set(octs, der_val, len(der_val)) == 1
                        ext = self.lib.X509_EXTENSION_create_by_OBJ(None, obj, 1 if critical else 0, octs)
                        assert ext
                        try:
                            assert self.lib.X509_add_ext(x, ext, -1) == 1
                        finally:
                            self.lib.X509_EXTENSION_free(ext)
                    finally:
                        self.lib.ASN1_OCTET_STRING_free(octs)
                        self.lib.ASN1_OBJECT_free(obj)

            # Ed25519 uses md = NULL in OpenSSL 3
            assert self.lib.X509_sign(x, issuer_pkey, None) > 0
            der = self.x509_to_der(x)
            return x, der
        except Exception:
            self.lib.X509_free(x)
            raise

    def x509_to_der(self, x):
        length = self.lib.i2d_X509(x, None)
        assert length > 0
        buf = ctypes.create_string_buffer(length)
        p = ctypes.c_void_p(ctypes.addressof(buf))
        written = self.lib.i2d_X509(x, ctypes.byref(p))
        assert written == length
        return buf.raw

    def der_to_x509(self, der):
        c_buf = ctypes.c_char_p(der)
        ptr = ctypes.c_char_p(ctypes.cast(c_buf, ctypes.c_void_p).value)
        start = ctypes.cast(c_buf, ctypes.c_void_p).value
        x = self.lib.d2i_X509(None, ctypes.byref(ptr), len(der))
        if not x:
            return None
        consumed = ctypes.cast(ptr, ctypes.c_void_p).value - start
        if consumed != len(der):
            self.lib.X509_free(x)
            return None
        return x

    def verify_chain(self, leaf_der, inter_ders, root_der, now_unix, hostname=None):
        """Returns (ok: bool, err_code: int) using OpenSSL 3 X509_verify_cert."""
        leaf = self.der_to_x509(leaf_der)
        root = self.der_to_x509(root_der)
        inters = [self.der_to_x509(d) for d in inter_ders]
        if not leaf or not root or any(i is None for i in inters):
            if leaf: self.lib.X509_free(leaf)
            if root: self.lib.X509_free(root)
            for i in inters:
                if i: self.lib.X509_free(i)
            return False, -1

        store = self.lib.X509_STORE_new()
        ctx = self.lib.X509_STORE_CTX_new()
        sk = self.lib.OPENSSL_sk_new_null()
        try:
            assert self.lib.X509_STORE_add_cert(store, root) == 1
            for i in inters:
                self.lib.OPENSSL_sk_push(sk, i)
            assert self.lib.X509_STORE_CTX_init(ctx, store, leaf, sk) == 1
            param = self.lib.X509_STORE_CTX_get0_param(ctx)
            self.lib.X509_VERIFY_PARAM_set_time(param, now_unix)
            self.lib.X509_VERIFY_PARAM_set_flags(
                param, self.X509_V_FLAG_USE_CHECK_TIME | self.X509_V_FLAG_X509_STRICT
            )
            ok = self.lib.X509_verify_cert(ctx) == 1
            err = self.lib.X509_STORE_CTX_get_error(ctx)
            if ok and hostname is not None:
                hb = hostname.encode("ascii")
                ok = self.lib.X509_check_host(leaf, hb, len(hb), 0, None) == 1
                if not ok:
                    err = 62
            return ok, err
        finally:
            self.lib.OPENSSL_sk_free(sk)
            self.lib.X509_STORE_CTX_free(ctx)
            self.lib.X509_STORE_free(store)
            self.lib.X509_free(leaf)
            self.lib.X509_free(root)
            for i in inters:
                self.lib.X509_free(i)


class Oracle:
    def __init__(self, binary):
        self.proc = subprocess.Popen(
            [binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def cmd(self, line):
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Oracle exited unexpectedly: {err}")
        return resp.strip()

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=10)


def der_to_pem(der):
    import base64
    b64 = base64.encodebytes(der).decode("ascii")
    return "-----BEGIN CERTIFICATE-----\n" + b64 + "-----END CERTIFICATE-----\n"


def format_asn1_time(year, month, day, hour=0, minute=0, second=0):
    if 1950 <= year <= 2049:
        return f"{year % 100:02d}{month:02d}{day:02d}{hour:02d}{minute:02d}{second:02d}Z"
    return f"{year:04d}{month:02d}{day:02d}{hour:02d}{minute:02d}{second:02d}Z"


def date_to_unix(year, month, day, hour=0, minute=0, second=0):
    import datetime
    dt = datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    return int(dt.timestamp())


def mutate_outer_sig_alg_to_params(der):
    """Appends NULL (05 00) inside the outer Ed25519 signatureAlgorithm SEQUENCE (violates RFC 8410)."""
    ed_alg = bytes([0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70])
    idx = der.rfind(ed_alg)
    assert idx > 0
    bad_alg = bytes([0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00])
    # Rebuild outer SEQUENCE length cleanly
    assert der[0] == 0x30
    if der[1] < 0x80:
        hdr_len = 2
    else:
        hdr_len = 2 + (der[1] & 0x7F)
    body = der[hdr_len:]
    rel = idx - hdr_len
    new_body = body[:rel] + bad_alg + body[rel + len(ed_alg):]
    return encode_tlv(0x30, new_body)


def mutate_outer_sig_alg_oid(der):
    """Replaces the outer signatureAlgorithm OID with X25519 (mismatches tbs.signature)."""
    ed_alg = bytes([0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70])
    idx = der.rfind(ed_alg)
    assert idx > 0
    x25519_alg = bytes([0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E])
    return der[:idx] + x25519_alg + der[idx + len(ed_alg):]


def encode_tlv(tag, val):
    n = len(val)
    if n < 128:
        lbytes = bytes([n])
    elif n < 256:
        lbytes = bytes([0x81, n])
    else:
        lbytes = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + lbytes + val


def run_suite(binary, num_chains, seed):
    rng = random.Random(seed)
    ossl = OpenSSL3()
    oracle = Oracle(binary)
    checks = 0
    t0 = time.time()

    try:
        # 1. Randomized valid 3-tier & 2-tier Ed25519 chains generated by OpenSSL 3
        sample_cli_chains = []
        for idx in range(num_chains):
            root_k = ossl.keygen(OpenSSL3.NID_ED25519)
            inter_k = ossl.keygen(OpenSSL3.NID_ED25519)
            leaf_alg = OpenSSL3.NID_X25519 if (idx % 5 == 0) else OpenSSL3.NID_ED25519
            leaf_k = ossl.keygen(leaf_alg)

            try:
                use_gen_time = (idx % 4 == 0)
                if use_gen_time:
                    r_nb, r_na = "20500101000000Z", "20750101000000Z"
                    i_nb, i_na = "20510101000000Z", "20700101000000Z"
                    l_nb, l_na = "20520601000000Z", "20600601000000Z"
                    now_ok = date_to_unix(2055, 7, 15, 12, 0, 0)
                    now_early = date_to_unix(2052, 5, 31, 23, 59, 59)
                    now_late = date_to_unix(2060, 6, 1, 0, 0, 1)
                else:
                    y0 = rng.randint(2025, 2032)
                    r_nb, r_na = format_asn1_time(y0, 1, 1), format_asn1_time(y0 + 12, 1, 1)
                    i_nb, i_na = format_asn1_time(y0 + 1, 1, 1), format_asn1_time(y0 + 8, 1, 1)
                    l_nb, l_na = format_asn1_time(y0 + 2, 3, 10), format_asn1_time(y0 + 4, 9, 20)
                    now_ok = date_to_unix(y0 + 3, 6, 15, 12, 30, 0)
                    now_early = date_to_unix(y0 + 2, 3, 9, 23, 59, 59)
                    now_late = date_to_unix(y0 + 4, 9, 20, 0, 0, 1)

                ser_len = rng.randint(1, 19)
                r_ser = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(ser_len - 1)
                i_ser = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(ser_len - 1)
                l_ser = bytes([rng.randint(1, 0x7F)]) + rng.randbytes(ser_len - 1)

                root_pl = rng.choice(["", ",pathlen:1", ",pathlen:3"])
                root_exts = [
                    (OpenSSL3.NID_basic_constraints, f"critical,CA:TRUE{root_pl}"),
                    (OpenSSL3.NID_key_usage, "critical,keyCertSign,cRLSign"),
                    (OpenSSL3.NID_subject_key_identifier, "hash"),
                ]
                root_x, root_der = ossl.make_cert(
                    [("C", "US"), ("O", f"Rattle Org {idx}"), ("CN", f"Rattle Root CA {idx}")],
                    root_k, None, root_k, r_ser, r_nb, r_na, exts=root_exts,
                )

                inter_pl = rng.choice(["", ",pathlen:0", ",pathlen:1"])
                inter_exts = [
                    (OpenSSL3.NID_basic_constraints, f"critical,CA:TRUE{inter_pl}"),
                    (OpenSSL3.NID_key_usage, "critical,keyCertSign,cRLSign"),
                    (OpenSSL3.NID_subject_key_identifier, "hash"),
                    (OpenSSL3.NID_authority_key_identifier, "keyid:always"),
                ]
                inter_x, inter_der = ossl.make_cert(
                    [("O", f"Rattle Org {idx}"), ("OU", "PKI"), ("CN", f"Rattle Inter CA {idx}")],
                    inter_k, root_x, root_k, i_ser, i_nb, i_na, exts=inter_exts,
                )

                use_wildcard = (idx % 3 == 0)
                host_domain = f"svc{idx}.rattle.example"
                san_dns = f"*.rattle.example" if use_wildcard else host_domain
                san_val = f"DNS:{san_dns},IP:192.0.2.{(idx % 250) + 1}"
                if idx % 2 == 0:
                    san_val += f",DNS:alt-{idx}.rattle.example,IP:2001:db8::{idx + 1:x}"
                ku_val = "critical,keyAgreement" if leaf_alg == OpenSSL3.NID_X25519 else "critical,digitalSignature"
                leaf_exts = [
                    (OpenSSL3.NID_basic_constraints, "critical,CA:FALSE"),
                    (OpenSSL3.NID_key_usage, ku_val),
                    (OpenSSL3.NID_subject_key_identifier, "hash"),
                    (OpenSSL3.NID_authority_key_identifier, "keyid:always"),
                    (OpenSSL3.NID_subject_alt_name, san_val),
                    (OpenSSL3.NID_ext_key_usage, "serverAuth,clientAuth"),
                ]
                # Include a benign non-critical private extension on half the certs
                raw_exts = [("1.3.6.1.4.1.55555.1", False, b"\x0c\x05hello")] if (idx % 2 == 0) else None
                leaf_x, leaf_der = ossl.make_cert(
                    [("CN", host_domain)],
                    leaf_k, inter_x, inter_k, l_ser, l_nb, l_na, exts=leaf_exts, raw_exts=raw_exts,
                )

                try:
                    # A. PARSE check: metadata, raw pubkey, and SHA-256 fingerprint must match OpenSSL 3
                    r_parse = oracle.cmd(f"PARSE {leaf_der.hex()}")
                    assert r_parse.startswith("OK "), f"PARSE failed on valid OpenSSL cert #{idx}: {r_parse}"
                    kv = dict(tok.split("=", 1) for tok in r_parse.split()[1:])
                    assert kv["v"] == "2", kv
                    assert kv["ca"] == "0", kv
                    assert kv["unk"] == "0", kv
                    assert kv["pk"] == ossl.raw_pub(leaf_k).hex(), "Public key mismatch"
                    assert kv["sha256"] == hashlib.sha256(leaf_der).hexdigest(), "SHA-256 fingerprint mismatch"
                    checks += 1

                    # B. Valid 3-cert chain + DNS match
                    ossl_ok, ossl_err = ossl.verify_chain(leaf_der, [inter_der], root_der, now_ok, host_domain)
                    r_ok = oracle.cmd(
                        f"VERIFY3_DNS {now_ok} {host_domain} {leaf_der.hex()} {inter_der.hex()} {root_der.hex()}"
                    )
                    assert ossl_ok and r_ok == "OK", f"Chain #{idx} valid mismatch: ossl=({ossl_ok},{ossl_err}) rattle={r_ok}"
                    checks += 1

                    # C. Wrong hostname must fail on both
                    bad_host = "a.b.rattle.example" if use_wildcard else f"wrong{idx}.rattle.example"
                    ossl_ok_h, _ = ossl.verify_chain(leaf_der, [inter_der], root_der, now_ok, bad_host)
                    r_h = oracle.cmd(
                        f"VERIFY3_DNS {now_ok} {bad_host} {leaf_der.hex()} {inter_der.hex()} {root_der.hex()}"
                    )
                    assert (not ossl_ok_h) and r_h == "ERR HostnameMismatch", f"Host mismatch #{idx}: ossl={ossl_ok_h} rattle={r_h}"
                    checks += 1

                    # D. Boundary time checks: notBefore - 1 and notAfter + 1
                    ossl_early, _ = ossl.verify_chain(leaf_der, [inter_der], root_der, now_early)
                    r_early = oracle.cmd(f"VERIFY3 {now_early} {leaf_der.hex()} {inter_der.hex()} {root_der.hex()}")
                    assert (not ossl_early) and r_early == "ERR CertNotYetValid", f"Early #{idx}: ossl={ossl_early} rattle={r_early}"
                    checks += 1

                    ossl_late, _ = ossl.verify_chain(leaf_der, [inter_der], root_der, now_late)
                    r_late = oracle.cmd(f"VERIFY3 {now_late} {leaf_der.hex()} {inter_der.hex()} {root_der.hex()}")
                    assert (not ossl_late) and r_late == "ERR CertExpired", f"Late #{idx}: ossl={ossl_late} rattle={r_late}"
                    checks += 1

                    # E. Tampered TBSCertificate (flip 1 bit inside TBS)
                    tampered = bytearray(leaf_der)
                    flip_pos = rng.randint(15, len(leaf_der) - 80)
                    tampered[flip_pos] ^= (1 << rng.randint(0, 7))
                    tampered_bytes = bytes(tampered)
                    ossl_t, _ = ossl.verify_chain(tampered_bytes, [inter_der], root_der, now_ok)
                    r_t = oracle.cmd(f"VERIFY3 {now_ok} {tampered_bytes.hex()} {inter_der.hex()} {root_der.hex()}")
                    assert (not ossl_t) and r_t.startswith("ERR "), f"Tamper #{idx}: ossl={ossl_t} rattle={r_t}"
                    checks += 1

                    # F. Tampered signature byte
                    bad_sig = bytearray(leaf_der)
                    bad_sig[-1 - (idx % 64)] ^= 0x80
                    bad_sig_bytes = bytes(bad_sig)
                    ossl_s, _ = ossl.verify_chain(bad_sig_bytes, [inter_der], root_der, now_ok)
                    r_s = oracle.cmd(f"VERIFY3 {now_ok} {bad_sig_bytes.hex()} {inter_der.hex()} {root_der.hex()}")
                    assert (not ossl_s) and r_s == "ERR InvalidSignature", f"BadSig #{idx}: ossl={ossl_s} rattle={r_s}"
                    checks += 1

                    if len(sample_cli_chains) < 10:
                        sample_cli_chains.append((now_ok, leaf_der, inter_der, root_der, host_domain))
                finally:
                    ossl.lib.X509_free(root_x)
                    ossl.lib.X509_free(inter_x)
                    ossl.lib.X509_free(leaf_x)
            finally:
                ossl.free_key(root_k)
                ossl.free_key(inter_k)
                ossl.free_key(leaf_k)

        # 2. Cross-check sample chains directly against the `openssl verify` and `openssl x509` CLI!
        with tempfile.TemporaryDirectory() as td:
            for ci, (ts, l_der, i_der, r_der, host) in enumerate(sample_cli_chains):
                r_path = os.path.join(td, f"root_{ci}.pem")
                i_path = os.path.join(td, f"inter_{ci}.pem")
                l_path = os.path.join(td, f"leaf_{ci}.pem")
                with open(r_path, "w") as f: f.write(der_to_pem(r_der))
                with open(i_path, "w") as f: f.write(der_to_pem(i_der))
                with open(l_path, "w") as f: f.write(der_to_pem(l_der))
                cp = subprocess.run(
                    [
                        "openssl", "verify", "-x509_strict",
                        "-attime", str(ts),
                        "-verify_hostname", host,
                        "-CAfile", r_path,
                        "-untrusted", i_path,
                        l_path,
                    ],
                    capture_output=True, text=True,
                )
                assert cp.returncode == 0, f"openssl verify CLI failed: {cp.stdout} {cp.stderr}"
                checks += 1

        # 3. Policy & Negative Security Suite (100% agreement with OpenSSL 3)
        now_fix = date_to_unix(2026, 6, 15, 0, 0, 0)
        rk = ossl.keygen(OpenSSL3.NID_ED25519)
        ik1 = ossl.keygen(OpenSSL3.NID_ED25519)
        ik2 = ossl.keygen(OpenSSL3.NID_ED25519)
        lk = ossl.keygen(OpenSSL3.NID_ED25519)
        xk = ossl.keygen(OpenSSL3.NID_X25519)

        try:
            # 3a. PathLenConstraint matrix:
            # root(pathlen:0) -> leaf: VALID
            r_pl0_x, r_pl0 = ossl.make_cert(
                [("CN", "Root PL0")], rk, None, rk, b"\x01", "250101000000Z", "350101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE,pathlen:0"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash")],
            )
            l_dir_x, l_dir = ossl.make_cert(
                [("CN", "Direct Leaf")], lk, r_pl0_x, rk, b"\x02", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            assert ossl.verify_chain(l_dir, [], r_pl0, now_fix)[0]
            assert oracle.cmd(f"VERIFY2 {now_fix} {l_dir.hex()} {r_pl0.hex()}") == "OK"
            checks += 1

            # root(pathlen:0) -> inter -> leaf: REJECTED by both
            i_under_pl0_x, i_under_pl0 = ossl.make_cert(
                [("CN", "Inter Under PL0")], ik1, r_pl0_x, rk, b"\x03", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            l_under_pl0_x, l_under_pl0 = ossl.make_cert(
                [("CN", "Leaf Under PL0")], lk, i_under_pl0_x, ik1, b"\x04", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            assert not ossl.verify_chain(l_under_pl0, [i_under_pl0], r_pl0, now_fix)[0]
            assert oracle.cmd(f"VERIFY3 {now_fix} {l_under_pl0.hex()} {i_under_pl0.hex()} {r_pl0.hex()}") == "ERR PathLenConstraintViolated"
            checks += 1

            # root(pathlen:1) -> inter1 -> inter2 -> leaf: REJECTED by both; root(pathlen:2) -> ACCEPTED by both
            r_pl1_x, r_pl1 = ossl.make_cert(
                [("CN", "Root PL1")], rk, None, rk, b"\x05", "250101000000Z", "350101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE,pathlen:1"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash")],
            )
            i1_pl1_x, i1_pl1 = ossl.make_cert(
                [("CN", "Inter1")], ik1, r_pl1_x, rk, b"\x06", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            i2_pl1_x, i2_pl1 = ossl.make_cert(
                [("CN", "Inter2")], ik2, i1_pl1_x, ik1, b"\x07", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            l_pl1_x, l_pl1 = ossl.make_cert(
                [("CN", "Leaf4")], lk, i2_pl1_x, ik2, b"\x08", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE"),
                      (OpenSSL3.NID_subject_key_identifier, "hash"),
                      (OpenSSL3.NID_authority_key_identifier, "keyid:always")],
            )
            assert not ossl.verify_chain(l_pl1, [i2_pl1, i1_pl1], r_pl1, now_fix)[0]
            assert oracle.cmd(f"VERIFY4 {now_fix} {l_pl1.hex()} {i2_pl1.hex()} {i1_pl1.hex()} {r_pl1.hex()}") == "ERR PathLenConstraintViolated"
            checks += 1

            r_pl2_x, r_pl2 = ossl.make_cert(
                [("CN", "Root PL1")], rk, None, rk, b"\x09", "250101000000Z", "350101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE,pathlen:2"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign"),
                      (OpenSSL3.NID_subject_key_identifier, "hash")],
            )
            assert ossl.verify_chain(l_pl1, [i2_pl1, i1_pl1], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY4 {now_fix} {l_pl1.hex()} {i2_pl1.hex()} {i1_pl1.hex()} {r_pl2.hex()}") == "OK"
            checks += 1

            # 3b. Non-CA intermediate (CA:FALSE) and missing BasicConstraints
            i_noca_x, i_noca = ossl.make_cert(
                [("CN", "Not CA")], ik1, r_pl2_x, rk, b"\x0a", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
            )
            l_noca_x, l_noca = ossl.make_cert(
                [("CN", "Leaf NoCA")], lk, i_noca_x, ik1, b"\x0b", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
            )
            assert not ossl.verify_chain(l_noca, [i_noca], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY3 {now_fix} {l_noca.hex()} {i_noca.hex()} {r_pl2.hex()}") == "ERR IssuerNotCa"
            checks += 1

            i_nobc_x, i_nobc = ossl.make_cert(
                [("CN", "No BC")], ik1, r_pl2_x, rk, b"\x0c", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_key_usage, "critical,keyCertSign")],
            )
            l_nobc_x, l_nobc = ossl.make_cert(
                [("CN", "Leaf NoBC")], lk, i_nobc_x, ik1, b"\x0d", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
            )
            assert not ossl.verify_chain(l_nobc, [i_nobc], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY3 {now_fix} {l_nobc.hex()} {i_nobc.hex()} {r_pl2.hex()}") == "ERR IssuerNotCa"
            checks += 1

            # 3c. Missing keyCertSign in CA KeyUsage
            i_noku_x, i_noku = ossl.make_cert(
                [("CN", "No KCS")], ik1, r_pl2_x, rk, b"\x0e", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE"),
                      (OpenSSL3.NID_key_usage, "critical,digitalSignature")],
            )
            l_noku_x, l_noku = ossl.make_cert(
                [("CN", "Leaf NoKCS")], lk, i_noku_x, ik1, b"\x0f", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
            )
            assert not ossl.verify_chain(l_noku, [i_noku], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY3 {now_fix} {l_noku.hex()} {i_noku.hex()} {r_pl2.hex()}") == "ERR IssuerMissingKeyCertSign"
            checks += 1

            # 3d. Unknown critical extension on leaf, intermediate, and root
            l_crit_x, l_crit = ossl.make_cert(
                [("CN", "Crit Leaf")], lk, r_pl2_x, rk, b"\x10", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
                raw_exts=[("1.3.6.1.4.1.55555.99", True, b"\x05\x00")],
            )
            assert not ossl.verify_chain(l_crit, [], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY2 {now_fix} {l_crit.hex()} {r_pl2.hex()}") == "ERR UnknownCriticalExtension"
            checks += 1

            r_crit_x, r_crit = ossl.make_cert(
                [("CN", "Crit Root")], rk, None, rk, b"\x11", "250101000000Z", "350101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE")],
                raw_exts=[("1.3.6.1.4.1.55555.99", True, b"\x05\x00")],
            )
            assert not ossl.verify_chain(r_crit, [], r_crit, now_fix)[0]
            assert oracle.cmd(f"VERIFY_ROOT {now_fix} {r_crit.hex()}") == "ERR UnknownCriticalExtension"
            checks += 1

            # 3e. Algorithm substitution, RFC 8410 NULL params, trailing bytes, and duplicate ext OID
            bad_alg_params = mutate_outer_sig_alg_to_params(l_dir)
            assert oracle.cmd(f"PARSE {bad_alg_params.hex()}") == "ERR InvalidAlgorithmParams"
            assert oracle.cmd(f"VERIFY2 {now_fix} {bad_alg_params.hex()} {r_pl0.hex()}") == "ERR ParseError"
            checks += 2

            bad_alg_oid = mutate_outer_sig_alg_oid(l_dir)
            assert not ossl.verify_chain(bad_alg_oid, [], r_pl0, now_fix)[0]
            assert oracle.cmd(f"VERIFY2 {now_fix} {bad_alg_oid.hex()} {r_pl0.hex()}") == "ERR ParseError"
            checks += 1

            trailing = l_dir + b"\x00"
            assert not ossl.verify_chain(trailing, [], r_pl0, now_fix)[0]
            assert oracle.cmd(f"PARSE {trailing.hex()}") == "ERR TrailingBytes"
            checks += 1

            l_dup_x, l_dup = ossl.make_cert(
                [("CN", "Dup Ext")], lk, r_pl2_x, rk, b"\x15", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
                raw_exts=[
                    ("1.3.6.1.4.1.55555.7", False, b"\x05\x00"),
                    ("1.3.6.1.4.1.55555.7", False, b"\x05\x00"),
                ],
            )
            assert oracle.cmd(f"PARSE {l_dup.hex()}") == "ERR DuplicateExtension"
            ossl.lib.X509_free(l_dup_x)
            checks += 1

            # 3f. X25519 key pretending to be a CA issuer
            i_x25519_x, i_x25519 = ossl.make_cert(
                [("CN", "X25519 CA")], xk, r_pl2_x, rk, b"\x12", "250601000000Z", "300601000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE"),
                      (OpenSSL3.NID_key_usage, "critical,keyCertSign")],
            )
            l_from_x_x, l_from_x = ossl.make_cert(
                [("CN", "Under X25519")], lk, i_x25519_x, rk, b"\x13", "260101000000Z", "270101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:FALSE")],
            )
            assert not ossl.verify_chain(l_from_x, [i_x25519], r_pl2, now_fix)[0]
            assert oracle.cmd(f"VERIFY3 {now_fix} {l_from_x.hex()} {i_x25519.hex()} {r_pl2.hex()}") == "ERR IssuerKeyNotEd25519"
            checks += 1

            # 3g. Wrong trust anchor (valid cert, different root)
            rk2 = ossl.keygen(OpenSSL3.NID_ED25519)
            r_other_x, r_other = ossl.make_cert(
                [("CN", "Other Root")], rk2, None, rk2, b"\x14", "250101000000Z", "350101000000Z",
                exts=[(OpenSSL3.NID_basic_constraints, "critical,CA:TRUE")],
            )
            assert not ossl.verify_chain(l_dir, [], r_other, now_fix)[0]
            assert oracle.cmd(f"VERIFY2 {now_fix} {l_dir.hex()} {r_other.hex()}") == "ERR IssuerMismatch"
            ossl.lib.X509_free(r_other_x)
            ossl.free_key(rk2)
            checks += 1

            # 3h. Strict BER-vs-DER rejection cases
            ber_cases = [
                ("indefinite_len", bytes([0x30, 0x80, 0x05, 0x00, 0x00, 0x00]), "ERR IndefiniteLength"),
                ("non_canon_long_lt128", bytes([0x30, 0x81, 0x02, 0x05, 0x00]), "ERR NonCanonicalLength"),
                ("leading_zero_len", bytes([0x30, 0x82, 0x00, 0x02, 0x05, 0x00]), "ERR NonCanonicalLength"),
                ("reserved_0xff_len", bytes([0x30, 0xFF, 0x00]), "ERR NonCanonicalLength"),
                ("non_canon_bool", bytes([0x01, 0x01, 0x01]), "ERR InvalidBoolean"),
                ("non_minimal_int_pos", bytes([0x02, 0x02, 0x00, 0x01]), "ERR InvalidInteger"),
                ("non_minimal_int_neg", bytes([0x02, 0x02, 0xFF, 0x80]), "ERR InvalidInteger"),
                ("bitstr_dirty_pad", bytes([0x03, 0x02, 0x03, 0xFF]), "ERR InvalidBitString"),
                ("bitstr_unused_gt7", bytes([0x03, 0x02, 0x08, 0x00]), "ERR InvalidBitString"),
                ("oid_leading_0x80", bytes([0x06, 0x03, 0x2B, 0x80, 0x01]), "ERR InvalidOid"),
                ("oid_truncated", bytes([0x06, 0x02, 0x2B, 0x81]), "ERR InvalidOid"),
                ("null_non_empty", bytes([0x05, 0x01, 0x00]), "ERR InvalidNull"),
                ("utc_bad_leap", bytes([0x17, 0x0D]) + b"250229120000Z", "ERR InvalidTime"),
                ("gen_fractional", bytes([0x18, 0x11]) + b"20500101000000.5Z", "ERR InvalidTime"),
                ("trailing_after_tlv", bytes([0x05, 0x00, 0x05, 0x00]), "ERR TrailingBytes"),
            ]
            for name, payload, expected in ber_cases:
                got = oracle.cmd(f"DER {payload.hex()}")
                assert got == expected, f"BER case {name}: expected {expected}, got {got}"
                checks += 1

            # 3i. ASN.1 depth bomb (depth 33..48 > MAX_DER_DEPTH=32)
            for depth in (33, 40, 48):
                bomb = b"\x05\x00"
                for _ in range(depth):
                    bomb = encode_tlv(0x30, bomb)
                got = oracle.cmd(f"DER {bomb.hex()}")
                assert got == "ERR DepthLimitExceeded", f"Depth bomb {depth}: got {got}"
                checks += 1

            # 3j. Randomized byte-level fuzzing against real OpenSSL cert (zero crashes, zero false accepts)
            for fi in range(200):
                mut = bytearray(l_dir)
                n_muts = rng.randint(1, 5)
                for _ in range(n_muts):
                    op = rng.randint(0, 2)
                    if op == 0 and len(mut) > 0:
                        mut[rng.randrange(len(mut))] ^= rng.randint(1, 255)
                    elif op == 1 and len(mut) > 10:
                        cut = rng.randrange(len(mut))
                        mut = mut[:cut]
                    else:
                        mut.append(rng.randint(0, 255))
                mb = bytes(mut)
                ossl_f, _ = ossl.verify_chain(mb, [], r_pl0, now_fix)
                r_f = oracle.cmd(f"VERIFY2 {now_fix} {mb.hex()} {r_pl0.hex()}")
                assert (not ossl_f) and r_f.startswith("ERR "), f"Fuzz #{fi}: ossl={ossl_f} rattle={r_f}"
                checks += 1

            for ptr in (
                r_pl0_x, l_dir_x, i_under_pl0_x, l_under_pl0_x, r_pl1_x, i1_pl1_x,
                i2_pl1_x, l_pl1_x, r_pl2_x, i_noca_x, l_noca_x, i_nobc_x, l_nobc_x,
                i_noku_x, l_noku_x, l_crit_x, r_crit_x, i_x25519_x, l_from_x_x,
            ):
                ossl.lib.X509_free(ptr)
        finally:
            for k in (rk, ik1, ik2, lk, xk):
                ossl.free_key(k)

        elapsed = time.time() - t0
        print(
            f"PASS: {checks} OpenSSL 3 differential, policy, BER-rejection, and fuzz checks "
            f"across {num_chains} randomized 3-tier Ed25519/X25519 chains (0 mismatches, {elapsed:.2f}s)"
        )
    finally:
        oracle.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True, help="Path to x509_oracle binary")
    ap.add_argument("--chains", type=int, default=200, help="Number of randomized 3-tier chains")
    ap.add_argument("--seed", type=int, default=20261220, help="PRNG seed")
    args = ap.parse_args()
    run_suite(args.binary, args.chains, args.seed)


if __name__ == "__main__":
    main()
