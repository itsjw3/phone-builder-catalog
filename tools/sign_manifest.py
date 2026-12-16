#!/usr/bin/env python3
"""Build manifest.json and sign its exact file bytes with Ed25519.

manifest.json is catalog/apps.json and catalog/devices.json merged in that
order. The signature covers those UTF-8 bytes, including the trailing newline.
manifest.json.sig is standard Base64 of the 64-byte Ed25519 signature, plus a
newline. keys/catalog-ed25519.pub is standard Base64 of the 32-byte raw public
key, plus a newline.

CATALOG_SIGNING_KEY is a PKCS#8 PEM Ed25519 private key. This script never
prints it. When the variable is unset, an existing signature that still matches
the current bytes is accepted. A changed manifest without the key is an error.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import catalog_lib

MANIFEST_PATH = catalog_lib.ROOT / "manifest.json"
SIG_PATH = catalog_lib.ROOT / "manifest.json.sig"
PUB_PATH = catalog_lib.ROOT / "keys" / "catalog-ed25519.pub"
# SubjectPublicKeyInfo prefix for an Ed25519 key (OID 1.3.101.112).
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def manifest_bytes(apps, devices):
    doc = {}
    for key, value in apps.items():
        doc[key] = value
    for key, value in devices.items():
        if key in doc:
            raise SystemExit(f"catalog key {key!r} is in both files")
        doc[key] = value
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


def b64_text(raw):
    return base64.b64encode(raw).decode("ascii") + "\n"


def read_b64(path, size, label):
    try:
        raw = base64.b64decode(path.read_text().strip(), validate=True)
    except Exception as exc:
        raise SystemExit(f"{path} is not standard Base64: {exc}") from None
    if len(raw) != size:
        raise SystemExit(f"{label} must be {size} bytes, got {len(raw)}")
    return raw


def public_pem(raw):
    body = base64.b64encode(SPKI_PREFIX + raw).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n".encode()


def openssl(args, data=None):
    proc = subprocess.run(args, input=data, capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")
        err = catalog_lib.scrub(err)
        # A PEM on stderr would be a bug. Drop anything that looks like key material.
        if "PRIVATE KEY" in err or "BEGIN" in err:
            err = "openssl failed"
        raise RuntimeError(err.strip() or "openssl failed")
    return proc


def signing_key_pem():
    text = os.environ.get("CATALOG_SIGNING_KEY", "").strip()
    if not text:
        return ""
    return text + "\n"


def raw_public_from_private(pem):
    with tempfile.TemporaryDirectory(prefix="catalog-pub-") as tmp:
        key_path = Path(tmp) / "key.pem"
        der_path = Path(tmp) / "pub.der"
        key_path.write_text(pem)
        key_path.chmod(0o600)
        openssl(["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER", "-out", str(der_path)])
        der = der_path.read_bytes()
    if len(der) < 32 or der[: len(SPKI_PREFIX)] != SPKI_PREFIX:
        raise SystemExit("CATALOG_SIGNING_KEY is not an Ed25519 PKCS#8 private key")
    return der[-32:]


def sign_payload(payload, pem):
    with tempfile.TemporaryDirectory(prefix="catalog-sign-") as tmp:
        key_path = Path(tmp) / "key.pem"
        data_path = Path(tmp) / "manifest.json"
        sig_path = Path(tmp) / "sig.bin"
        key_path.write_text(pem)
        key_path.chmod(0o600)
        data_path.write_bytes(payload)
        openssl([
            "openssl", "pkeyutl", "-sign",
            "-inkey", str(key_path),
            "-rawin", "-in", str(data_path),
            "-out", str(sig_path),
        ])
        sig = sig_path.read_bytes()
    if len(sig) != 64:
        raise SystemExit(f"expected a 64-byte Ed25519 signature, got {len(sig)}")
    return sig


def signature_valid(payload, sig, raw_pub):
    with tempfile.TemporaryDirectory(prefix="catalog-verify-") as tmp:
        root = Path(tmp)
        pub_path = root / "pub.pem"
        data_path = root / "manifest.json"
        sig_path = root / "sig.bin"
        pub_path.write_bytes(public_pem(raw_pub))
        data_path.write_bytes(payload)
        sig_path.write_bytes(sig)
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-inkey", str(pub_path),
                "-rawin", "-in", str(data_path),
                "-sigfile", str(sig_path),
            ],
            capture_output=True,
        )
        return proc.returncode == 0


def verify_files(payload=None):
    if payload is None:
        payload = manifest_bytes(catalog_lib.load_apps(), catalog_lib.load_devices())
    if not MANIFEST_PATH.is_file() or MANIFEST_PATH.read_bytes() != payload:
        raise SystemExit("manifest.json is not the canonical catalog bytes")
    if not SIG_PATH.is_file() or not PUB_PATH.is_file():
        raise SystemExit("manifest.json.sig or the public key is missing")
    sig = read_b64(SIG_PATH, 64, "signature")
    raw_pub = read_b64(PUB_PATH, 32, "public key")
    if not signature_valid(payload, sig, raw_pub):
        raise SystemExit("manifest signature does not verify")
    print("manifest signature ok")
    return 0


def self_test():
    with tempfile.TemporaryDirectory(prefix="catalog-self-") as tmp:
        key_path = Path(tmp) / "key.pem"
        openssl(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)])
        pem = key_path.read_text()
        payload = b'{"ok":true}\n'
        sig = sign_payload(payload, pem)
        raw = raw_public_from_private(pem)
        if not signature_valid(payload, sig, raw):
            raise SystemExit("self-test: a fresh signature did not verify")
        if signature_valid(payload + b" ", sig, raw):
            raise SystemExit("self-test: a changed payload was accepted")
        key_path.unlink()
    print("self-test passed")
    return 0


def sign(payload, pem):
    raw = raw_public_from_private(pem)
    if PUB_PATH.is_file():
        current = read_b64(PUB_PATH, 32, "public key")
        if current != raw:
            print("keys/catalog-ed25519.pub did not match CATALOG_SIGNING_KEY; updating it")
    else:
        print("writing keys/catalog-ed25519.pub")
    PUB_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUB_PATH.write_text(b64_text(raw))
    sig = sign_payload(payload, pem)
    if not signature_valid(payload, sig, raw):
        raise SystemExit("signature did not verify against the public key just written")
    MANIFEST_PATH.write_bytes(payload)
    SIG_PATH.write_text(b64_text(sig))
    print("signed manifest.json")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    payload = manifest_bytes(catalog_lib.load_apps(), catalog_lib.load_devices())
    if "--verify" in argv:
        return verify_files(payload)
    pem = signing_key_pem()
    if pem:
        return sign(payload, pem)
    print("CATALOG_SIGNING_KEY is not set. Checking the signature already on disk.")
    MANIFEST_PATH.write_bytes(payload)
    try:
        return verify_files(payload)
    except SystemExit as exc:
        print(exc)
        print("Refusing to leave a manifest that the signing key did not cover.")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
