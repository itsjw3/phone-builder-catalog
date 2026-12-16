# Pixel Builder catalog

Read-only catalog for Pixel Builder. The app stays in the private Phone-Builder repository and is not published here.

`catalog/apps.json` and `catalog/devices.json` are the app and device lists. `manifest.json` is those two documents merged, in that order. `manifest.json.sig` is a detached Ed25519 signature over the exact file bytes of `manifest.json`. The public key is [`keys/catalog-ed25519.pub`](keys/catalog-ed25519.pub).

Open-source APKs, and only those, are on the [apk-mirror](https://github.com/itsjw3/phone-builder-catalog/releases/tag/apk-mirror) release. Each file is uploaded only after its signing certificate matches the pin in the catalog. Play-only apps are not re-hosted.

Stable files:

- https://raw.githubusercontent.com/itsjw3/phone-builder-catalog/main/manifest.json
- https://raw.githubusercontent.com/itsjw3/phone-builder-catalog/main/manifest.json.sig
- https://raw.githubusercontent.com/itsjw3/phone-builder-catalog/main/keys/catalog-ed25519.pub

## Signature

The signed message is the raw UTF-8 bytes of `manifest.json`, including its trailing newline. Nothing is added or re-encoded before signing. `manifest.json.sig` is the standard Base64 encoding of the 64-byte Ed25519 signature, followed by a newline. `keys/catalog-ed25519.pub` is the standard Base64 encoding of the 32-byte raw public key, followed by a newline.

`python tools/sign_manifest.py --verify` checks that file. The refresh workflow signs with the `CATALOG_SIGNING_KEY` Actions secret (a PKCS#8 PEM Ed25519 private key) on every run.
