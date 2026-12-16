# Catalog schema

`catalog/apps.json` is the app manifest. `catalog/devices.json` is the device and OTA manifest. The JSON Schema files next to this note are `apps.schema.json` and `devices.schema.json` (draft 2020-12).

`tools/validate_catalog.py` checks the documents against those rules. It does not need a third-party JSON Schema library. `python tools/validate_catalog.py --self-test` checks that a broken document is rejected.

The Android app ships a generated copy under `app/src/main/resources/pixelbuilder/`. `tools/generate_catalog.py` reads this catalog and writes that copy. Edit the catalog, then run the generator. The daily workflow updates the catalog JSON. The app pulls that file when a read-only token is saved.

## Apps

Each app has an id, name, category, package name, source, versionCode, versionName, one or more signer SHA-256 certificate digests, `default_selected`, a permission list, a privacy note, `redistribute`, and a license.

Categories: `browser`, `messaging`, `passwords`, `VPN/DNS`, `keyboard`, `app stores`, `files`, `email alias`, `maps`, `comms`, `other`.

Source types:

| type | What it is |
| --- | --- |
| `github_release` | A public GitHub release asset. `repo`, `asset`, and optional `releaseName` or `tag` pick the file. |
| `fdroid` | `https://f-droid.org/repo/<package>_<versionCode>.apk` |
| `vendor_url` | A vendor JSON or file URL. `kind: signal` is `updates.signal.org`. |
| `play_anonymous` | Google Play with no account, inside the phone app only. |

`default_selected` is true for the apps Maximum already installs: Brave, Signal, Bitwarden, Nextcloud, F-Droid, Aurora Store, Cloudflare One, Cloaked, ATAK-CIV, Instant Connect Enterprise, and CX File Explorer. Extra privacy apps are false.

`redistribute` is true only when the license allows publishing the APK (GPL, AGPL, Apache, MPL, and the same for the Fossify set). It is false for Play-only apps. The mirror job also refuses these packages even if the flag is wrong: `app.android.cloaked`, `com.atakmap.app.civ`, `com.dillonkane.ice.flutter`, `com.cxinventor.file.explorer`, `com.cloudflare.cloudflareoneagent`.

Signer digests are the F-Droid `preferredSigner` value, or the pin already shipped for the GitHub and Play apps. A digest that could not be verified is not invented. Those apps are listed in `omitted` instead:

- Proton Mail. No F-Droid package, and no published certificate digest for a GitHub or Play build.
- Tor Browser. `org.torproject.torbrowser` is not in the F-Droid index.
- Mullvad Browser. No official Android package with a verified signer. Mullvad VPN is listed.
- Molly. No Molly package in the F-Droid index.
- FUTO Keyboard. Not in the F-Droid index. HeliBoard is listed.

Brave's `versionCode` stays 0 until a run can read it from the APK. The version name is the current stable GitHub release.

## Devices

`devices` starts with Pixel 10 Pro, codename `blazer`. `ota` has the official full-OTA build id, the `dl.google.com` URL, the sha256, and the page the build was taken from. `settings` holds the per-model differences (Android release, ABI, density, screen, motion sensors, and whether packages are disabled).

`families` reserves the same shape for later Pixels and for Samsung Galaxy S25 and Galaxy Z Fold 8. Samsung adds a `knox` setting. No Samsung or extra Pixel image is pinned until an official URL and sha256 are verified.
