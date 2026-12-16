#!/usr/bin/env python3
"""Upload open-source APKs to the rolling apk-mirror release.

Play-only and proprietary packages are refused. A file is uploaded only when its
signing certificate matches the pinned digest. Auth is GITHUB_TOKEN / GH_TOKEN.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import catalog_lib


NOTES = (
    "Open-source APKs only, as a fallback mirror for Pixel Builder. "
    "Play-only and proprietary apps are not in this release: "
    "Cloudflare One, Cloaked, ATAK-CIV, Instant Connect Enterprise, CX File Explorer."
)


def gh(args, check=True):
    env = os.environ.copy()
    token = catalog_lib.token()
    if token:
        env["GH_TOKEN"] = token
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, env=env)
    if check and proc.returncode != 0:
        raise RuntimeError(catalog_lib.scrub(proc.stderr.strip() or proc.stdout.strip() or "gh failed"))
    return proc


def ensure_release():
    seen = gh(["release", "view", catalog_lib.MIRROR_TAG, "--repo", catalog_lib.REPO], check=False)
    if seen.returncode == 0:
        return
    gh([
        "release", "create", catalog_lib.MIRROR_TAG,
        "--repo", catalog_lib.REPO,
        "--title", "Open-source APK mirror",
        "--notes", NOTES,
    ])


def main():
    apps = catalog_lib.load_apps()["apps"]
    token = catalog_lib.token()
    if not token:
        print("GITHUB_TOKEN is not set, so the mirror was not uploaded.")
        return 0
    uploaded = []
    with tempfile.TemporaryDirectory(prefix="pixel-mirror-") as tmp:
        root = Path(tmp)
        for app in apps:
            pkg = app["package"]
            if pkg in catalog_lib.DENY or not catalog_lib.mirror_allowed(app):
                print(f"skip {pkg}: not mirrored")
                continue
            dest = root / f"{pkg}.apk"
            try:
                catalog_lib.download_official(app, dest, token)
            except Exception as exc:
                print(f"skip {pkg}: {catalog_lib.scrub(str(exc))}")
                continue
            digest = catalog_lib.cert_sha256(dest)
            if not catalog_lib.signer_matches(app, digest):
                print(f"skip {pkg}: signer {digest or 'unread'} does not match the pin")
                dest.unlink(missing_ok=True)
                continue
            uploaded.append(dest)
            print(f"verified {pkg}")
        if not uploaded:
            print("No APKs to upload.")
            return 0
        ensure_release()
        gh([
            "release", "upload", catalog_lib.MIRROR_TAG,
            "--repo", catalog_lib.REPO,
            "--clobber",
            *[str(path) for path in uploaded],
        ])
    print(f"Uploaded {len(uploaded)} APK(s) to {catalog_lib.MIRROR_TAG}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
