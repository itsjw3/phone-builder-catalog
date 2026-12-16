#!/usr/bin/env python3
"""Refresh app versions and the blazer OTA. Writes catalog JSON only when something changed.

Uses the public source (GitHub, F-Droid, signal.org, developers.google.com) and GITHUB_TOKEN
for GitHub rate limit. Play-only versions are left as they are. Signer pins are not replaced.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import catalog_lib


def main():
    apps = catalog_lib.load_apps()
    devices = catalog_lib.load_devices()
    changes = catalog_lib.refresh(apps, devices, catalog_lib.token())
    lines = changes or ["No catalog changes."]
    text = "Refresh catalog\n\n" + "\n".join(f"- {line}" for line in lines) + "\n"
    catalog_lib.SUMMARY_PATH.write_text(text)
    if changes:
        found = catalog_lib.problems(apps, devices)
        if found:
            print("refusing to write an invalid catalog:")
            for line in found:
                print(" -", line)
            return 1
        catalog_lib.write_json(catalog_lib.APPS_PATH, apps)
        catalog_lib.write_json(catalog_lib.DEVICES_PATH, devices)
        print(text)
    else:
        print("No catalog changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
