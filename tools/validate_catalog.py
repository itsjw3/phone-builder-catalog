#!/usr/bin/env python3
"""Validate catalog/apps.json and catalog/devices.json. Exit 1 when a rule fails."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import catalog_lib


def main(argv):
    if "--self-test" in argv:
        apps = catalog_lib.load_apps()
        devices = catalog_lib.load_devices()
        base = catalog_lib.problems(apps, devices)
        if base:
            print("catalog is already invalid:")
            for line in base:
                print(" -", line)
            return 1
        broken = copy.deepcopy(apps)
        broken["apps"][0]["signers"] = ["not-a-sha"]
        denied = copy.deepcopy(apps)
        for app in denied["apps"]:
            if app["package"] in catalog_lib.DENY:
                app["redistribute"] = True
        if not catalog_lib.problems(broken, devices):
            print("self-test: a bad signer was accepted")
            return 1
        if not any("must not be redistributed" in line for line in catalog_lib.problems(denied, devices)):
            print("self-test: a Play-only mirror flag was accepted")
            return 1
        print("self-test passed")
        return 0
    found = catalog_lib.problems(catalog_lib.load_apps(), catalog_lib.load_devices())
    if found:
        print(f"{len(found)} catalog problem(s):")
        for line in found:
            print(" -", line)
        return 1
    print("catalog ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
