#!/usr/bin/env python3
"""Shared catalog rules, downloads, and OTA parsing. Stdlib only."""
import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS_PATH = ROOT / "catalog" / "apps.json"
DEVICES_PATH = ROOT / "catalog" / "devices.json"
SUMMARY_PATH = ROOT / ".refresh-summary"
REPO = "itsjw3/phone-builder-catalog"
MIRROR_TAG = "apk-mirror"

# Never re-host these, even if a flag is wrong.
DENY = {
    "app.android.cloaked",
    "com.atakmap.app.civ",
    "com.dillonkane.ice.flutter",
    "com.cxinventor.file.explorer",
    "com.cloudflare.cloudflareoneagent",
}

CATEGORIES = {
    "browser", "messaging", "passwords", "VPN/DNS", "keyboard", "app stores",
    "files", "email alias", "maps", "comms", "other",
}
SOURCE_TYPES = {"fdroid", "github_release", "vendor_url", "play_anonymous"}
JOE = {
    "com.brave.browser",
    "org.thoughtcrime.securesms",
    "com.x8bit.bitwarden",
    "com.nextcloud.client",
    "org.fdroid.fdroid",
    "com.aurora.store",
    "com.cloudflare.cloudflareoneagent",
    "app.android.cloaked",
    "com.atakmap.app.civ",
    "com.dillonkane.ice.flutter",
    "com.cxinventor.file.explorer",
}
SHA = re.compile(r"^[0-9a-f]{64}$")
PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


def load_apps(path=APPS_PATH):
    return json.loads(Path(path).read_text())


def load_devices(path=DEVICES_PATH):
    return json.loads(Path(path).read_text())


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n")


def problems(apps_doc, devices_doc):
    out = []
    if not isinstance(apps_doc, dict) or not isinstance(apps_doc.get("apps"), list):
        return ["apps.json needs an apps array"]
    if not isinstance(devices_doc, dict) or not isinstance(devices_doc.get("devices"), list):
        return ["devices.json needs a devices array"]
    ids, packages = set(), set()
    for app in apps_doc["apps"]:
        name = app.get("name") or app.get("id") or "?"
        if app.get("id") in ids:
            out.append(f"{name}: duplicate id")
        ids.add(app.get("id"))
        for key in ("id", "name", "category", "package", "source", "versionCode", "versionName",
                    "signers", "default_selected", "permissions", "privacy_note", "redistribute", "license"):
            if key not in app:
                out.append(f"{name}: missing {key}")
        if app.get("category") not in CATEGORIES:
            out.append(f"{name}: bad category {app.get('category')}")
        pkg = app.get("package") or ""
        if not PKG.match(pkg):
            out.append(f"{name}: bad package")
        if pkg in packages:
            out.append(f"{name}: duplicate package")
        packages.add(pkg)
        src = app.get("source") if isinstance(app.get("source"), dict) else {}
        if src.get("type") not in SOURCE_TYPES:
            out.append(f"{name}: bad source type")
        if src.get("type") == "github_release" and not (src.get("repo") and src.get("asset")):
            out.append(f"{name}: github source needs repo and asset")
        if src.get("type") == "vendor_url" and not str(src.get("url", "")).startswith("https://"):
            out.append(f"{name}: vendor source needs an https url")
        if not isinstance(app.get("versionCode"), int) or app.get("versionCode") < 0:
            out.append(f"{name}: versionCode must be a non-negative integer")
        signers = app.get("signers") if isinstance(app.get("signers"), list) else []
        if not signers or any(not isinstance(s, str) or not SHA.match(s) for s in signers):
            out.append(f"{name}: signer must be lowercase sha256")
        if not isinstance(app.get("default_selected"), bool):
            out.append(f"{name}: default_selected must be a boolean")
        if not isinstance(app.get("redistribute"), bool):
            out.append(f"{name}: redistribute must be a boolean")
        if pkg in DENY and app.get("redistribute"):
            out.append(f"{name}: Play-only apps must not be redistributed")
        if pkg in DENY and src.get("type") != "play_anonymous":
            out.append(f"{name}: denied package must stay play_anonymous")
        if app.get("redistribute") and app.get("license") == "proprietary":
            out.append(f"{name}: proprietary apps are not redistributed")
        if not str(app.get("privacy_note") or "").strip():
            out.append(f"{name}: privacy note is empty")
    missing = JOE - packages
    if missing:
        out.append("missing Joe's apps: " + ", ".join(sorted(missing)))
    for app in apps_doc["apps"]:
        pkg = app.get("package")
        if pkg in JOE and not app.get("default_selected"):
            out.append(f"{app.get('name')}: Joe's current set must be ticked")
        if pkg not in JOE and app.get("default_selected"):
            out.append(f"{app.get('name')}: extra apps stay unticked")
    devices = devices_doc["devices"]
    if not devices:
        out.append("devices is empty")
    else:
        first = devices[0]
        if first.get("id") != "blazer" or first.get("codename") != "blazer":
            out.append("the first device must be Pixel 10 Pro (blazer)")
        ota = first.get("ota") or {}
        if ota.get("buildId") != "CP4A.261205.008.B3":
            # A newer official build may replace it. Still require a real pin.
            if not ota.get("buildId"):
                out.append("blazer needs an OTA build id")
        if not str(ota.get("url", "")).startswith("https://dl.google.com/"):
            out.append("blazer OTA must be an https dl.google.com URL")
        if not SHA.match(str(ota.get("sha256", ""))):
            out.append("blazer OTA sha256 is missing")
        if "settings" not in first:
            out.append("blazer needs per-model settings")
    families = {f.get("id") for f in devices_doc.get("families") or []}
    if "pixel" not in families or "samsung" not in families:
        out.append("families must leave room for other Pixels and Samsung")
    return out


def mirror_allowed(app):
    return bool(app.get("redistribute")) and app.get("package") not in DENY and app.get("license") != "proprietary"


def token():
    return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("PIXEL_BUILDER_TOKEN") or ""


def http_get(url, headers=None, token_value=""):
    if not str(url).startswith("https://"):
        raise RuntimeError("blocked url")
    hdrs = {"User-Agent": "PixelBuilder"}
    if headers:
        hdrs.update(headers)
    if token_value and "api.github.com" in url and "Authorization" not in hdrs:
        hdrs["Authorization"] = f"Bearer {token_value}"
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:180]
        raise RuntimeError(f"HTTP {exc.code} for {host_of(url)}: {scrub(body)}") from None


def host_of(url):
    return urllib.parse.urlparse(url).netloc


def scrub(text):
    text = re.sub(r"github_pat_[A-Za-z0-9_]+", "github_pat_(hidden)", text or "")
    text = re.sub(r"(?i)bearer\s+\S+", "bearer (hidden)", text)
    return text


def http_json(url, token_value=""):
    raw, _ = http_get(url, {"Accept": "application/vnd.github+json"}, token_value)
    return json.loads(raw.decode())


def save_url(url, dest: Path, token_value="", headers=None):
    dest.parent.mkdir(parents=True, exist_ok=True)
    data, _ = http_get(url, headers, token_value)
    dest.write_bytes(data)
    if dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
        raise RuntimeError("download was empty")


def fdroid_latest(package):
    data = http_json(f"https://f-droid.org/api/v1/packages/{package}")
    code = int(data.get("suggestedVersionCode") or 0)
    name = ""
    for one in data.get("packages") or []:
        if int(one.get("versionCode") or 0) == code:
            name = one.get("versionName") or ""
            break
    if code <= 0:
        raise RuntimeError("F-Droid did not name a version")
    return code, name, f"https://f-droid.org/repo/{package}_{code}.apk"


def github_release(app, token_value=""):
    src = app["source"]
    repo = src["repo"]
    asset_re = re.compile(src["asset"])
    name_re = re.compile(src["releaseName"]) if src.get("releaseName") else None
    tag_re = re.compile(src["tag"]) if src.get("tag") else None
    rels = http_json(f"https://api.github.com/repos/{repo}/releases?per_page=30", token_value)
    for rel in rels:
        if rel.get("prerelease") or rel.get("draft"):
            continue
        if name_re and not name_re.search(rel.get("name") or ""):
            continue
        if tag_re and tag_re.pattern != ".*" and not tag_re.search(rel.get("tag_name") or ""):
            continue
        for asset in rel.get("assets") or []:
            if not asset_re.search(asset.get("name") or ""):
                continue
            code = version_code_from_release(rel, asset, token_value)
            return code, version_name_of(rel), asset.get("browser_download_url"), asset.get("name")
    raise RuntimeError("no matching GitHub release")


def version_name_of(rel):
    title = rel.get("name") or ""
    tag = (rel.get("tag_name") or "").lstrip("v")
    dotted = re.search(r"(\d+\.\d+(?:\.\d+)*)", title)
    if dotted:
        return dotted.group(1)
    if title.startswith("Release "):
        parts = title.split()
        if len(parts) > 1:
            return parts[1].lstrip("v")
    return tag.split("-")[0] if "-" in tag else tag


def version_code_from_release(rel, asset, token_value):
    name = asset.get("name") or ""
    nums = re.findall(r"(\d{5,})", name)
    if nums:
        return int(nums[-1])
    paren = re.search(r"\((\d{3,})\)", rel.get("name") or "")
    if paren:
        return int(paren.group(1))
    for one in rel.get("assets") or []:
        if one.get("name") == "version_info.json":
            raw, _ = http_get(one["browser_download_url"], token_value=token_value)
            info = json.loads(raw.decode())
            if str(info.get("version_number") or "").isdigit():
                return int(info["version_number"])
    return None


def signal_latest():
    data = http_json("https://updates.signal.org/android/latest.json")
    url = data.get("url") or ""
    if not url.startswith("https://updates.signal.org/"):
        raise RuntimeError("unexpected Signal URL")
    return int(data["versionCode"]), data.get("versionName") or "", url, (data.get("sha256sum") or "").lower()


def official_url(app, token_value=""):
    kind = app["source"]["type"]
    if kind == "fdroid":
        code, name, url = fdroid_latest(app["package"])
        return url, code, name, {}
    if kind == "github_release":
        code, name, url, _ = github_release(app, token_value)
        return url, code, name, {}
    if kind == "vendor_url" and app["source"].get("kind") == "signal":
        code, name, url, digest = signal_latest()
        return url, code, name, {"fileSha256": digest}
    if kind == "vendor_url":
        return app["source"]["url"], None, None, {}
    raise RuntimeError("no official download")


def download_official(app, dest: Path, token_value=""):
    url, code, name, extra = official_url(app, token_value)
    save_url(url, dest, token_value)
    if app["source"].get("kind") == "signal" and extra.get("fileSha256"):
        got = hashlib.sha256(dest.read_bytes()).hexdigest()
        if got != extra["fileSha256"]:
            dest.unlink(missing_ok=True)
            raise RuntimeError("Signal file did not match the published checksum")
    return code, name, extra


def mirror_asset_url(package, token_value):
    if not token_value:
        raise RuntimeError("No read-only token is saved, so the GitHub Release mirror cannot be used.")
    rel = http_json(f"https://api.github.com/repos/{REPO}/releases/tags/{MIRROR_TAG}", token_value)
    want = f"{package}.apk"
    for asset in rel.get("assets") or []:
        if asset.get("name") == want:
            return asset["url"]
    raise RuntimeError(f"the mirror has no {want}")


def download_mirror(app, dest: Path, token_value):
    if not mirror_allowed(app):
        raise RuntimeError("This app is not mirrored.")
    url = mirror_asset_url(app["package"], token_value)
    save_url(url, dest, token_value, {"Accept": "application/octet-stream"})


def cert_sha256(apk: Path):
    import zipfile
    try:
        with zipfile.ZipFile(apk) as zf:
            names = [n for n in zf.namelist() if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
            blob = zf.read(names[0]) if names else None
    except Exception:
        blob = None
    if blob:
        certs = subprocess.run(
            ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
            input=blob, capture_output=True,
        )
        if certs.returncode == 0 and b"BEGIN CERTIFICATE" in certs.stdout:
            printed = subprocess.run(
                ["openssl", "x509", "-fingerprint", "-sha256", "-noout"],
                input=certs.stdout, capture_output=True,
            )
            match = re.search(rb"([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}", printed.stdout)
            if match:
                return match.group(0).decode().replace(":", "").lower()
    apksigner = os.environ.get("APKSIGNER")
    if apksigner:
        proc = subprocess.run([apksigner, "verify", "--print-certs", str(apk)], capture_output=True, text=True)
        match = re.search(r"SHA-256 digest:\s*([0-9a-f:]+)", proc.stdout, re.I)
        if match:
            return match.group(1).replace(":", "").lower()
    return None


def signer_matches(app, digest):
    if not digest:
        return False
    return digest.lower() in {s.lower() for s in app.get("signers") or []}


def parse_ota(html, codename):
    start = re.search(rf'<h2 id="{re.escape(codename)}"[^>]*>', html)
    if not start:
        return []
    rest = html[start.end():]
    end = re.search(r"<h2[\s>]", rest)
    section = rest[: end.start()] if end else rest
    images = []
    row = re.compile(
        r'<tr id="[^"]*">\s*<td>(.*?)</td>\s*<td>\s*<a href="([^"]+)">.*?</a>\s*</td>\s*<td>\s*([0-9a-fA-F]{64})\s*</td>',
        re.S,
    )
    label_re = re.compile(r"^(\d+(?:\.\d+)*)\s*\(([^,)]+),\s*([^,)]+)(?:,\s*([^)]+))?\)")
    for match in row.finditer(section):
        label = re.sub(r"<[^>]+>", "", match.group(1)).strip()
        url = match.group(2).strip()
        sha = match.group(3).lower()
        parsed = label_re.match(label)
        if not parsed:
            continue
        if not url.startswith("https://dl.google.com/") or codename.lower() not in url.lower():
            continue
        carrier = (parsed.group(4) or "").strip()
        images.append({
            "version": parsed.group(1),
            "buildId": parsed.group(2).strip(),
            "date": parsed.group(3).strip(),
            "carrier": carrier,
            "url": url,
            "sha256": sha,
        })
    globals_ = [img for img in images if not img["carrier"]]
    if not globals_:
        return []
    return [max(globals_, key=lambda img: (rank_build(img["buildId"]) or -1, img["buildId"]))]


def rank_build(build_id):
    match = re.match(r"^[A-Za-z0-9]+\.(\d{6})\.(\d+)(?:\.([A-Za-z0-9]+))?$", build_id.strip())
    if not match:
        return None
    suffix = match.group(3) or ""
    value = 0
    for ch in suffix:
        if ch.isdigit():
            n = ord(ch) - 48
        elif ch.isalpha():
            n = 10 + ord(ch.upper()) - 65
        else:
            n = 0
        value = value * 40 + n
    return int(match.group(1)) * 1_000_000_000 + int(match.group(2)) * 1_000 + min(value, 999)


def refresh(apps_doc, devices_doc, token_value="", log=print):
    changes = []
    for app in apps_doc["apps"]:
        kind = app["source"]["type"]
        label = app["name"]
        try:
            if kind == "play_anonymous":
                log(f"{label}: play version left unchanged")
                continue
            if kind == "fdroid":
                code, name, _ = fdroid_latest(app["package"])
                changed = note_version(app, code, name, changes)
                if changed:
                    log(f"{label}: {changed}")
                continue
            if kind == "github_release":
                code, name, _, _ = github_release(app, token_value)
                changed = note_version(app, code, name, changes)
                if changed:
                    log(f"{label}: {changed}")
                continue
            if kind == "vendor_url" and app["source"].get("kind") == "signal":
                code, name, _, digest = signal_latest()
                changed = note_version(app, code, name, changes)
                if digest and app["source"].get("fileSha256") != digest:
                    app["source"]["fileSha256"] = digest
                    changes.append(f"{label}: Signal checksum updated")
                    log(changes[-1])
                elif changed:
                    log(f"{label}: {changed}")
                continue
            log(f"{label}: source left unchanged")
        except Exception as exc:
            log(f"{label}: unchanged ({scrub(str(exc))})")
    try:
        raw, _ = http_get("https://developers.google.com/android/ota")
        latest = parse_ota(raw.decode("utf-8", "replace"), "blazer")
        if latest:
            image = latest[0]
            device = devices_doc["devices"][0]
            current = device.get("ota") or {}
            if image["buildId"] != current.get("buildId") or image["sha256"] != current.get("sha256"):
                device["ota"] = {
                    "buildId": image["buildId"],
                    "url": image["url"],
                    "sha256": image["sha256"],
                    "pageUrl": "https://developers.google.com/android/ota",
                    "date": image["date"],
                }
                device["androidVersion"] = image["version"]
                changes.append(f"blazer OTA {current.get('buildId')} -> {image['buildId']}")
                log(changes[-1])
            else:
                log(f"blazer OTA unchanged ({current.get('buildId')})")
        else:
            log("blazer OTA page had no parseable global build; pin left as it is")
    except Exception as exc:
        log(f"blazer OTA unchanged ({scrub(str(exc))})")
    return changes


def note_version(app, code, name, changes):
    bits = []
    if isinstance(code, int) and code > 0 and code != app.get("versionCode"):
        bits.append(f"versionCode {app.get('versionCode')} -> {code}")
        app["versionCode"] = code
    if name and name != app.get("versionName"):
        bits.append(f"versionName {app.get('versionName') or '(none)'} -> {name}")
        app["versionName"] = name
    if not bits:
        return ""
    line = f"{app['name']}: " + "; ".join(bits)
    changes.append(line)
    return line
