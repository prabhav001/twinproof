#!/usr/bin/env python3
"""Build TwinProof-Alarm.apk without Gradle or aapt2.

    python3 android/build.py --android-jar <android-34/android.jar> --dx <dx.jar> --labsign <labsign.jar>
    python3 android/build.py --sdk <ANDROID_HOME>          # use build-tools d8 + apksigner from an Android SDK

Steps: javac (Java 8 bytecode, no lambdas) -> dex -> binary AndroidManifest.xml and resources.arsc
written by this script -> zip with 4-byte alignment for stored entries -> APK Signature Scheme v2/v3
with a lab keystore (android/lab-release.jks, created on first run, kept out of git).

The app has no XML layouts; the only resources are the launcher icon. Fonts (Bitter, Fira Sans, OFL)
are converted from the dashboard's own font files into assets/.
"""
from __future__ import annotations

import argparse
import glob
import io
import os
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
PACKAGE = "lab.twinproof.alarm"
VERSION_CODE = 3
VERSION_NAME = "1.2"
MIN_SDK, TARGET_SDK = 26, 34
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android.R.attr ids (from android-34/android.jar, android.R$attr)
ATTR = {
    "theme": 0x01010000, "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003, "enabled": 0x0101000E,
    "exported": 0x01010010, "taskAffinity": 0x01010012, "excludeFromRecents": 0x01010017, "launchMode": 0x0101001D,
    "screenOrientation": 0x0101001E, "configChanges": 0x0101001F, "value": 0x01010024,
    "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B, "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
    "showWhenLocked": 0x01010569, "turnScreenOn": 0x0101056A, "foregroundServiceType": 0x01010599,
    "required": 0x0101028E,
}
THEME_NO_ACTION_BAR = 0x0103022E           # android:style/Theme.Material.NoActionBar (16974382)
ICON_RES = 0x7F010000                      # @drawable/icon in our resources.arsc

PERMISSIONS = [
    "android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE", "android.permission.ACCESS_WIFI_STATE",
    "android.permission.WAKE_LOCK", "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SPECIAL_USE", "android.permission.POST_NOTIFICATIONS",
    "android.permission.USE_FULL_SCREEN_INTENT", "android.permission.VIBRATE",
    "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.ACCESS_NOTIFICATION_POLICY",
    "android.permission.CHANGE_WIFI_MULTICAST_STATE",
]

# --------------------------------------------------------------------------------------- manifest tree
# element = (tag, [(name, value)], [children]); names without "android:" have no namespace


def manifest_tree():
    A = "android:"
    activity_main = ("activity", [(A + "name", ".MainActivity"), (A + "exported", True), (A + "screenOrientation", 1),
                                  (A + "launchMode", 2)], [
        ("intent-filter", [], [("action", [(A + "name", "android.intent.action.MAIN")], []),
                               ("category", [(A + "name", "android.intent.category.LAUNCHER")], [])])])
    activity_alert = ("activity", [(A + "name", ".AlertActivity"), (A + "exported", False), (A + "launchMode", 2),
                                   (A + "taskAffinity", PACKAGE + ".alert"), (A + "excludeFromRecents", True),
                                   (A + "showWhenLocked", True), (A + "turnScreenOn", True),
                                   (A + "screenOrientation", 1), (A + "configChanges", 0x04A0)], [])  # orientation|screenSize|keyboardHidden
    service = ("service", [(A + "name", ".WatchService"), (A + "exported", False),
                           (A + "foregroundServiceType", 0x40000000)], [   # specialUse
        ("property", [(A + "name", "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"),
                      (A + "value", "Keeps a live connection to the TwinProof lab server to raise evil-twin alarms")], [])])
    boot = ("receiver", [(A + "name", ".BootReceiver"), (A + "exported", True)], [
        ("intent-filter", [], [("action", [(A + "name", "android.intent.action.BOOT_COMPLETED")], []),
                               ("action", [(A + "name", "android.intent.action.MY_PACKAGE_REPLACED")], [])])])
    action = ("receiver", [(A + "name", ".ActionReceiver"), (A + "exported", False)], [])
    app = ("application", [(A + "label", "TwinProof Alarm"), (A + "icon", ("ref", ICON_RES)),
                           (A + "theme", ("ref", THEME_NO_ACTION_BAR)), (A + "allowBackup", False),
                           (A + "usesCleartextTraffic", True)],
           [activity_main, activity_alert, service, boot, action])
    children = [("uses-sdk", [(A + "minSdkVersion", MIN_SDK), (A + "targetSdkVersion", TARGET_SDK)], [])]
    children += [("uses-permission", [(A + "name", p)], []) for p in PERMISSIONS]
    children += [("uses-feature", [(A + "name", "android.hardware.camera.flash"), ("android:required", False)], [])]
    children.append(app)
    return ("manifest", [(A + "versionCode", VERSION_CODE), (A + "versionName", VERSION_NAME), ("package", PACKAGE)], children)



# --------------------------------------------------------------------------------------- binary XML

def _string_pool_utf16(strings: list[str]) -> bytes:
    offsets, data = [], bytearray()
    for s in strings:
        offsets.append(len(data))
        u = s.encode("utf-16-le")
        n = len(u) // 2
        if n > 0x7FFF:
            data += struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF)
        else:
            data += struct.pack("<H", n)
        data += u + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(data)
    return (struct.pack("<HHIIIIII", 0x0001, header_size, size, len(strings), 0, 0, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + bytes(data))


def _string_pool_utf8(strings: list[str]) -> bytes:
    def enc_len(n: int) -> bytes:
        return struct.pack("<B", n) if n < 0x80 else struct.pack(">H", 0x8000 | n)
    offsets, data = [], bytearray()
    for s in strings:
        offsets.append(len(data))
        b = s.encode("utf-8")
        data += enc_len(len(s)) + enc_len(len(b)) + b + b"\x00"
    while len(data) % 4:
        data += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    return (struct.pack("<HHIIIIII", 0x0001, header_size, strings_start + len(data), len(strings), 0, 0x100,
                        strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + bytes(data))


def build_axml(tree) -> bytes:
    # 1. android attribute names first (string index i <-> resource map[i]), then everything else
    attr_names: list[str] = []
    others: list[str] = []

    def walk(el):
        tag, attrs, kids = el
        for n, v in attrs:
            if n.startswith("android:"):
                short = n[8:]
                if short not in attr_names:
                    attr_names.append(short)
            elif n not in others:
                others.append(n)
            if isinstance(v, str) and v not in others:
                others.append(v)
        if tag not in others:
            others.append(tag)
        for k in kids:
            walk(k)
    walk(tree)
    attr_names.sort(key=lambda a: ATTR[a])
    for extra in ("android", ANDROID_NS):
        if extra not in others:
            others.append(extra)
    strings = attr_names + [s for s in others if s not in attr_names]
    idx = {s: i for i, s in enumerate(strings)}
    pool = _string_pool_utf16(strings)
    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(attr_names)) + b"".join(struct.pack("<I", ATTR[a]) for a in attr_names)

    NONE = 0xFFFFFFFF
    body = bytearray()
    line = [1]

    def node(chunk_type: int, extra: bytes) -> bytes:
        line[0] += 1
        return struct.pack("<HHIII", chunk_type, 16, 16 + len(extra), line[0], NONE) + extra

    body += node(0x0100, struct.pack("<II", idx["android"], idx[ANDROID_NS]))

    def typed(v):
        if isinstance(v, bool):
            return NONE, 0x12, 0xFFFFFFFF if v else 0
        if isinstance(v, int):
            return NONE, 0x10 if v < 0x10000 else 0x11, v
        if isinstance(v, tuple) and v[0] == "ref":
            return NONE, 0x01, v[1]
        return idx[v], 0x03, idx[v]

    def emit(el):
        tag, attrs, kids = el
        enc = []
        for n, v in attrs:
            if n.startswith("android:"):
                ns, name, rid = idx[ANDROID_NS], idx[n[8:]], ATTR[n[8:]]
            else:
                ns, name, rid = NONE, idx[n], 0
            raw, dtype, data = typed(v)
            enc.append((0 if rid else 1, rid, n, struct.pack("<IIIHBBI", ns, name, raw, 8, 0, dtype, data)))
        enc.sort(key=lambda e: (e[0], e[1], e[2]))        # resource ids ascending, then plain attributes
        head = struct.pack("<IIHHHHHH", NONE, idx[tag], 20, 20, len(enc), 0, 0, 0)
        nonlocal_body.append(node(0x0102, head + b"".join(e[3] for e in enc)))
        for k in kids:
            emit(k)
        nonlocal_body.append(node(0x0103, struct.pack("<II", NONE, idx[tag])))

    nonlocal_body: list[bytes] = []
    emit(tree)
    body += b"".join(nonlocal_body)
    body += node(0x0101, struct.pack("<II", idx["android"], idx[ANDROID_NS]))
    content = pool + resmap + bytes(body)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(content)) + content


# --------------------------------------------------------------------------------------- resources.arsc

def build_arsc(icon_path: str) -> bytes:
    """One resource: drawable/icon (0x7f010000) -> res/drawable-nodpi/icon.png, density 'nodpi'."""
    global_pool = _string_pool_utf8([icon_path])
    type_pool = _string_pool_utf8(["drawable"])
    key_pool = _string_pool_utf8(["icon"])

    spec = struct.pack("<HHIBBHI", 0x0202, 16, 16 + 4, 1, 0, 0, 1) + struct.pack("<I", 0)

    config = bytearray(64)
    struct.pack_into("<I", config, 0, 64)
    struct.pack_into("<H", config, 14, 0xFFFF)          # density = DENSITY_NONE (nodpi)
    type_header_size = 8 + 4 + 4 + 4 + 64
    entries = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)   # key 0, string 0
    offsets = struct.pack("<I", 0)
    entries_start = type_header_size + len(offsets)
    tchunk = (struct.pack("<HHIBBHII", 0x0201, type_header_size, entries_start + len(entries), 1, 0, 0, 1, entries_start)
              + bytes(config) + offsets + entries)

    pkg_header_size = 288
    name = "lab.twinproof.alarm".encode("utf-16-le").ljust(256, b"\x00")
    type_strings_off = pkg_header_size
    key_strings_off = type_strings_off + len(type_pool)
    pkg_body = type_pool + key_pool + spec + tchunk
    pkg = struct.pack("<HHII", 0x0200, pkg_header_size, pkg_header_size + len(pkg_body), 0x7F) + name + struct.pack(
        "<IIIII", type_strings_off, 1, key_strings_off, 1, 0) + pkg_body
    assert len(pkg) == pkg_header_size + len(pkg_body)
    content = global_pool + pkg
    return struct.pack("<HHII", 0x0002, 12, 12 + len(content), 1) + content


# --------------------------------------------------------------------------------------- assets

def make_icon(size: int = 192) -> bytes:
    from PIL import Image, ImageDraw
    s = size
    im = Image.new("RGBA", (s, s), (232, 237, 232, 255))           # paper
    d = ImageDraw.Draw(im)
    u = s / 28.0                                                    # dashboard logo viewBox 28
    ink, red = (31, 40, 71, 255), (176, 20, 44, 255)
    d.rectangle([9.5 * u, 9.5 * u, 23.5 * u, 23.5 * u], outline=red, width=max(2, int(1.6 * u)))
    d.rectangle([4.5 * u, 4.5 * u, 18.5 * u, 18.5 * u], fill=ink)
    cx, cy = 11.5 * u, 15.2 * u                                    # Wi-Fi arcs
    for r in (2.2, 4.4, 6.6):
        if r == 2.2:
            d.ellipse([cx - 1.1 * u, cy - 1.1 * u, cx + 1.1 * u, cy + 1.1 * u], fill=(255, 255, 255, 255))
            continue
        d.arc([cx - r * u, cy - r * u, cx + r * u, cy + r * u], 225, 315, fill=(255, 255, 255, 255), width=max(2, int(1.1 * u)))
    out = io.BytesIO()
    im.save(out, "PNG", optimize=True)
    return out.getvalue()


def make_fonts(dst: Path) -> list[Path]:
    """Static TTFs from the dashboard's subset WOFF files (fontTools)."""
    from fontTools.ttLib import TTFont
    from fontTools.varLib import instancer
    src = REPO / "frontend" / "src" / "fonts"
    dst.mkdir(parents=True, exist_ok=True)
    out = []
    for wght, name in ((600, "Bitter-SemiBold"), (800, "Bitter-ExtraBold")):
        f = TTFont(str(src / "bitter-var.woff"))
        inst = instancer.instantiateVariableFont(f, {"wght": wght})
        inst.flavor = None
        p = dst / f"{name}.ttf"
        inst.save(str(p))
        out.append(p)
    for w, name in (("400", "FiraSans-Regular"), ("600", "FiraSans-SemiBold"), ("700", "FiraSans-Bold")):
        f = TTFont(str(src / f"fira-{w}.woff"))
        f.flavor = None
        p = dst / f"{name}.ttf"
        f.save(str(p))
        out.append(p)
    return out


# --------------------------------------------------------------------------------------- zip

def write_aligned_zip(path: Path, entries: list[tuple[str, bytes, bool]]) -> None:
    """entries: (name, data, compress). Stored entries start on a 4-byte boundary (zipalign -p 4)."""
    out = bytearray()
    central = bytearray()
    for name, data, compress in entries:
        nb = name.encode()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if compress:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            payload = co.compress(data) + co.flush()
            method = 8
        else:
            payload, method = data, 0
        offset = len(out)
        extra = b""
        if method == 0:
            data_start = offset + 30 + len(nb)
            pad = (-data_start) % 4
            extra = b"\x00" * pad
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, method, 0, 0x21, crc, len(payload), len(data), len(nb), len(extra))
        out += nb + extra + payload
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, method, 0, 0x21, crc, len(payload), len(data),
                               len(nb), 0, 0, 0, 0, 0, offset) + nb
    cd_off = len(out)
    out += central
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(central), cd_off, 0)
    path.write_bytes(bytes(out))


# --------------------------------------------------------------------------------------- build

def run(cmd: list[str], **kw) -> None:
    print("  $", " ".join(str(c) for c in cmd))
    subprocess.run(cmd, check=True, **kw)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--android-jar")
    ap.add_argument("--dx", help="dx.jar (AOSP dalvik/dx)")
    ap.add_argument("--apksigner", help="apksigner.jar (AOSP tools/apksig command-line tool)")
    ap.add_argument("--labsign", help="labsign.jar: tools/LabSign.java compiled with the AOSP apksig library")
    ap.add_argument("--sdk", help="Android SDK root; uses platforms/android-34 and the newest build-tools")
    ap.add_argument("--out", default=str(HERE / "TwinProof-Alarm.apk"))
    ap.add_argument("--no-sign", action="store_true")
    a = ap.parse_args()

    d8 = apksigner_cmd = None
    if a.sdk:
        sdk = Path(a.sdk)
        a.android_jar = a.android_jar or str(sdk / "platforms" / f"android-{TARGET_SDK}" / "android.jar")
        bt = sorted((sdk / "build-tools").iterdir())[-1]
        ext = ".bat" if os.name == "nt" else ""
        d8 = [str(bt / f"d8{ext}")]
        apksigner_cmd = [str(bt / f"apksigner{ext}")]
    if a.apksigner:
        apksigner_cmd = ["java", "-jar", a.apksigner]
    if not a.android_jar or not (d8 or a.dx):
        ap.error("give --sdk, or --android-jar with --dx (and --apksigner unless --no-sign)")

    build = HERE / "build"
    shutil.rmtree(build, ignore_errors=True)
    classes = build / "classes"
    classes.mkdir(parents=True)
    print("1/6 javac")
    srcs = sorted(glob.glob(str(HERE / "src" / "**" / "*.java"), recursive=True))
    run(["javac", "-source", "8", "-target", "8", "-encoding", "UTF-8", "-Xlint:-options", "-nowarn",
         "-bootclasspath", a.android_jar, "-d", str(classes)] + srcs)
    print("2/6 dex")
    if d8:
        run(d8 + ["--release", "--min-api", str(MIN_SDK), "--lib", a.android_jar, "--output", str(build)]
            + glob.glob(str(classes / "**" / "*.class"), recursive=True))
    else:
        run(["java", "-jar", a.dx, "--dex", f"--min-sdk-version={MIN_SDK}", f"--output={build / 'classes.dex'}", str(classes)])
    print("3/6 manifest and resources")
    manifest = build_axml(manifest_tree())
    icon_name = "res/drawable-nodpi/icon.png"
    arsc = build_arsc(icon_name)
    print("4/6 icon and fonts")
    icon = make_icon()
    fonts = make_fonts(build / "fonts")
    print("5/6 package")
    entries = [("AndroidManifest.xml", manifest, True), ("classes.dex", (build / "classes.dex").read_bytes(), True),
               ("resources.arsc", arsc, False), (icon_name, icon, False)]
    entries += [(f"assets/fonts/{p.name}", p.read_bytes(), True) for p in fonts]
    unsigned = build / "unsigned.apk"
    write_aligned_zip(unsigned, entries)
    out = Path(a.out)
    if a.no_sign:
        shutil.copy(unsigned, out)
        print(f"unsigned APK: {out}")
        return 0
    print("6/6 sign")
    ks = HERE / "lab-release.jks"
    if not ks.exists():
        run(["keytool", "-genkeypair", "-keystore", str(ks), "-storepass", "twinproof-lab", "-keypass", "twinproof-lab",
             "-alias", "twinproof", "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
             "-dname", "CN=TwinProof Lab, O=TwinProof, C=IN"])
    if a.labsign:                     # signs with v2 + v3 and verifies with apksig's ApkVerifier
        run(["java", "-jar", a.labsign, str(ks), "twinproof-lab", "twinproof", str(MIN_SDK), str(unsigned), str(out)])
    else:
        run(apksigner_cmd + ["sign", "--ks", str(ks), "--ks-pass", "pass:twinproof-lab", "--ks-key-alias", "twinproof",
                             "--min-sdk-version", str(MIN_SDK), "--out", str(out), str(unsigned)])
        run(apksigner_cmd + ["verify", "--verbose", "--min-sdk-version", str(MIN_SDK), str(out)])
    print(f"APK: {out} ({out.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
