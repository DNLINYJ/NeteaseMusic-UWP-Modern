"""Rebuild the verified original bundle's x64 package without any old patches/logs.

Builds only; never installs, imports certificates, modifies system networking, or erases user data.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from analysis_comments.like_count_patch import like_count_blocks
from analysis_comments.refresh_patch import (
    like_thread_blocks,
    patch_comment_add_error_message,
    patch_refresh_call,
    refresh_blocks,
)
from analysis_lyric.lyric_patch import lyric_blocks
from analysis_playlist.playlist_patch import apply_playlist_patches
from analysis_playmode.playmode_patch import STATE_SIZE as PLAYMODE_STATE_SIZE
from analysis_playmode.playmode_patch import playmode_blocks
from analysis_startup.native_filemapping_patch import patch_native_filemapping
from analysis_startup.startup_patch import STATE_SIZE as STARTUP_STATE_SIZE
from analysis_startup.startup_patch import patch_playback_wait, startup_blocks
from native_hook import add_dispatch_import
from patchlib import BASELINE_SHA256, BUNDLE_SHA256, patch_https, verified_baseline

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle"
NS = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, cwd=ROOT, env=None):
    subprocess.run([str(x) for x in args], cwd=cwd, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="3.1.0.56")
    parser.add_argument("--test-identity", action="store_true", help="Isolated installation for runtime validation")
    parser.add_argument("--sdk", type=Path, default=Path(r"D:\Windows Kits\10\bin\10.0.26100.0\x64"))
    parser.add_argument("--skip-native-build", action="store_true")
    parser.add_argument(
        "--comment-profile",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="1=clean WEAPI write + fixed EAPI list, 2=clean WEAPI write + WEAPI list, 3=interfacepc EAPI + appver 1.4.1",
    )
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", args.version) or any(int(v) > 65535 for v in args.version.split(".")):
        raise ValueError("Invalid package version")
    bundle_data = SOURCE.read_bytes()
    if sha(bundle_data) != BUNDLE_SHA256:
        raise ValueError("Original bundle hash mismatch")
    bundle = zipfile.ZipFile(io.BytesIO(bundle_data))
    source_appx = bundle.read("NeteaseMusic_1.4.1.0_x64.appx")
    appx = zipfile.ZipFile(io.BytesIO(source_appx))
    dll = appx.read("NeteaseMusic.dll")
    native_dll, native_fm_report = patch_native_filemapping(appx.read("NeteaseMusicNative.dll"))
    pe = verified_baseline(dll)
    patch_https(pe)
    playlist = apply_playlist_patches(pe.data)
    # The old v4 cached playlist endpoint returns business code 400 today; v3 serves the same schema.
    pe.frozen_string(
        "Playlist cached detail endpoint v3", 0x180BCD570, "/eapi/playlist/v4/detail", "/eapi/v3/playlist/detail"
    )
    comment_blocks = (*like_count_blocks(pe), *like_thread_blocks(pe), *refresh_blocks(pe))
    patch_refresh_call(pe)
    patch_comment_add_error_message(pe)
    startup = startup_blocks(pe)
    patch_playback_wait(pe)
    playmode = playmode_blocks(pe)
    lyric = lyric_blocks(pe)
    hook = add_dispatch_import(
        pe,
        include_filter=True,
        comment_ui_blocks=comment_blocks,
        startup_blocks=startup,
        startup_state_size=STARTUP_STATE_SIZE,
        playmode_blocks=playmode,
        playmode_state_size=PLAYMODE_STATE_SIZE,
        lyric_blocks=lyric,
    )
    if not args.skip_native_build:
        env = dict(os.environ, NCM_NATIVE_DEFINES=f"/DNCM_COMMENT_PROFILE={args.comment_profile}")
        run(["cmd.exe", "/d", "/c", str(ROOT / "build_native.cmd")], env=env)
        run(["cmd.exe", "/d", "/c", str(ROOT / "desktop_lyric" / "build_lyric_bar.cmd")])
    helper = ROOT / "native-build" / "NcmModern.dll"
    if not helper.is_file():
        raise ValueError("Native helper has not been built")
    lyric_bar = ROOT / "native-build" / "NcmLyricBar.exe"
    if not lyric_bar.is_file():
        raise ValueError("Desktop lyric bar executable has not been built")
    # Exact archive allowlist: only pristine package entries + our reviewed helper.
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    stage = ROOT / "build" / stamp / "package"
    stage.mkdir(parents=True)
    omitted = {"AppxSignature.p7x", "AppxBlockMap.xml", "[Content_Types].xml"}
    for info in appx.infolist():
        parts = PurePosixPath(info.filename.replace("\\", "/"))
        if parts.is_absolute() or ".." in parts.parts:
            raise ValueError("Unsafe archive path")
        if parts.as_posix() in omitted or parts.parts[0] == "AppxMetadata":
            continue
        target = stage.joinpath(*parts.parts)
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(appx.read(info.filename))
    (stage / "NeteaseMusic.dll").write_bytes(pe.data)
    (stage / "NeteaseMusicNative.dll").write_bytes(native_dll)
    shutil.copyfile(helper, stage / helper.name)
    shutil.copyfile(lyric_bar, stage / lyric_bar.name)
    notice_name = "ThirdPartyNotices/QRCode-Nayuki.txt"
    notice = (ROOT / "analysis_auth" / "qr" / "NOTICE.txt").read_bytes()
    notice_dest = stage / notice_name
    notice_dest.parent.mkdir(exist_ok=True)
    notice_dest.write_bytes(notice)
    manifest_file = stage / "AppxManifest.xml"
    manifest = manifest_file.read_text(encoding="utf-8-sig")
    # Preserve the original namespace prefixes and all manifest capabilities.
    identity = re.search(r"<Identity\b[^>]*>", manifest)
    if not identity:
        raise ValueError("Missing package identity")
    new_identity = re.sub(r'\bVersion="[^"]+"', 'Version="' + args.version + '"', identity[0])
    if args.test_identity:
        new_identity = re.sub(r'\bName="[^"]+"', 'Name="1F8B0F94.122165AE053F.RebuildTest"', new_identity)
        manifest = re.sub(r'(<uap:VisualElements\b[^>]*\bDisplayName=")[^"]*', r"\g<1>网易云音乐 改造测试", manifest)
    manifest = manifest.replace(identity[0], new_identity, 1)
    # The added C++/WinRT helper uses the UWP v14 runtime verified on this host.
    # Do not advertise compatibility with 2016 CRTs that lack VCRUNTIME140_1_APP.
    manifest = re.sub(
        r'(<PackageDependency\b[^>]*Name="Microsoft\.VCLibs\.140\.00"[^>]*MinVersion=")[^"]+',
        r"\g<1>14.0.33519.0",
        manifest,
    )
    # Enable Desktop Bridge FullTrustProcess for NcmLyricBar.exe (x64 Windows.Desktop package).
    manifest = re.sub(
        r'(<Package\b[^>]*\bIgnorableNamespaces=")([^"]*)(")',
        lambda m: (
            m.group(1)
            + " ".join(dict.fromkeys([*m.group(2).split(), "desktop", "rescap"]))
            + m.group(3)
            + ' xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10"'
            + ' xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"'
        ),
        manifest,
        count=1,
    )
    manifest = re.sub(r'\s*<TargetDeviceFamily\b[^>]*Name="Windows\.Mobile"[^>]*/>\s*', "\n    ", manifest)
    manifest = re.sub(
        r'(<TargetDeviceFamily\b[^>]*Name="Windows\.Desktop"[^>]*MaxVersionTested=")[^"]+',
        r"\g<1>10.0.19041.0",
        manifest,
    )
    above_lock = '<uap:Extension Category="windows.aboveLockScreen" />'
    if above_lock not in manifest:
        raise ValueError("Missing Application Extensions anchor in AppxManifest.xml")
    manifest = manifest.replace(
        above_lock,
        above_lock + '\n        <desktop:Extension Category="windows.fullTrustProcess" Executable="NcmLyricBar.exe" />',
        1,
    )
    dev_cap = '<DeviceCapability Name="location" />'
    if dev_cap not in manifest:
        raise ValueError("Missing Capabilities anchor in AppxManifest.xml")
    manifest = manifest.replace(
        dev_cap,
        '<rescap:Capability Name="runFullTrust" />\n'
        '    <rescap:Capability Name="extendedExecutionUnconstrained" />\n    ' + dev_cap,
        1,
    )
    ET.fromstring(manifest)  # Check well-formedness after the narrow edit.
    manifest_file.write_text(manifest, encoding="utf-8")
    mode = "test" if args.test_identity else "modern-preview"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    output = dist / f"NeteaseMusic_{args.version}_x64_{mode}.appx"
    run([args.sdk / "makeappx.exe", "pack", "/d", stage, "/p", output, "/o"])
    run(
        [
            args.sdk / "signtool.exe",
            "sign",
            "/fd",
            "SHA256",
            "/f",
            ROOT.parent / "repacked.pfx",
            "/p",
            "patchpwd",
            output,
        ]
    )
    # Verify package contents and the embedded DLL, independently of staging.
    packed = zipfile.ZipFile(output)
    if (
        packed.read("NeteaseMusic.dll") != bytes(pe.data)
        or packed.read("NeteaseMusicNative.dll") != native_dll
        or packed.read("NcmModern.dll") != helper.read_bytes()
        or packed.read("NcmLyricBar.exe") != lyric_bar.read_bytes()
    ):
        raise ValueError("Packaged binary differs from the verified stage")
    if packed.read(notice_name) != notice:
        raise ValueError("QR library notice missing or changed")
    unexpected = set(packed.namelist()) - set(appx.namelist()) - {"NcmModern.dll", "NcmLyricBar.exe", notice_name}
    if unexpected:
        raise ValueError(f"Unexpected package entries: {unexpected}")
    report = dict(
        source=str(SOURCE),
        source_bundle_sha256=BUNDLE_SHA256,
        source_appx_sha256=sha(source_appx),
        source_dll_sha256=BASELINE_SHA256,
        output=str(output),
        output_sha256=sha(output.read_bytes()),
        patched_dll_sha256=sha(pe.data),
        patched_native_dll_sha256=sha(native_dll),
        native_helper_sha256=sha(helper.read_bytes()),
        lyric_bar_sha256=sha(lyric_bar.read_bytes()),
        version=args.version,
        test_identity=args.test_identity,
        comment_profile=args.comment_profile,
        stage=str(stage),
        https_and_pe_changes=pe.report(),
        native_filemapping_patch=native_fm_report,
        playlist_changes=playlist,
        native_hook=hook,
        runtime_validation="pending; successful build is not runtime acceptance",
    )
    output.with_suffix(".report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    shutil.copyfile(ROOT.parent / "repacked.cer", dist / "repacked.cer")
    print(
        json.dumps({"output": str(output), "sha256": report["output_sha256"], "stage": str(stage)}, ensure_ascii=False)
    )


if __name__ == "__main__":
    main()
