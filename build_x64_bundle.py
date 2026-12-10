"""Package a signed x64 release APPX with the original language and scale resources.

Run after build.py has produced the main package under the original identity:
    python build_x64_bundle.py dist/NeteaseMusic_3.1.0.10_x64_modern-preview.appx

The input never gets installed. The SDK assigns a date-based outer bundle version
by default; --bundle-version can pin an explicit update version.
"""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from patchlib import BUNDLE_SHA256

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "Cloud.Music.UWP.Repacked-1.4.1.0_universal.appxbundle"
SDK = Path(r"D:\Windows Kits\10\bin\10.0.26100.0\x64")
BUNDLE_MANIFEST = "AppxMetadata/AppxBundleManifest.xml"
PACKAGE_MANIFEST = "AppxManifest.xml"
FOOTPRINTS = {"AppxBlockMap.xml", "AppxSignature.p7x", "[Content_Types].xml", "AppxMetadata/CodeIntegrity.cat"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def version_tuple(version):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", version):
        raise ValueError(f"Invalid AppX version {version!r}")
    result = tuple(int(n) for n in version.split("."))
    if any(n > 65535 for n in result):
        raise ValueError(f"AppX version component exceeds 65535: {version}")
    return result


def run(tool, *args):
    cmd = [str(tool), *(str(arg) for arg in args)]
    process = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if process.returncode:
        details = process.stdout.decode(errors="replace").strip()
        # Avoid logging the signer's /p argument on command failure.
        raise RuntimeError(f"{tool.name} failed ({process.returncode}): {details}")


def verify(sdk, path):
    run(sdk / "signtool.exe", "verify", "/pa", "/all", path)


def signer_thumbprint(path):
    # Get the leaf actually identified by Windows' signature provider. Pass the
    # path through the environment so it never needs to be quoted as shell code.
    command = "$ErrorActionPreference='Stop'; (Get-AuthenticodeSignature -LiteralPath $env:NCM_BUNDLE_VERIFY_PATH).SignerCertificate.Thumbprint"
    env = dict(os.environ, NCM_BUNDLE_VERIFY_PATH=str(path.resolve()))
    # Launch inbox Windows PowerShell with its own default module search path.
    env.pop("PSMODULEPATH", None)
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        env=env,
        capture_output=True,
        check=True,
    )
    thumbprint = result.stdout.decode("ascii").strip().upper()
    if not re.fullmatch(r"[0-9A-F]{40}", thumbprint):
        raise ValueError(f"Windows did not identify a signing certificate for {path.name}")
    return thumbprint


def sign(sdk, path):
    run(
        sdk / "signtool.exe",
        "sign",
        "/fd",
        "SHA256",
        "/f",
        ROOT.parent / "repacked.pfx",
        "/p",
        os.environ.get("NCM_PFX_PASSWORD", "patchpwd"),
        path,
    )
    verify(sdk, path)


def assets(pkg):
    return {
        entry.filename: sha(pkg.read(entry))
        for entry in pkg.infolist()
        if not entry.is_dir() and entry.filename not in FOOTPRINTS | {PACKAGE_MANIFEST}
    }


def qualifiers(element):
    return sorted(
        (key.split("}")[-1], value)
        for resource in element.findall("{*}Resources/{*}Resource")
        for key, value in resource.attrib.items()
    )


def resource_package(source_bytes, directory, output, app_version, sdk):
    directory.mkdir()
    with ZipFile(io.BytesIO(source_bytes)) as pkg:
        baseline = assets(pkg)
        manifest = pkg.read(PACKAGE_MANIFEST)
        # All input paths come from the verified original bundle.
        for path in baseline:
            target = directory / path
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(pkg.read(path))
    original_id = ET.fromstring(manifest).find("{*}Identity").attrib
    before = b'Version="' + original_id["Version"].encode("ascii") + b'"'
    after = b'Version="' + app_version.encode("ascii") + b'"'
    span = re.search(rb"<Identity\b[^>]*>", manifest)
    if not span or span[0].count(before) != 1:
        raise ValueError("Could not identify the resource package version field")
    manifest = manifest[: span.start()] + span[0].replace(before, after) + manifest[span.end() :]
    (directory / PACKAGE_MANIFEST).write_bytes(manifest)
    run(sdk / "makeappx.exe", "pack", "/d", directory, "/p", output, "/no")
    sign(sdk, output)
    with ZipFile(output) as pkg:
        if pkg.read(PACKAGE_MANIFEST) != manifest or assets(pkg) != baseline:
            raise ValueError(f"Resource manifest or payload changed in {output.name}")
    return {"id": original_id["ResourceId"], "payloadEntriesVerified": len(baseline)}


def build(app_path, source_path, sdk, dist, bundle_version):
    source_bytes = source_path.read_bytes()
    if sha(source_bytes) != BUNDLE_SHA256:
        raise ValueError("The source bundle does not match the verified original")
    with ZipFile(io.BytesIO(source_bytes)) as bundle:
        original_manifest = ET.fromstring(bundle.read(BUNDLE_MANIFEST))
        source_id = original_manifest.find("{*}Identity").attrib
        original_apps = original_manifest.findall("{*}Packages/{*}Package[@Type='application']")
        source_main = next(row for row in original_apps if row.get("Architecture") == "x64")
        original_resources = original_manifest.findall("{*}Packages/{*}Package[@Type='resource']")
        original_app_bytes = bundle.read(source_main.get("FileName"))
        resource_bytes = {row.get("FileName"): bundle.read(row.get("FileName")) for row in original_resources}
    main_bytes = app_path.read_bytes()
    with ZipFile(io.BytesIO(main_bytes)) as main, ZipFile(io.BytesIO(original_app_bytes)) as original:
        manifest = ET.fromstring(main.read(PACKAGE_MANIFEST))
        main_id = manifest.find("{*}Identity").attrib
        app_version = main_id["Version"]
        if (
            any(main_id[key] != source_id[key] for key in ["Name", "Publisher"])
            or main_id.get("ProcessorArchitecture") != "x64"
        ):
            raise ValueError("Supply the x64 package under the original package family")
        if version_tuple(app_version) <= version_tuple(source_main.get("Version")):
            raise ValueError("Main app version must be higher than the original x64 application package version")
        if "NcmModern.dll" not in main.namelist():
            raise ValueError("The main package lacks the rebuild helper")
        if "NcmLyricBar.exe" not in main.namelist():
            raise ValueError("The main package lacks the desktop lyric bar executable")
        original_assets = assets(original)
        main_assets = assets(main)
        patched_originals = {"NeteaseMusic.dll", "NeteaseMusicNative.dll"}
        originals = {k: v for k, v in original_assets.items() if k not in patched_originals}
        notice_name = "ThirdPartyNotices/QRCode-Nayuki.txt"
        additions = {"NeteaseMusic.dll", "NeteaseMusicNative.dll", "NcmModern.dll", "NcmLyricBar.exe"}
        if notice_name in main_assets:
            if main_assets[notice_name] != sha((ROOT / "analysis_auth" / "qr" / "NOTICE.txt").read_bytes()):
                raise ValueError("Unexpected QR library notice")
            additions.add(notice_name)
        elif version_tuple(app_version) >= (3, 1, 0, 18):
            raise ValueError("QR library notice missing")
        preserved = {k: v for k, v in main_assets.items() if k not in additions}
        if (
            preserved != originals
            or main_assets.get("NeteaseMusic.dll") == original_assets["NeteaseMusic.dll"]
            or main_assets.get("NeteaseMusicNative.dll") == original_assets["NeteaseMusicNative.dll"]
        ):
            raise ValueError(
                "The main application payload does not match the rebuild based on the original x64 package"
            )
        if qualifiers(manifest) != qualifiers(source_main):
            raise ValueError("The main package's built-in resource qualifiers changed")
    verify(sdk, app_path)
    if bundle_version and version_tuple(bundle_version) <= version_tuple(source_id["Version"]):
        raise ValueError("The new outer bundle version must exceed the original outer bundle version")
    dist = dist.resolve()
    if not dist.is_relative_to(ROOT):
        raise ValueError("Output must remain inside the project rebuild directory")
    dist.mkdir(exist_ok=True, parents=True)
    build_root = (ROOT / "build").resolve()
    build_root.mkdir(exist_ok=True)
    output = dist / f"NeteaseMusic_{app_version}_x64.appxbundle"
    report = {
        "sourceBundleSha256": BUNDLE_SHA256,
        "originalBundleVersion": source_id["Version"],
        "familyName": main_id["Name"],
        "publisher": main_id["Publisher"],
        "applicationVersion": app_version,
        "architecture": "x64",
        "originalArchitectures": [row.get("Architecture") for row in original_apps],
        "applicationBytesSha256": sha(main_bytes),
        "resources": [],
    }
    with tempfile.TemporaryDirectory(prefix="x64-bundle-", dir=build_root) as stage:
        work = Path(stage).resolve()
        if work.parent != build_root or not work.is_relative_to(ROOT):
            raise ValueError("Unexpected staging path")
        packages = work / "packages"
        packages.mkdir()
        main_name = f"NeteaseMusic_{app_version}_x64.appx"
        (packages / main_name).write_bytes(main_bytes)
        expected = {main_name: sha(main_bytes)}
        resource_ids = {}
        for row in original_resources:
            name = row.get("FileName")
            data = resource_bytes[name]
            entry = resource_package(data, work / row.get("ResourceId"), packages / name, app_version, sdk)
            if entry["id"] != row.get("ResourceId"):
                raise ValueError(f"Original resource manifest mismatch in {name}")
            expected[name] = sha((packages / name).read_bytes())
            resource_ids[name] = entry["id"]
            entry.update(file=name, qualifiers=qualifiers(row), sourceSha256=sha(data), outputSha256=expected[name])
            report["resources"].append(entry)
        output_tmp = work / output.name
        args = ["bundle", "/d", packages, "/p", output_tmp, "/no"]
        if bundle_version:
            args.extend(["/bv", bundle_version])
        run(sdk / "makeappx.exe", *args)
        with ZipFile(output_tmp) as unsigned_bundle:
            for name, digest in expected.items():
                if sha(unsigned_bundle.read(name)) != digest:
                    raise ValueError(f"MakeAppx changed the signed input member: {name}")
        sign(sdk, output_tmp)
        released_thumbprint = signer_thumbprint(output_tmp)
        expected_thumbprint = hashlib.sha1((ROOT.parent / "repacked.cer").read_bytes()).hexdigest().upper()
        if released_thumbprint != expected_thumbprint or signer_thumbprint(app_path) != released_thumbprint:
            raise ValueError(
                "The main package, bundle, and supplied public certificate must have the same signing identity"
            )
        report.update(
            sourceSignerThumbprint=signer_thumbprint(source_path), releaseSignerThumbprint=released_thumbprint
        )
        with ZipFile(output_tmp) as result:
            manifest = ET.fromstring(result.read(BUNDLE_MANIFEST))
            new_id = manifest.find("{*}Identity").attrib
            version = new_id["Version"]
            if any(new_id[key] != source_id[key] for key in ["Name", "Publisher"]) or version_tuple(
                version
            ) <= version_tuple(source_id["Version"]):
                raise ValueError("Final bundle does not satisfy the original family and version update constraints")
            if bundle_version and version != bundle_version:
                raise ValueError("Unexpected outer bundle version")
            rows = manifest.findall("{*}Packages/{*}Package")
            if {r.get("FileName") for r in rows} != set(expected) or len(rows) != len(expected):
                raise ValueError("Final bundle package inventory mismatch")
            for row in rows:
                name = row.get("FileName")
                nested_bytes = result.read(name)
                if row.get("Version") != app_version or int(row.get("Size")) != len(nested_bytes):
                    raise ValueError(f"Final bundle member mismatch: {name}")
                # SignTool re-signs nested APPXs, regenerating the signature
                # and CodeIntegrity catalog. Compare every other archive entry.
                with ZipFile(io.BytesIO(nested_bytes)) as nested, ZipFile(packages / name) as packed:
                    if set(nested.namelist()) != set(packed.namelist()):
                        raise ValueError(f"Final nested package file set changed: {name}")
                    for path in set(packed.namelist()) - {"AppxSignature.p7x", "AppxMetadata/CodeIntegrity.cat"}:
                        if nested.read(path) != packed.read(path):
                            raise ValueError(f"Final nested package content changed: {name}/{path}")
                verify_target = work / "verify-member.appx"
                verify_target.write_bytes(nested_bytes)
                verify(sdk, verify_target)
                final_member_sha = sha(nested_bytes)
                if name == main_name:
                    if (
                        row.get("Type") != "application"
                        or row.get("Architecture") != "x64"
                        or qualifiers(row) != qualifiers(source_main)
                    ):
                        raise ValueError("Unexpected main application in final bundle")
                    report["bundledApplicationSha256"] = final_member_sha
                else:
                    original_row = next(r for r in original_resources if r.get("FileName") == name)
                    if (
                        row.get("Type") != "resource"
                        or row.get("ResourceId") != resource_ids[name]
                        or qualifiers(row) != qualifiers(original_row)
                    ):
                        raise ValueError(f"Final resource type or qualifier mismatch: {name}")
                    next(r for r in report["resources"] if r["file"] == name)["bundledSha256"] = final_member_sha
        report.update(bundleVersion=version, bundleSha256=sha(output_tmp.read_bytes()), signatureVerified=True)
        os.replace(output_tmp, output)
    report_file = output.with_suffix(".bundle-report.json")
    report_file.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {output} (outer version {version}, {len(original_resources)} resource packages)")
    print(f"SHA-256 {report['bundleSha256']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("appx", type=Path, help="Original-identity x64 app produced by build.py")
    parser.add_argument("--source-bundle", default=SOURCE, type=Path)
    parser.add_argument("--sdk", default=SDK, type=Path)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    parser.add_argument("--bundle-version", help="Optional explicit outer version, higher than the original bundle")
    args = parser.parse_args()
    build(args.appx, args.source_bundle, args.sdk, args.output_dir, args.bundle_version)
