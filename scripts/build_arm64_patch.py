#!/usr/bin/env python3
"""Build lightweight ARM64 context-menu overlay patches for julixian/LocaleEmulatorPlus.

Applies minimal git patches + standalone C++ compatibility headers from patches/,
rewrites packaging/AppxManifest.sparse.xml via XML DOM, and outputs two zip archives
per release:
  1. LEPShellExt-arm64-patch-<tag>.zip (standard):
       - LEPShellExt.dll   (native ARM64 COM server + Desktop Explorer breakaway)
       - LEPShellExt.msix  (ARM64 Win11 sparse package, signed)
       - LEPShellExt.cer   (public certificate matching the MSIX signature)
  2. LEPShellExt-arm64-patch-<tag>-autochpe.zip (auto-CHPE):
       - Same as standard, plus automatic HKCU ARM64CHPEDISABLED setup for 32-bit
         x86 targets & LEPHelper_x86.exe, and RegistryWriteVirtualization=disabled.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
import tomllib
import xml.etree.ElementTree as ET
import zipfile


kRepoRoot = Path(__file__).resolve().parent.parent
kPatchesDir = kRepoRoot / "patches"
kTargetTriple = "aarch64-windows-msvc"
kDefaultPublisher = "CN=LocaleEmulatorPlus"
kImageFileMachineArm64 = 0xAA64
kAutoChpeMarkerUtf16 = "ARM64CHPEDISABLED".encode("utf-16-le")

kAppxNs = "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
kUap10Ns = "http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
kDesktop6Ns = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/6"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--upstream-dir",
        type=Path,
        required=True,
        help="Path to checked-out julixian/LocaleEmulatorPlus source tree",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for staged patch files and zip archives",
    )
    parser.add_argument(
        "--tag",
        required=True,
        help="Release tag used in output zip filenames (e.g. v3.0.3)",
    )
    parser.add_argument(
        "--profile",
        choices=("release", "fast-release"),
        default="release",
    )
    parser.add_argument(
        "--pfx-base64",
        default=os.environ.get("SIGNING_PFX_BASE64", ""),
        help="Optional base64-encoded .pfx certificate for persistent signing",
    )
    parser.add_argument(
        "--pfx-password",
        default=os.environ.get("SIGNING_PFX_PASSWORD", ""),
        help="Password for --pfx-base64",
    )
    return parser.parse_args(argv)


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> None:
    print(f"> {subprocess.list2cmdline(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, check=True, env=env)


def find_sdk_tool(tool_name: str) -> Path:
    sdk_bin = Path(r"C:\Program Files (x86)\Windows Kits\10\bin")
    if sdk_bin.is_dir():
        versions = sorted(
            (p for p in sdk_bin.iterdir() if p.is_dir() and p.name.startswith("10.")),
            key=lambda p: tuple(int(x) for x in p.name.split(".") if x.isdigit()),
            reverse=True,
        )
        for ver_dir in versions:
            for arch in ("x64", "arm64", "x86"):
                candidate = ver_dir / arch / tool_name
                if candidate.is_file():
                    return candidate
    found = shutil.which(tool_name)
    if found:
        return Path(found)
    raise FileNotFoundError(f"Windows SDK tool not found: {tool_name}")


def read_pe_machine(pe_path: Path) -> int:
    data = pe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file (missing MZ header): {pe_path}")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 6 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"Not a valid PE file (missing PE signature): {pe_path}")
    return struct.unpack_from("<H", data, pe_offset + 4)[0]


def verify_arm64_dll(dll_path: Path, expect_auto_chpe: bool) -> None:
    machine = read_pe_machine(dll_path)
    has_marker = kAutoChpeMarkerUtf16 in dll_path.read_bytes()
    print(
        f"[verify] {dll_path.parent.name}/{dll_path.name} "
        f"PE machine = 0x{machine:04X}, auto_chpe = {has_marker}",
        flush=True,
    )
    if machine != kImageFileMachineArm64:
        raise RuntimeError(
            f"Expected ARM64 PE (0x{kImageFileMachineArm64:04X}), "
            f"but got 0x{machine:04X} for {dll_path}"
        )
    if has_marker != expect_auto_chpe:
        raise RuntimeError(
            f"Expected auto_chpe={expect_auto_chpe} for {dll_path}, "
            f"but ARM64CHPEDISABLED marker present={has_marker}"
        )


def patch_mcpp_toml_for_arm64(upstream_dir: Path) -> None:
    """Log ARM64 sysroot auto-detection and link oleaut32 in LEPShellExt/mcpp.toml."""
    root_toml = upstream_dir / "mcpp.toml"
    if f"[workspace.target.{kTargetTriple}]" not in root_toml.read_text(encoding="utf-8"):
        print(
            f"[patch] Leaving {kTargetTriple} target to auto-detect host MSVC ARM64 sysroot",
            flush=True,
        )

    shell_toml_path = upstream_dir / "LEPShellExt" / "mcpp.toml"
    shell_toml = shell_toml_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(shell_toml)
    ldflags = parsed.get("target", {}).get("windows", {}).get("build", {}).get("ldflags", [])
    if "-loleaut32" in ldflags:
        print(f"[patch] {shell_toml_path.name} already links oleaut32", flush=True)
        return

    match = re.search(
        r"(?ms)(\[target\.windows\.build\][^\[]*?ldflags\s*=\s*\[)(.*?)(\])",
        shell_toml,
    )
    if not match:
        raise RuntimeError(f"Could not find [target.windows.build] ldflags in {shell_toml_path}")

    body = match.group(2)
    sep = "" if body.endswith("\n") else "\n"
    updated = (
        shell_toml[: match.start(2)]
        + body
        + sep
        + '  "-loleaut32",\n'
        + shell_toml[match.start(3) :]
    )
    re_parsed = tomllib.loads(updated)
    new_ldflags = re_parsed.get("target", {}).get("windows", {}).get("build", {}).get("ldflags", [])
    if "-loleaut32" not in new_ldflags:
        raise RuntimeError(f"Failed to verify -loleaut32 in updated {shell_toml_path}")
    shell_toml_path.write_text(updated, encoding="utf-8")
    print(f"[patch] Linked oleaut32 in {shell_toml_path.name}", flush=True)


def apply_shell_ext_patch(upstream_dir: Path, patches_dir: Path = kPatchesDir) -> None:
    """Copy standalone ARM64 headers into LEPShellExt/ and apply minimal git patch."""
    shell_dir = upstream_dir / "LEPShellExt"
    for filename in ("Arm64CompatIncludes.hpp", "Arm64Compat.inl"):
        src = patches_dir / filename
        if not src.is_file():
            raise FileNotFoundError(f"Missing standalone patch header: {src}")
        shutil.copy2(src, shell_dir / filename)
        print(f"[patch] Staged {filename} -> LEPShellExt/{filename}", flush=True)

    patch_file = patches_dir / "0001-arm64-shellext-hooks.patch"
    if not patch_file.is_file():
        raise FileNotFoundError(f"Missing git patch file: {patch_file}")

    # Skip cleanly if already applied (e.g. re-running on an already-patched checkout)
    rev_check = subprocess.run(
        ["git", "apply", "--reverse", "--check", "--ignore-whitespace", str(patch_file)],
        cwd=upstream_dir,
        capture_output=True,
        text=True,
    )
    if rev_check.returncode == 0:
        print(f"[patch] {patch_file.name} already applied", flush=True)
        return

    fwd_check = subprocess.run(
        ["git", "apply", "--check", "--ignore-whitespace", str(patch_file)],
        cwd=upstream_dir,
        capture_output=True,
        text=True,
    )
    if fwd_check.returncode != 0:
        raise RuntimeError(
            f"Patch {patch_file.name} failed to apply cleanly against upstream "
            f"LEPShellExt/ExplorerCommand.cpp (upstream may have refactored it).\n"
            f"git apply stderr:\n{fwd_check.stderr.strip()}"
        )

    run_cmd(["git", "apply", "--ignore-whitespace", str(patch_file)], upstream_dir)
    print(f"[patch] Applied {patch_file.name}", flush=True)


def write_auto_chpe_config(upstream_dir: Path, enabled: bool) -> None:
    """Write Arm64PatchConfig.hpp toggle and touch ExplorerCommand.cpp to force rebuild."""
    shell_dir = upstream_dir / "LEPShellExt"
    config_path = shell_dir / "Arm64PatchConfig.hpp"
    flag_val = 1 if enabled else 0
    config_path.write_text(
        f"#pragma once\n#define LEP_ARM64_AUTO_CHPE {flag_val}\n",
        encoding="utf-8",
    )
    cpp_path = shell_dir / "ExplorerCommand.cpp"
    now = max(time.time(), cpp_path.stat().st_mtime + 2.0)
    os.utime(cpp_path, (now, now))
    print(f"[patch] Set LEP_ARM64_AUTO_CHPE={flag_val} in {config_path.name}", flush=True)


def find_built_dll(upstream_dir: Path) -> Path:
    target_dir = upstream_dir / "target" / kTargetTriple
    candidates = sorted(
        target_dir.rglob("LEPShellExt.dll"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise FileNotFoundError(f"LEPShellExt.dll not found under {target_dir}")
    return candidates[0]


def extract_manifest_publisher(manifest_text: str) -> str:
    root = ET.fromstring(manifest_text)
    identity = root.find(f"{{{kAppxNs}}}Identity")
    if identity is not None and identity.get("Publisher"):
        return identity.attrib["Publisher"]
    return kDefaultPublisher


def prepare_signing_cert(
    signing_dir: Path,
    publisher: str,
    pfx_base64: str,
    pfx_password: str,
) -> tuple[Path, Path, str]:
    signing_dir.mkdir(parents=True, exist_ok=True)
    pfx_path = signing_dir / "LEPShellExt.pfx"
    cer_path = signing_dir / "LEPShellExt.cer"
    ps_env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}

    if pfx_base64.strip():
        print("[cert] Decoding persistent PFX from SIGNING_PFX_BASE64", flush=True)
        pfx_path.write_bytes(base64.b64decode(pfx_base64.strip()))
        ps_export = (
            "$ErrorActionPreference='Stop'; "
            f"$pwd = ConvertTo-SecureString -String '{pfx_password}' -Force -AsPlainText; "
            f"$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{pfx_path}', $pwd); "
            f"[System.IO.File]::WriteAllBytes('{cer_path}', $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)); "
            "Write-Host ('[cert] Subject: ' + $cert.Subject + ' Thumbprint: ' + $cert.Thumbprint)"
        )
        run_cmd(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_export],
            signing_dir,
            env=ps_env,
        )
        return pfx_path, cer_path, pfx_password

    print(f"[cert] Generating self-signed certificate for {publisher}", flush=True)
    password = "lep-arm64-patch-cert-password"
    ps_gen = (
        "$ErrorActionPreference='Stop'; "
        f"$cert = New-SelfSignedCertificate -Type Custom -Subject '{publisher}' "
        "-KeyUsage DigitalSignature -FriendlyName 'Locale Emulator Plus Shell Extension (ARM64)' "
        "-CertStoreLocation 'Cert:\\CurrentUser\\My' "
        "-TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}'); "
        f"$pwd = ConvertTo-SecureString -String '{password}' -Force -AsPlainText; "
        f"Export-PfxCertificate -Cert $cert -FilePath '{pfx_path}' -Password $pwd | Out-Null; "
        f"Export-Certificate -Cert $cert -FilePath '{cer_path}' | Out-Null; "
        "Remove-Item -Path $cert.PSPath -Force; "
        "Write-Host ('[cert] Generated Thumbprint: ' + $cert.Thumbprint)"
    )
    run_cmd(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_gen],
        signing_dir,
        env=ps_env,
    )
    return pfx_path, cer_path, password


def patch_sparse_manifest_for_arm64(
    manifest_text: str,
    manifest_src: Path,
    disable_reg_virtualization: bool,
) -> str:
    """Rewrite sparse AppxManifest via XML DOM to ARM64 and optionally disable HKCU virtualization."""
    for _event, (prefix, uri) in ET.iterparse(io.StringIO(manifest_text), events=("start-ns",)):
        ET.register_namespace(prefix, uri)
    if disable_reg_virtualization:
        ET.register_namespace("desktop6", kDesktop6Ns)

    root = ET.fromstring(manifest_text)
    identity = root.find(f"{{{kAppxNs}}}Identity")
    if identity is None:
        raise RuntimeError(f"Missing <Identity> element in {manifest_src}")
    identity.set("ProcessorArchitecture", "arm64")

    if disable_reg_virtualization:
        ign = root.get("IgnorableNamespaces", "")
        ign_tokens = ign.split()
        if "desktop6" not in ign_tokens:
            ign_tokens.append("desktop6")
            root.set("IgnorableNamespaces", " ".join(ign_tokens))

        props = root.find(f"{{{kAppxNs}}}Properties")
        if props is None:
            raise RuntimeError(f"Missing <Properties> element in {manifest_src}")

        reg_virt_tag = f"{{{kDesktop6Ns}}}RegistryWriteVirtualization"
        existing_elem = props.find(reg_virt_tag)
        if existing_elem is not None:
            existing_elem.text = "disabled"
        else:
            reg_virt_elem = ET.Element(reg_virt_tag)
            reg_virt_elem.text = "disabled"
            # Must precede uap10:AllowExternalContent per Windows 10/11 AppxManifest XSD sequence.
            allow_ext_tag = f"{{{kUap10Ns}}}AllowExternalContent"
            insert_idx = next(
                (idx for idx, child in enumerate(props) if child.tag == allow_ext_tag),
                len(props),
            )
            props.insert(insert_idx, reg_virt_elem)

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8") + "\n"


def build_arm64_sparse_package(
    upstream_dir: Path,
    work_dir: Path,
    patch_dir: Path,
    variant: str,
    disable_reg_virtualization: bool,
    cert_bundle: tuple[Path, Path, str],
) -> None:
    makepri = find_sdk_tool("makepri.exe")
    makeappx = find_sdk_tool("makeappx.exe")
    signtool = find_sdk_tool("signtool.exe")

    manifest_src = upstream_dir / "packaging" / "AppxManifest.sparse.xml"
    manifest_text = manifest_src.read_text(encoding="utf-8")
    arm64_manifest = patch_sparse_manifest_for_arm64(
        manifest_text,
        manifest_src,
        disable_reg_virtualization=disable_reg_virtualization,
    )

    stage_dir = work_dir / f"sparse-stage-{variant}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    (stage_dir / "Assets").mkdir(parents=True, exist_ok=True)
    (stage_dir / "AppxManifest.xml").write_text(arm64_manifest, encoding="utf-8")

    assets_dir = upstream_dir / "packaging" / "Assets"
    for png in assets_dir.glob("*.png"):
        shutil.copy2(png, stage_dir / "Assets" / png.name)

    pri_config = work_dir / f"sparse-priconfig-{variant}.xml"
    msix_out = patch_dir / "LEPShellExt.msix"
    cer_out = patch_dir / "LEPShellExt.cer"

    run_cmd([str(makepri), "createconfig", "/cf", str(pri_config), "/dq", "en-US", "/o"], work_dir)
    run_cmd(
        [
            str(makepri),
            "new",
            "/pr",
            str(stage_dir),
            "/cf",
            str(pri_config),
            "/mn",
            str(stage_dir / "AppxManifest.xml"),
            "/of",
            str(stage_dir / "resources.pri"),
            "/o",
        ],
        work_dir,
    )
    run_cmd([str(makeappx), "pack", "/d", str(stage_dir), "/p", str(msix_out), "/nv", "/o"], work_dir)

    pfx_path, cer_src, password = cert_bundle
    sign_cmd = [str(signtool), "sign", "/fd", "SHA256", "/f", str(pfx_path)]
    if password:
        sign_cmd += ["/p", password]
    sign_cmd.append(str(msix_out))
    run_cmd(sign_cmd, work_dir)
    shutil.copy2(cer_src, cer_out)

    # Verify the generated MSIX matches expected architecture and virtualization setting
    with zipfile.ZipFile(msix_out, "r") as zf:
        packed_manifest = zf.read("AppxManifest.xml").decode("utf-8")
        packed_root = ET.fromstring(packed_manifest)
        packed_id = packed_root.find(f"{{{kAppxNs}}}Identity")
        if packed_id is None or packed_id.get("ProcessorArchitecture") != "arm64":
            raise RuntimeError(
                f"Packed MSIX ({variant}) AppxManifest.xml does not have ProcessorArchitecture='arm64'"
            )
        reg_virt_elem = packed_root.find(
            f"{{{kAppxNs}}}Properties/{{{kDesktop6Ns}}}RegistryWriteVirtualization"
        )
        if disable_reg_virtualization and (reg_virt_elem is None or reg_virt_elem.text != "disabled"):
            raise RuntimeError(
                f"Packed MSIX ({variant}) AppxManifest.xml does not disable RegistryWriteVirtualization"
            )
        if not disable_reg_virtualization and reg_virt_elem is not None:
            raise RuntimeError(
                f"Packed MSIX ({variant}) AppxManifest.xml unexpectedly contains RegistryWriteVirtualization"
            )
    print(
        f"[verify] {variant}/{msix_out.name} verified as arm64 sparse package "
        f"(disable_reg_virtualization={disable_reg_virtualization})",
        flush=True,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_mcpp_build(upstream_dir: Path, profile: str) -> None:
    run_cmd(
        [
            "mcpp",
            "build",
            "-p",
            "lep-shell-ext",
            "--target",
            kTargetTriple,
            "--profile",
            profile,
            "--static",
        ],
        upstream_dir,
    )


def pack_patch_zip(patch_dir: Path, zip_path: Path) -> Path:
    files = ["LEPShellExt.dll", "LEPShellExt.msix", "LEPShellExt.cer"]
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in files:
            src = patch_dir / name
            if not src.is_file():
                raise FileNotFoundError(f"Missing patch file: {src}")
            zf.write(src, name)
    return zip_path


def write_checksums(out_dir: Path, variants: list[tuple[str, Path, Path]]) -> Path:
    files = ["LEPShellExt.dll", "LEPShellExt.msix", "LEPShellExt.cer"]
    checksums_path = out_dir / "SHA256SUMS.txt"
    lines: list[str] = []
    for _variant, _patch_dir, zip_path in variants:
        lines.append(f"{sha256_file(zip_path)}  {zip_path.name}")
    for variant, patch_dir, _zip_path in variants:
        for name in files:
            p = patch_dir / name
            lines.append(f"{sha256_file(p)}  {variant}/{name}")
    checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return checksums_path


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if os.name != "nt":
        print("This build script must run on Windows.", file=sys.stderr)
        return 1

    upstream_dir = args.upstream_dir.resolve()
    out_dir = args.out_dir.resolve()
    work_dir = out_dir / "_work"
    standard_dir = out_dir / "standard"
    autochpe_dir = out_dir / "autochpe"
    safe_tag = args.tag.strip()

    if out_dir.exists():
        shutil.rmtree(out_dir)
    standard_dir.mkdir(parents=True, exist_ok=True)
    autochpe_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    manifest_src = upstream_dir / "packaging" / "AppxManifest.sparse.xml"
    publisher = extract_manifest_publisher(manifest_src.read_text(encoding="utf-8"))
    cert_bundle = prepare_signing_cert(
        work_dir / "signing", publisher, args.pfx_base64, args.pfx_password
    )

    patch_mcpp_toml_for_arm64(upstream_dir)
    apply_shell_ext_patch(upstream_dir)

    # Variant 1: Standard (ARM64 native ShellExt + Desktop Explorer breakaway, no auto-CHPE)
    print(f"\n=== [1/2] Building standard lep-shell-ext for {kTargetTriple} ({args.profile}) ===", flush=True)
    write_auto_chpe_config(upstream_dir, enabled=False)
    run_mcpp_build(upstream_dir, args.profile)

    standard_dll = standard_dir / "LEPShellExt.dll"
    shutil.copy2(find_built_dll(upstream_dir), standard_dll)
    verify_arm64_dll(standard_dll, expect_auto_chpe=False)

    build_arm64_sparse_package(
        upstream_dir=upstream_dir,
        work_dir=work_dir,
        patch_dir=standard_dir,
        variant="standard",
        disable_reg_virtualization=False,
        cert_bundle=cert_bundle,
    )
    standard_zip = pack_patch_zip(
        standard_dir, out_dir / f"LEPShellExt-arm64-patch-{safe_tag}.zip"
    )

    # Variant 2: Auto-CHPE (Standard + automatic HKCU ARM64CHPEDISABLED for x86 targets)
    print(f"\n=== [2/2] Building auto-CHPE lep-shell-ext for {kTargetTriple} ({args.profile}) ===", flush=True)
    write_auto_chpe_config(upstream_dir, enabled=True)
    run_mcpp_build(upstream_dir, args.profile)

    autochpe_dll = autochpe_dir / "LEPShellExt.dll"
    shutil.copy2(find_built_dll(upstream_dir), autochpe_dll)
    verify_arm64_dll(autochpe_dll, expect_auto_chpe=True)

    build_arm64_sparse_package(
        upstream_dir=upstream_dir,
        work_dir=work_dir,
        patch_dir=autochpe_dir,
        variant="autochpe",
        disable_reg_virtualization=True,
        cert_bundle=cert_bundle,
    )
    autochpe_zip = pack_patch_zip(
        autochpe_dir, out_dir / f"LEPShellExt-arm64-patch-{safe_tag}-autochpe.zip"
    )

    checksums_path = write_checksums(
        out_dir,
        [
            ("standard", standard_dir, standard_zip),
            ("autochpe", autochpe_dir, autochpe_zip),
        ],
    )
    print("\n=== Patch build succeeded ===", flush=True)
    print(f"  Standard archive:  {standard_zip} ({standard_zip.stat().st_size} bytes)", flush=True)
    print(f"  Auto-CHPE archive: {autochpe_zip} ({autochpe_zip.stat().st_size} bytes)", flush=True)
    print(f"  Checksums:         {checksums_path}", flush=True)
    print(checksums_path.read_text(encoding="utf-8"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
