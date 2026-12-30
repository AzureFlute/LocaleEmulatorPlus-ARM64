#!/usr/bin/env python3
"""Build a lightweight ARM64 context-menu overlay patch for julixian/LocaleEmulatorPlus.

Outputs a zip containing only the 3 files needed to replace the x64 shell extension
in any official LocaleEmulatorPlus portable release (Win32 or Fluent):
  - LEPShellExt.dll   (native ARM64 COM IExplorerCommand server)
  - LEPShellExt.msix  (ARM64 Win11 sparse package, signed)
  - LEPShellExt.cer   (public certificate matching the MSIX signature)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import zipfile


kTargetTriple = "aarch64-windows-msvc"
kDefaultPublisher = "CN=LocaleEmulatorPlus"
kImageFileMachineArm64 = 0xAA64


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
        help="Output directory for staged patch files and zip archive",
    )
    parser.add_argument(
        "--tag",
        required=True,
        help="Upstream release tag (e.g. v3.0.3)",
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


def verify_arm64_dll(dll_path: Path) -> None:
    machine = read_pe_machine(dll_path)
    print(f"[verify] {dll_path.name} PE machine = 0x{machine:04X}", flush=True)
    if machine != kImageFileMachineArm64:
        raise RuntimeError(
            f"Expected ARM64 PE (0x{kImageFileMachineArm64:04X}), "
            f"but got 0x{machine:04X} for {dll_path}"
        )


def patch_mcpp_toml_for_arm64(upstream_dir: Path) -> None:
    """Ensure mcpp.toml does not pin an unavailable MSVC sysroot for ARM64."""
    toml_path = upstream_dir / "mcpp.toml"
    text = toml_path.read_text(encoding="utf-8")
    if f"[workspace.target.{kTargetTriple}]" not in text:
        print(f"[patch] Leaving {kTargetTriple} target to auto-detect host MSVC ARM64 sysroot", flush=True)


def patch_shell_ext_for_package_breakaway(upstream_dir: Path) -> None:
    """Patch LEPShellExt to launch LEP.exe via unpackaged Desktop Explorer.

    When invoked from the Win11 sparse-package context menu (dllhost.exe),
    CreateProcessW on LEP.exe / LEPHelper_x86.exe inside ExternalLocation causes
    them to inherit the MSIX sparse package identity. On Windows on ARM, Windows
    ignores Win32 AppCompatFlags\\Layers emulation settings (such as "Disable
    hybrid execution mode" / CHPE) for packaged processes, causing
    LEPHelper_x86.exe and the unpackaged target x86 process to load different
    ntdll.dll images (SyChpe32 vs SysWOW64) and fail with STATUS_PARTIAL_COPY
    (0x8000000D). Delegating launch to unpackaged explorer.exe via
    IShellDispatch2::ShellExecute ensures LEP.exe runs completely unpackaged.
    """
    shell_toml_path = upstream_dir / "LEPShellExt" / "mcpp.toml"
    shell_toml = shell_toml_path.read_text(encoding="utf-8")
    if '"-loleaut32"' not in shell_toml:
        anchor = '  "-lole32",'
        if anchor not in shell_toml:
            raise RuntimeError(f"Expected ldflags anchor not found in {shell_toml_path}")
        shell_toml = shell_toml.replace(anchor, f'{anchor}\n  "-loleaut32",', 1)
        shell_toml_path.write_text(shell_toml, encoding="utf-8")
        print(f"[patch] Linked oleaut32 in {shell_toml_path.name}", flush=True)

    cpp_path = upstream_dir / "LEPShellExt" / "ExplorerCommand.cpp"
    cpp = cpp_path.read_text(encoding="utf-8")
    if "launchViaDesktopExplorer" in cpp:
        print(f"[patch] {cpp_path.name} already contains package-breakaway patch", flush=True)
        return

    include_anchor = "#include <shellapi.h>"
    include_insert = (
        "#include <shellapi.h>\n"
        '#pragma push_macro("ShellExecute")\n'
        "#undef ShellExecute\n"
        "#include <ShlObj.h>\n"
        "#include <ExDisp.h>\n"
        "#include <ShlDisp.h>\n"
        "#include <OleAuto.h>\n"
        '#pragma pop_macro("ShellExecute")'
    )
    if include_anchor not in cpp:
        raise RuntimeError(f"Expected include anchor not found in {cpp_path}")
    cpp = cpp.replace(include_anchor, include_insert, 1)

    helper_anchor = "    void launchLepExe("
    helper_code = """    bool isRunningInPackage()
    {
        using GetCurrentPackageFamilyNameFn = LONG(WINAPI*)(UINT32*, PWSTR);
        const HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
        if (!hKernel32) {
            return false;
        }
        const auto fn = reinterpret_cast<GetCurrentPackageFamilyNameFn>(
            GetProcAddress(hKernel32, "GetCurrentPackageFamilyName"));
        if (!fn) {
            return false;
        }
        UINT32 length = 0;
        const LONG rc = fn(&length, nullptr);
        return rc == ERROR_INSUFFICIENT_BUFFER && length > 1;
    }

    bool launchViaDesktopExplorer(
        const std::wstring& exePath,
        const std::wstring& arguments,
        const std::wstring& workDir)
    {
        IShellWindows* pShellWindows = nullptr;
        HRESULT hr = CoCreateInstance(
            CLSID_ShellWindows,
            nullptr,
            CLSCTX_LOCAL_SERVER,
            IID_PPV_ARGS(&pShellWindows));
        if (FAILED(hr) || !pShellWindows) {
            return false;
        }

        VARIANT vEmpty{};
        VariantInit(&vEmpty);
        VARIANT vLoc{};
        VariantInit(&vLoc);
        vLoc.vt = VT_I4;
        vLoc.lVal = CSIDL_DESKTOP;

        long hwnd = 0;
        IDispatch* pDisp = nullptr;
        hr = pShellWindows->FindWindowSW(
            &vLoc,
            &vEmpty,
            SWC_DESKTOP,
            &hwnd,
            SWFO_NEEDDISPATCH,
            &pDisp);
        pShellWindows->Release();
        if (FAILED(hr) || !pDisp) {
            return false;
        }

        IServiceProvider* pServiceProvider = nullptr;
        hr = pDisp->QueryInterface(IID_PPV_ARGS(&pServiceProvider));
        pDisp->Release();
        if (FAILED(hr) || !pServiceProvider) {
            return false;
        }

        IShellBrowser* pShellBrowser = nullptr;
        hr = pServiceProvider->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&pShellBrowser));
        pServiceProvider->Release();
        if (FAILED(hr) || !pShellBrowser) {
            return false;
        }

        IShellView* pShellView = nullptr;
        hr = pShellBrowser->QueryActiveShellView(&pShellView);
        pShellBrowser->Release();
        if (FAILED(hr) || !pShellView) {
            return false;
        }

        IDispatch* pBgDisp = nullptr;
        hr = pShellView->GetItemObject(SVGIO_BACKGROUND, IID_PPV_ARGS(&pBgDisp));
        pShellView->Release();
        if (FAILED(hr) || !pBgDisp) {
            return false;
        }

        IShellFolderViewDual* pFolderView = nullptr;
        hr = pBgDisp->QueryInterface(IID_PPV_ARGS(&pFolderView));
        pBgDisp->Release();
        if (FAILED(hr) || !pFolderView) {
            return false;
        }

        IDispatch* pAppDisp = nullptr;
        hr = pFolderView->get_Application(&pAppDisp);
        pFolderView->Release();
        if (FAILED(hr) || !pAppDisp) {
            return false;
        }

        IShellDispatch2* pShellDispatch = nullptr;
        hr = pAppDisp->QueryInterface(IID_PPV_ARGS(&pShellDispatch));
        pAppDisp->Release();
        if (FAILED(hr) || !pShellDispatch) {
            return false;
        }

        BSTR bFile = SysAllocString(exePath.c_str());
        if (!bFile) {
            pShellDispatch->Release();
            return false;
        }

        VARIANT vArgs{};
        VariantInit(&vArgs);
        if (!arguments.empty()) {
            vArgs.vt = VT_BSTR;
            vArgs.bstrVal = SysAllocString(arguments.c_str());
        }

        VARIANT vDir{};
        VariantInit(&vDir);
        if (!workDir.empty()) {
            vDir.vt = VT_BSTR;
            vDir.bstrVal = SysAllocString(workDir.c_str());
        }

        VARIANT vVerb{};
        VariantInit(&vVerb);
        vVerb.vt = VT_BSTR;
        vVerb.bstrVal = SysAllocString(L"open");

        VARIANT vShow{};
        VariantInit(&vShow);
        vShow.vt = VT_I4;
        vShow.lVal = SW_SHOWNORMAL;

        AllowSetForegroundWindow(ASFW_ANY);
#pragma push_macro("ShellExecute")
#undef ShellExecute
        hr = pShellDispatch->ShellExecute(bFile, vArgs, vDir, vVerb, vShow);
#pragma pop_macro("ShellExecute")

        SysFreeString(bFile);
        VariantClear(&vArgs);
        VariantClear(&vDir);
        VariantClear(&vVerb);
        VariantClear(&vShow);
        pShellDispatch->Release();

        return SUCCEEDED(hr);
    }

    void launchLepExe("""
    if helper_anchor not in cpp:
        raise RuntimeError(f"Expected launchLepExe anchor not found in {cpp_path}")
    cpp = cpp.replace(helper_anchor, helper_code, 1)

    launch_anchor = "        std::wstring cmdLine = quoteCommandLineArg(targetExe.wstring());"
    launch_insert = (
        "        if (isRunningInPackage() && launchViaDesktopExplorer(targetExe.wstring(), arguments, appDir.wstring())) {\n"
        "            return;\n"
        "        }\n\n"
        "        std::wstring cmdLine = quoteCommandLineArg(targetExe.wstring());"
    )
    if launch_anchor not in cpp:
        raise RuntimeError(f"Expected cmdLine anchor not found in {cpp_path}")
    cpp = cpp.replace(launch_anchor, launch_insert, 1)

    cpp_path.write_text(cpp, encoding="utf-8")
    print(f"[patch] Patched {cpp_path.name} with Desktop Explorer package-breakaway launch", flush=True)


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
    match = re.search(r'Publisher\s*=\s*"([^"]+)"', manifest_text)
    return match.group(1) if match else kDefaultPublisher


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


def build_arm64_sparse_package(
    upstream_dir: Path,
    work_dir: Path,
    patch_dir: Path,
    pfx_base64: str,
    pfx_password: str,
) -> None:
    makepri = find_sdk_tool("makepri.exe")
    makeappx = find_sdk_tool("makeappx.exe")
    signtool = find_sdk_tool("signtool.exe")

    manifest_src = upstream_dir / "packaging" / "AppxManifest.sparse.xml"
    manifest_text = manifest_src.read_text(encoding="utf-8")
    arm64_manifest, replaced = re.subn(
        r'ProcessorArchitecture\s*=\s*"x64"',
        'ProcessorArchitecture="arm64"',
        manifest_text,
        count=1,
    )
    if replaced != 1:
        raise RuntimeError(
            f'Failed to rewrite ProcessorArchitecture="x64" -> "arm64" in {manifest_src}'
        )

    publisher = extract_manifest_publisher(arm64_manifest)

    stage_dir = work_dir / "sparse-stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    (stage_dir / "Assets").mkdir(parents=True, exist_ok=True)
    (stage_dir / "AppxManifest.xml").write_text(arm64_manifest, encoding="utf-8")

    assets_dir = upstream_dir / "packaging" / "Assets"
    for png in assets_dir.glob("*.png"):
        shutil.copy2(png, stage_dir / "Assets" / png.name)

    pri_config = work_dir / "sparse-priconfig.xml"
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

    pfx_path, cer_src, password = prepare_signing_cert(
        work_dir / "signing", publisher, pfx_base64, pfx_password
    )
    sign_cmd = [str(signtool), "sign", "/fd", "SHA256", "/f", str(pfx_path)]
    if password:
        sign_cmd += ["/p", password]
    sign_cmd.append(str(msix_out))
    run_cmd(sign_cmd, work_dir)
    shutil.copy2(cer_src, cer_out)

    # Verify the generated MSIX contains ProcessorArchitecture="arm64"
    with zipfile.ZipFile(msix_out, "r") as zf:
        packed_manifest = zf.read("AppxManifest.xml").decode("utf-8")
        if 'ProcessorArchitecture="arm64"' not in packed_manifest:
            raise RuntimeError("Packed MSIX AppxManifest.xml does not contain arm64 architecture")
    print(f"[verify] {msix_out.name} verified as arm64 sparse package", flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def pack_patch_zip(patch_dir: Path, out_dir: Path, tag: str) -> tuple[Path, Path]:
    safe_tag = tag.strip()
    zip_path = out_dir / f"LEPShellExt-arm64-patch-{safe_tag}.zip"
    files = ["LEPShellExt.dll", "LEPShellExt.msix", "LEPShellExt.cer"]
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in files:
            src = patch_dir / name
            if not src.is_file():
                raise FileNotFoundError(f"Missing patch file: {src}")
            zf.write(src, name)

    checksums_path = out_dir / "SHA256SUMS.txt"
    lines = [f"{sha256_file(zip_path)}  {zip_path.name}"]
    for name in files:
        p = patch_dir / name
        lines.append(f"{sha256_file(p)}  {name}")
    checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return zip_path, checksums_path


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if os.name != "nt":
        print("This build script must run on Windows.", file=sys.stderr)
        return 1

    upstream_dir = args.upstream_dir.resolve()
    out_dir = args.out_dir.resolve()
    work_dir = out_dir / "_work"
    patch_dir = out_dir / "patch"

    if out_dir.exists():
        shutil.rmtree(out_dir)
    patch_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    patch_mcpp_toml_for_arm64(upstream_dir)
    patch_shell_ext_for_package_breakaway(upstream_dir)

    print(f"=== Building lep-shell-ext for {kTargetTriple} ({args.profile}) ===", flush=True)
    run_cmd(
        [
            "mcpp",
            "build",
            "-p",
            "lep-shell-ext",
            "--target",
            kTargetTriple,
            "--profile",
            args.profile,
            "--static",
        ],
        upstream_dir,
    )

    built_dll = find_built_dll(upstream_dir)
    dst_dll = patch_dir / "LEPShellExt.dll"
    shutil.copy2(built_dll, dst_dll)
    verify_arm64_dll(dst_dll)

    build_arm64_sparse_package(
        upstream_dir=upstream_dir,
        work_dir=work_dir,
        patch_dir=patch_dir,
        pfx_base64=args.pfx_base64,
        pfx_password=args.pfx_password,
    )

    zip_path, checksums_path = pack_patch_zip(patch_dir, out_dir, args.tag)
    print(f"\n=== Patch build succeeded ===", flush=True)
    print(f"  Archive:   {zip_path} ({zip_path.stat().st_size} bytes)", flush=True)
    print(f"  Checksums: {checksums_path}", flush=True)
    print(checksums_path.read_text(encoding="utf-8"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
