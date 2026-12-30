#!/usr/bin/env python3
"""Build lightweight ARM64 context-menu overlay patches for julixian/LocaleEmulatorPlus.

Outputs two zip archives per release, each containing the 3 files needed to replace
the x64 shell extension in any official LocaleEmulatorPlus portable release:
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
kAutoChpeMarkerUtf16 = "ARM64CHPEDISABLED".encode("utf-16-le")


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


def patch_shell_ext_for_arm64_x86_compat(upstream_dir: Path) -> None:
    """Auto-enable ARM64CHPEDISABLED in HKCU AppCompatFlags\\Layers for x86 targets.

    Before launching a 32-bit x86 executable via the right-click menu on Windows
    on ARM, automatically merge ARM64CHPEDISABLED into HKCU\\...\\AppCompatFlags\\Layers
    for both LEPHelper_x86.exe and the resolved target x86 executable. Strictly
    checks PE Machine == IMAGE_FILE_MACHINE_I386 (PeArch::X86) so x64 / ARM64
    binaries are never touched, and skips executables under %SystemRoot%.
    """
    cpp_path = upstream_dir / "LEPShellExt" / "ExplorerCommand.cpp"
    cpp = cpp_path.read_text(encoding="utf-8")
    if "prepareArm64X86CompatIfNeeded" in cpp:
        print(f"[patch] {cpp_path.name} already contains ARM64 x86 CHPE compat patch", flush=True)
        return

    helper_anchor = "    void launchLepExe("
    helper_code = """    bool isUnderWindowsDirectory(const fs::path& filePath)
    {
        wchar_t winDirBuf[MAX_PATH]{};
        const UINT len = GetWindowsDirectoryW(winDirBuf, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            return false;
        }
        std::wstring winDir = toLowerW(std::wstring(winDirBuf, len));
        while (!winDir.empty() && (winDir.back() == L'\\\\' || winDir.back() == L'/')) {
            winDir.pop_back();
        }
        std::wstring target = toLowerW(filePath.wstring());
        return target.size() > winDir.size() &&
            target.starts_with(winDir) &&
            (target[winDir.size()] == L'\\\\' || target[winDir.size()] == L'/');
    }

    bool ensureArm64ChpeDisabledForExe(const fs::path& exePath)
    {
        std::error_code ec;
        fs::path absPath = fs::absolute(exePath, ec);
        if (ec || absPath.empty()) {
            absPath = exePath;
        }
        absPath.make_preferred();
        if (!fs::is_regular_file(absPath, ec)) {
            return false;
        }
        if (detectPeArchitecture(absPath) != PeArch::X86) {
            return false;
        }
        if (isUnderWindowsDirectory(absPath)) {
            return false;
        }

        const std::wstring valueName = absPath.wstring();
        constexpr const wchar_t* kLayersSubKey =
            L"Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\AppCompatFlags\\\\Layers";
        constexpr std::wstring_view kFlag = L"ARM64CHPEDISABLED";

        HKEY hKey = nullptr;
        const LONG openRc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            kLayersSubKey,
            0, nullptr, 0,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            nullptr, &hKey, nullptr);
        if (openRc != ERROR_SUCCESS || !hKey) {
            return false;
        }

        std::wstring existing;
        DWORD regType = 0;
        DWORD byteLen = 0;
        if (RegQueryValueExW(hKey, valueName.c_str(), nullptr, &regType, nullptr, &byteLen) == ERROR_SUCCESS &&
            (regType == REG_SZ || regType == REG_EXPAND_SZ) &&
            byteLen >= sizeof(wchar_t))
        {
            std::wstring buf(byteLen / sizeof(wchar_t), L'\\0');
            if (RegQueryValueExW(
                    hKey, valueName.c_str(), nullptr, &regType,
                    reinterpret_cast<BYTE*>(buf.data()), &byteLen) == ERROR_SUCCESS)
            {
                while (!buf.empty() && buf.back() == L'\\0') {
                    buf.pop_back();
                }
                existing = std::move(buf);
            }
        }

        bool alreadySet = false;
        for (size_t pos = 0; pos < existing.size(); ) {
            while (pos < existing.size() && (existing[pos] == L' ' || existing[pos] == L'\\t')) {
                ++pos;
            }
            const size_t start = pos;
            while (pos < existing.size() && existing[pos] != L' ' && existing[pos] != L'\\t') {
                ++pos;
            }
            if (pos > start && equalsIgnoreCaseW(std::wstring_view(existing).substr(start, pos - start), kFlag)) {
                alreadySet = true;
                break;
            }
        }

        bool ok = true;
        if (!alreadySet) {
            std::wstring updated = trimW(existing);
            if (updated.empty()) {
                updated = L"~ ARM64CHPEDISABLED";
            }
            else {
                updated += L" ARM64CHPEDISABLED";
            }
            const DWORD writeBytes = static_cast<DWORD>((updated.size() + 1) * sizeof(wchar_t));
            ok = (RegSetValueExW(
                hKey, valueName.c_str(), 0, REG_SZ,
                reinterpret_cast<const BYTE*>(updated.c_str()), writeBytes) == ERROR_SUCCESS);
        }

        RegCloseKey(hKey);
        return ok;
    }

    void prepareArm64X86CompatIfNeeded(const fs::path& appDir, const fs::path& targetPath)
    {
        if (targetPath.empty()) {
            return;
        }
        std::error_code ec;
        fs::path actualTarget = fs::absolute(targetPath, ec);
        if (ec || actualTarget.empty()) {
            actualTarget = targetPath;
        }
        if (equalsIgnoreCaseW(actualTarget.extension().wstring(), L".lnk")) {
            if (const auto lnk = resolveShortcutTarget(actualTarget); lnk && !lnk->targetPath.empty()) {
                actualTarget = lnk->targetPath;
            }
        }
        fs::path executable = actualTarget;
        if (!equalsIgnoreCaseW(actualTarget.extension().wstring(), L".exe")) {
            if (const auto assoc = resolveFileAssociation(actualTarget); assoc && !assoc->executablePath.empty()) {
                executable = assoc->executablePath;
            }
            else {
                return;
            }
        }
        if (detectPeArchitecture(executable) != PeArch::X86) {
            return;
        }
        ensureArm64ChpeDisabledForExe(appDir / L"LEPHelper_x86.exe");
        ensureArm64ChpeDisabledForExe(executable);
    }

    void launchLepExe("""
    if helper_anchor not in cpp:
        raise RuntimeError(f"Expected launchLepExe anchor not found in {cpp_path}")
    cpp = cpp.replace(helper_anchor, helper_code, 1)

    global_anchor = """            case SubAction::RunWithGlobalProfile:
                if (!target.empty()) {
                    launchLepExe("""
    global_replace = """            case SubAction::RunWithGlobalProfile:
                if (!target.empty()) {
                    prepareArm64X86CompatIfNeeded(m_appDir, target);
                    launchLepExe("""
    if global_anchor not in cpp:
        raise RuntimeError(f"Expected RunWithGlobalProfile anchor not found in {cpp_path}")
    cpp = cpp.replace(global_anchor, global_replace, 1)

    app_anchor = """            case SubAction::RunWithAppProfile:
                if (!target.empty()) {
                    if (!m_spec.profileName.empty()) {"""
    app_replace = """            case SubAction::RunWithAppProfile:
                if (!target.empty()) {
                    prepareArm64X86CompatIfNeeded(m_appDir, target);
                    if (!m_spec.profileName.empty()) {"""
    if app_anchor not in cpp:
        raise RuntimeError(f"Expected RunWithAppProfile anchor not found in {cpp_path}")
    cpp = cpp.replace(app_anchor, app_replace, 1)

    cpp_path.write_text(cpp, encoding="utf-8")
    print(f"[patch] Patched {cpp_path.name} with auto ARM64CHPEDISABLED for x86 targets", flush=True)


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


def patch_sparse_manifest_for_arm64(
    manifest_text: str,
    manifest_src: Path,
    disable_reg_virtualization: bool,
) -> str:
    """Rewrite sparse AppxManifest to ARM64 and optionally disable HKCU write virtualization."""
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

    if not disable_reg_virtualization:
        return arm64_manifest

    if "xmlns:desktop6=" not in arm64_manifest:
        ns_anchor = 'xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"'
        if ns_anchor not in arm64_manifest:
            raise RuntimeError(f"Expected desktop5 namespace anchor not found in {manifest_src}")
        arm64_manifest = arm64_manifest.replace(
            ns_anchor,
            ns_anchor
            + '\n  xmlns:desktop6="http://schemas.microsoft.com/appx/manifest/desktop/windows10/6"',
            1,
        )

    ign_match = re.search(r'IgnorableNamespaces\s*=\s*"([^"]+)"', arm64_manifest)
    if not ign_match:
        raise RuntimeError(f"Expected IgnorableNamespaces attribute not found in {manifest_src}")
    ign_tokens = ign_match.group(1).split()
    if "desktop6" not in ign_tokens:
        ign_tokens.append("desktop6")
        arm64_manifest = (
            arm64_manifest[: ign_match.start(1)]
            + " ".join(ign_tokens)
            + arm64_manifest[ign_match.end(1) :]
        )

    if "RegistryWriteVirtualization" not in arm64_manifest:
        # Must precede uap10:AllowExternalContent per Windows 10/11 AppxManifest XSD sequence.
        ext_anchor = "<uap10:AllowExternalContent>"
        if ext_anchor not in arm64_manifest:
            raise RuntimeError(f"Expected {ext_anchor} anchor not found in {manifest_src}")
        arm64_manifest = arm64_manifest.replace(
            ext_anchor,
            "<desktop6:RegistryWriteVirtualization>disabled</desktop6:RegistryWriteVirtualization>\n    "
            + ext_anchor,
            1,
        )

    return arm64_manifest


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
        if 'ProcessorArchitecture="arm64"' not in packed_manifest:
            raise RuntimeError(
                f"Packed MSIX ({variant}) AppxManifest.xml does not contain arm64 architecture"
            )
        has_reg_virt = (
            "<desktop6:RegistryWriteVirtualization>disabled</desktop6:RegistryWriteVirtualization>"
            in packed_manifest
        )
        if disable_reg_virtualization and not has_reg_virt:
            raise RuntimeError(
                f"Packed MSIX ({variant}) AppxManifest.xml does not disable RegistryWriteVirtualization"
            )
        if not disable_reg_virtualization and "RegistryWriteVirtualization" in packed_manifest:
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

    # Variant 1: Standard (ARM64 native ShellExt + Desktop Explorer breakaway, no auto-CHPE)
    print(f"=== [1/2] Building standard lep-shell-ext for {kTargetTriple} ({args.profile}) ===", flush=True)
    patch_mcpp_toml_for_arm64(upstream_dir)
    patch_shell_ext_for_package_breakaway(upstream_dir)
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
    patch_shell_ext_for_arm64_x86_compat(upstream_dir)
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
