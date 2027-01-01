// Included inside NAMESPACE_BEGIN(lep::shellext) in LEPShellExt/ExplorerCommand.cpp.
// Contains no system #include directives so it remains valid after `import LEPCommon;`
// under C++23 modules.

#include "Arm64PatchConfig.hpp"

namespace arm64_compat
{
    inline bool isRunningInPackage()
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

    // Launch LEP.exe via unpackaged Desktop Explorer (IShellDispatch2::ShellExecute)
    // so LEP.exe and LEPHelper_x86.exe do not inherit Win11 MSIX sparse-package
    // identity, avoiding NTSTATUS = 0x8000000D (STATUS_PARTIAL_COPY) on ARM64.
    inline bool launchViaDesktopExplorer(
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

#if defined(LEP_ARM64_AUTO_CHPE) && LEP_ARM64_AUTO_CHPE
    inline bool isUnderWindowsDirectory(const fs::path& filePath)
    {
        wchar_t winDirBuf[MAX_PATH]{};
        const UINT len = GetWindowsDirectoryW(winDirBuf, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            return false;
        }
        std::wstring winDir = toLowerW(std::wstring(winDirBuf, len));
        while (!winDir.empty() && (winDir.back() == L'\\' || winDir.back() == L'/')) {
            winDir.pop_back();
        }
        std::wstring target = toLowerW(filePath.wstring());
        return target.size() > winDir.size() &&
            target.starts_with(winDir) &&
            (target[winDir.size()] == L'\\' || target[winDir.size()] == L'/');
    }

    // Automatically merge ARM64CHPEDISABLED into HKCU\...\AppCompatFlags\Layers
    // strictly for 32-bit x86 (IMAGE_FILE_MACHINE_I386) non-system executables.
    inline bool ensureArm64ChpeDisabledForExe(const fs::path& exePath)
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
            L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";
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
            std::wstring buf(byteLen / sizeof(wchar_t), L'\0');
            if (RegQueryValueExW(
                    hKey, valueName.c_str(), nullptr, &regType,
                    reinterpret_cast<BYTE*>(buf.data()), &byteLen) == ERROR_SUCCESS)
            {
                while (!buf.empty() && buf.back() == L'\0') {
                    buf.pop_back();
                }
                existing = std::move(buf);
            }
        }

        bool alreadySet = false;
        for (size_t pos = 0; pos < existing.size(); ) {
            while (pos < existing.size() && (existing[pos] == L' ' || existing[pos] == L'\t')) {
                ++pos;
            }
            const size_t start = pos;
            while (pos < existing.size() && existing[pos] != L' ' && existing[pos] != L'\t') {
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
            else if (updated == L"~" || updated.starts_with(L"~ ") || updated.starts_with(L"~\t")) {
                updated += L" ARM64CHPEDISABLED";
            }
            else {
                updated = L"~ " + updated + L" ARM64CHPEDISABLED";
            }
            const DWORD writeBytes = static_cast<DWORD>((updated.size() + 1) * sizeof(wchar_t));
            ok = (RegSetValueExW(
                hKey, valueName.c_str(), 0, REG_SZ,
                reinterpret_cast<const BYTE*>(updated.c_str()), writeBytes) == ERROR_SUCCESS);
        }

        RegCloseKey(hKey);
        return ok;
    }

    inline void prepareArm64X86CompatIfNeeded(const fs::path& appDir, const fs::path& targetPath)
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
#else
    inline void prepareArm64X86CompatIfNeeded(const fs::path&, const fs::path&) {}
#endif
} // namespace arm64_compat
