# LocaleEmulatorPlus-ARM64

自动为 [julixian/LocaleEmulatorPlus](https://github.com/julixian/LocaleEmulatorPlus) 构建 **Windows on ARM (ARM64)** 右键菜单轻量覆盖补丁的**非官方** GitHub Actions 仓库，对上游主仓代码零修改。

## 为什么需要这个补丁？

原版 LocaleEmulatorPlus 的主体程序（`LEP.exe`、`LEPWinUI.exe`、`LEPHelper_x86.exe` 与 Core DLL）可在 Windows on ARM 的 Prism 模拟层下正常运行，但原生 ARM64 的 `explorer.exe` 无法加载纯 x64 的 `LEPShellExt.dll` 和 `ProcessorArchitecture="x64"` 的稀疏包，导致右键菜单启用后不显示（参见上游 [Issue #8](https://github.com/julixian/LocaleEmulatorPlus/issues/8)）。

由于 `LEPShellExt.dll` 不包含注入逻辑、仅负责渲染右键菜单并调用同目录的 `LEP.exe` / `LEPWinUI.exe`，将以下 3 个文件替换为原生 ARM64 版本即可让原版安装器无缝工作：

- `LEPShellExt.dll`（原生 ARM64 编译）
- `LEPShellExt.msix`（`ProcessorArchitecture="arm64"` 稀疏包，已签名）
- `LEPShellExt.cer`（配套证书）

## 发布版本说明

每个 Release 同时提供 **2 个补丁压缩包**（二选一覆盖即可）：

| 压缩包 | 说明 |
| --- | --- |
| `LEPShellExt-arm64-patch-<version>.zip` | **标准版**：原生 ARM64 右键菜单 + 桌面 `explorer.exe` 脱离 MSIX 包身份启动（修复 Win11 右键转区 x86 报 `NTSTATUS = 0x8000000D`），**不修改注册表**。转区 32 位 x86 程序需按原版说明手动为 `LEPHelper_x86.exe` 和目标程序开启「禁用混合执行模式」。 |
| `LEPShellExt-arm64-patch-<version>-autochpe.zip` | **自动禁用 CHPE 版**：包含标准版全部修复，并新增右键运行 32 位 x86 程序前自动为 `LEPHelper_x86.exe` 和目标 x86 程序写入 `HKCU` 的 `ARM64CHPEDISABLED`（仅限 `IMAGE_FILE_MACHINE_I386`，不触碰 x64/ARM64 及系统目录程序），首次运行无需手动设置。 |

## 使用方法

1. 从 [julixian/LocaleEmulatorPlus Releases](https://github.com/julixian/LocaleEmulatorPlus/releases) 下载原版便携包（原生 Win32 便携版或 Fluent 便携版均可）并解压。
2. 如果此前已经点击过启用右键菜单，请先卸载右键菜单并点击「重启资源管理器」解除占用。
3. 从本仓库 [Releases](../../releases) 按需下载对应版本的 **标准版** 或 **自动禁用 CHPE 版** 压缩包，将其中 3 个文件解压覆盖到原版目录中。
4. 打开 `LEP.exe` 或 `LEPWinUI.exe` →「右键菜单」，按需启用「经典右键菜单」或「Windows 11 一级右键菜单」。

## 仓库结构与自动化机制

- `patches/Arm64CompatIncludes.hpp` & `patches/Arm64Compat.inl`：独立的 ARM64 兼容与 MSIX 脱离逻辑（C++23）。
- `patches/0001-arm64-shellext-hooks.patch`：对上游 `LEPShellExt/ExplorerCommand.cpp` 的极简增量补丁（仅约 10 行 hook，通过编译开关 `LEP_ARM64_AUTO_CHPE` 切换标准版与自动禁用 CHPE 版）。
- `scripts/build_arm64_patch.py`：使用 `git apply` 应用极简补丁、使用 XML DOM 改写 `AppxManifest.sparse.xml`、使用 `tomllib` 校验 `mcpp.toml` 改动，并自动校验双产物 PE 架构与 MSIX 清单。
- [.github/workflows/build-arm64-patch.yml](.github/workflows/build-arm64-patch.yml)：每天自动检查上游最新 Release 并发布双包；若因上游代码变动导致构建失败，会自动创建去重后的 GitHub Issue 告警。也可在 **Actions → Build ARM64 ShellExt Patch → Run workflow** 手动指定 tag 或强制重跑。
- [.github/workflows/verify-patch.yml](.github/workflows/verify-patch.yml)：每次推送补丁/脚本改动或提交 PR 时自动在 Windows Runner 上执行干跑编译与校验（不修改正式 Release）。

### 可选：配置持久化签名证书

默认情况下，CI 每次构建会自动生成一张 `CN=LocaleEmulatorPlus` 自签名证书用于签名 `LEPShellExt.msix`（原版安装器会自动导入）。若希望跨版本升级时保持同一证书指纹（避免在受信任根证书中累积多张证书或重复 UAC 导入），可在仓库 **Settings → Secrets and variables → Actions** 中添加：

- `SIGNING_PFX_BASE64`：`Subject` 为 `CN=LocaleEmulatorPlus` 的 `.pfx` 文件的 Base64 编码
- `SIGNING_PFX_PASSWORD`：该 `.pfx` 的密码

## 开源协议与免责声明

- **开源协议**：本项目基于上游 [julixian/LocaleEmulatorPlus](https://github.com/julixian/LocaleEmulatorPlus) 修改并构建，遵循与上游一致的 **GNU General Public License v3.0**，详见 [LICENSE](LICENSE)。
- **非官方声明**：本项目为非官方第三方社区补丁，与原作者 `julixian` 无关。使用本补丁产生的问题请向本仓库 [Issues](../../issues) 反馈，**请勿打扰上游主仓**。
- **按现状提供与风险自担**：本仓库脚本、补丁及预编译二进制均按「现状（AS IS）」提供，不保证适配所有 Windows on ARM 系统版本、未来系统更新或所有目标程序；使用本补丁产生的任何直接或间接后果由使用者自行承担。
- **自签名证书与透明构建**：启用 Windows 11 一级右键菜单需信任配套自签名证书 `LEPShellExt.cer`。所有发布产物均由本仓库公开的 GitHub Actions 工作流从上游源码自动编译生成，可随时核验源码、构建日志与 `SHA256SUMS.txt`（亦可自行 Fork 后构建）。
- **注册表修改与撤回说明（仅针对 `-autochpe` 版）**：自动禁用 CHPE 版仅向当前用户注册表 `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` 写入 `ARM64CHPEDISABLED`（不修改 `HKLM`，不触碰 x64/ARM64 及 `%SystemRoot%` 系统目录程序）。如需撤回，可在对应程序「属性 → 兼容性 → 更改仿真设置」中取消勾选，或直接删除该注册表项；如不希望程序写入注册表，请使用标准版。
