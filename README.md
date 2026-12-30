# LocaleEmulatorPlus-ARM64

自动为 [julixian/LocaleEmulatorPlus](https://github.com/julixian/LocaleEmulatorPlus) 构建 **Windows on ARM (ARM64)** 右键菜单轻量覆盖补丁的 GitHub Actions 仓库，对上游主仓代码零修改。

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

## 自动化机制

- 工作流 [.github/workflows/build-arm64-patch.yml](.github/workflows/build-arm64-patch.yml) 每天自动检查上游最新 Release，发现新版本即自动拉取对应 tag 源码编译并发布补丁 Release。
- 也可在 **Actions → Build ARM64 ShellExt Patch → Run workflow** 中手动指定 tag 或强制重跑。

### 可选：配置持久化签名证书

默认情况下，CI 每次构建会自动生成一张 `CN=LocaleEmulatorPlus` 自签名证书用于签名 `LEPShellExt.msix`（原版安装器会自动导入）。若希望跨版本升级时保持同一证书指纹（避免重复 UAC 导入证书），可在仓库 **Settings → Secrets and variables → Actions** 中添加：

- `SIGNING_PFX_BASE64`：`Subject` 为 `CN=LocaleEmulatorPlus` 的 `.pfx` 文件的 Base64 编码
- `SIGNING_PFX_PASSWORD`：该 `.pfx` 的密码
