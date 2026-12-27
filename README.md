# 小米 4 LTE（cancro）MIUI V5 相机修复

面向 **小米 4 LTE（`cancro`）后期批次、三星 `S5K3M2` 后置传感器** 的 MIUI V5 `KXDCNBH34.0`（Android 4.4.4 KitKat）相机修复。

修复完成后仍运行原生 MIUI V5 Camera APK，且 **Android/MIUI 框架、SurfaceFlinger、Display HAL 与 Adreno GPU 库保持 100% 不变**。仅支持上述机型、后期 `S5K3M2` 后置批次和 `KXDCNBH34.0`；其他机型、传感器批次或 V5 版本不在支持范围内。

## 修复内容

**修复后期批次 `S5K3M2` 后置摄像头无法调用/崩溃。** 使用匹配该传感器批次的 V6 内核/DTB、3 个配套 `.ko` 模块以及 V6 相机 HAL、守护进程和依赖库，并继续使用 V5 ramdisk、V5 Camera APK 与 V5 框架。

## 发布包（仅 GitHub Releases 附件）

本仓库的 9 个文件全部是文本文件，不含 ZIP、boot 镜像、`/system` 负载、固件、二进制或缓存。请从 GitHub Releases 下载发布附件，不要将源码或构建脚本当作刷机包。

### 方案一（推荐）：独立 Fastboot 一键补丁包

- **附件：** `MIUI_V5_KXDCNBH34.0_CameraFix_Fastboot_Patch.zip`
- **大小：** `24,137,261` 字节（约 23.0 MB）
- **SHA-256：** `4ff8cc25d4db3005ffb77d6a913a3a742ee46b424c5f4e3b0fd645ac787d15fd`
- **前提：** Bootloader 已解锁，手机当前运行受支持的 MIUI V5 `KXDCNBH34.0`。

该方案免第三方 Recovery、免 Root、免开启 USB 调试，正常刷写流程不会清空用户数据。它会修改 `boot` 分区和 `/system` 下的文件。

**为什么需要 `boot_patcher.img` + `boot.img` 两阶段：** `boot_patcher.img` 只通过 Fastboot 临时载入内存，不写入 `boot` 分区。它的 init 在 `on post-fs-data` 阶段同步 `exec /sbin/patch_camfix.sh`，把负载写入 `/system`；同步完成后，`on boot` 阶段异步启动 `service camfix_reboot`，经 `sys.powerctl=reboot,bootloader` 交回 Fastboot。主机侧随后才刷入常驻的 `boot.img`（V6 混合内核/DTB + V5 ramdisk）。前者是临时安装环境，后者才是最终启动镜像：先在内存环境中完成 `/system` 的增量替换，再让匹配的 V6 内核/DTB 接管启动。

**为什么内置 platform-tools r33.0.3：** 新版 `fastboot 37.x` 与 2014 年小米 4 的旧版 LK Bootloader 存在兼容性问题（容易卡在 `Fetching super`）。Windows 发布包固定内置经实测稳定的 Google `platform-tools r33.0.3`（`fastboot.exe`、两个 DLL 和 `NOTICE.txt`），开箱即用；Linux/macOS 用户也建议使用兼容的旧版 `fastboot`（如 r33.0.3）。

#### Windows 操作步骤

1. 下载 ZIP，核对字节数与 SHA-256，再完整解压到一个新目录；不要在压缩包内直接运行。备份数据并保证电量充足。
2. 让手机彻底关机，按住音量下键和电源键进入 Fastboot 模式，再用 USB 连接电脑。
3. 在解压目录运行：

   ```bat
   patch_camera.bat
   ```

   命令行或自动化调用可使用 `patch_camera.bat --no-pause`；手动操作直接运行前者即可。
4. 保持 USB 连接，直到脚本明确提示成功。临时补丁镜像阶段可能重启并重新出现 Fastboot 画面，这是两阶段交接；不要拔线、断电或另行执行 Fastboot 命令。
5. 刷写完成后让手机正常启动，进入 MIUI V5 验证后置相机和相机时间水印。若脚本报错，不要绕过校验强行继续。

#### Linux/macOS 操作步骤

1. 下载同一个 ZIP，核对字节数与 SHA-256，完整解压到一个新目录；准备可用的 `fastboot` 命令，并确认当前用户有访问 USB 设备的权限。
2. 让手机进入 Fastboot 模式并连接 USB。
3. 在解压目录的终端中运行：

   ```sh
   sh patch_camera.sh
   ```

4. 保持连接并等待两阶段流程结束；不要在临时补丁镜像重启到 Fastboot 时中断脚本。
5. 完成后正常启动，验证后置相机。若失败，保留终端提示，不要强行继续或反复刷写。

### 方案二：Recovery 增量卡刷补丁包

- **附件：** `MIUI_V5_KXDCNBH34.0_CameraFix_Recovery_Patch.zip`
- **大小：** `13,936,233` 字节（约 13.3 MB）
- **SHA-256：** `827fc97f87d238c9ce4f1ded0ba5cdf21a9766485c669f513f477569ba06e6c1`
- **适用：** 已安装 TWRP 或 CWM 的受支持设备；卡刷流程不清空用户数据。

**官方 Mi-Recovery 会拒绝刷入未签名的第三方包**，不能用于安装本补丁。请只在 TWRP/CWM 中操作。

1. 核对 ZIP 的字节数和 SHA-256，将 ZIP 原样复制到手机，不要解压。
2. 重启进入已安装的 TWRP 或 CWM。
3. 选择卡刷 ZIP 并刷入；不要勾选 Wipe Data、Factory Reset 等清除数据的选项。
4. 重启系统，验证后置相机。若提示签名校验失败，说明当前仍在使用官方 Mi-Recovery，请停止并改用 TWRP/CWM。

## 从源码构建

构建入口为 `scripts/build_patches.py`，只依赖 Python 3 标准库。自行准备合法的 MIUI V5、MIUI V6 源目录、输出目录，以及可选的 Windows platform-tools 目录，然后在仓库根目录运行：

```sh
python scripts/build_patches.py --v5-dir ./rom_v5 --v6-dir ./rom_v6 --out-dir ./out --platform-tools-dir ./platform-tools-r33
```

- `--v5-dir` 是 MIUI V5 `KXDCNBH34.0` 源目录，`--v6-dir` 是提供相机负载的 MIUI V6 源目录；二者均不随本仓库分发。
- `--out-dir` 用于存放生成的 boot 镜像和可复现的发布 ZIP。`--platform-tools-dir` 是可选参数，目录中需有 `fastboot.exe`、其两个 DLL 和 `NOTICE.txt`。
- 构建器不调用 `adb`、`fastboot` 或网络服务，只从源目录读取并生成产物。它会自动对 V6 的 `camera.msm8974.so` 执行 76 字节原位水印修补，内置 29 条指令解码与 5 组仿真验证，并核对原始字节及最终哈希。
- 修补后的 `system/lib/hw/camera.msm8974.so` 应为 `2,860,716` 字节，SHA-256 应为 `bed622a8338cc93f08dc03f8959fc6428e4c7a57477e594c9da457092d0e3b34`。

## 仓库目录结构

仓库精确包含以下 9 个文件：

```text
OpenSources/
├── LICENSE
├── README.md
├── docs
│   └── TECHNICAL_NOTES.md
└── scripts
    ├── bootimg.py
    ├── build_patches.py
    ├── elf_parser.py
    ├── fdt_parser.py
    └── ramdisk.py
```

`scripts/build_patches.py` 是构建入口，其余四个脚本是 boot 镜像、ELF、FDT 与 ramdisk 的解析辅助模块。发布 ZIP、内核、固件、`.ko`、`.so` 和构建缓存均不在此仓库中。

## 技术摘要

完整的根因分析、修补位置、两阶段启动时序及 124 项 `/system` 清单见 **[技术说明](docs/TECHNICAL_NOTES.md)**。

- **S5K3M2 兼容：** 使用 V6 `3.4.0-g8035498` 内核/DTB、配套的 3 个 `.ko`、V6 相机 HAL/守护进程及依赖库，搭配 V5 ramdisk；V5 Camera APK 与框架不变。
- **斜屏规避：** 通过 `init.target.rc` 的 `on boot` 注入 `persist.hwc.mdpcomp.enable=false`、`debug.mdpcomp.maxlayer=0`，从 MDP 叠层合成切换到 Adreno 330 GLES 合成。
- **水印修补：** 在 `camera.msm8974.so` 的 VA `0x60a34..0x60a7f` 原位替换 76 字节 Thumb-2 指令，修正空 `watermark_value` 时的字符计数与分配宽度，覆盖 `font32`～`font128`；文件大小不变，修补后 SHA-256 为 `bed622a8338cc93f08dc03f8959fc6428e4c7a57477e594c9da457092d0e3b34`。

## 常见问题

### 版本不符可以刷吗？

不可以。仅支持小米 4 LTE 后期 `S5K3M2` 批次上的 MIUI V5 `KXDCNBH34.0`。补丁带有版本与目标文件保护，检测不匹配时会中止；不要改脚本、改校验和或强制刷入来绕过。V6 只是修复材料的来源，不是要求把系统升级到 V6，也不是本补丁的目标版本。

### 会清空数据吗？

两种方案的正常流程都不会清空用户数据。仍建议提前备份；不要主动执行 Wipe Data、Factory Reset 或刷机中途断电/拔线。刷机本身存在导致无法启动、需要恢复底包的风险。

### 双系统应该刷 `boot` 还是 `boot1`？

不需要手动二选一。Fastboot 一键脚本会依次将同一份永久 `boot.img` 同时刷入 `boot` 和 `boot1`；Recovery 卡刷包在检测到 `/dev/block/platform/msm_sdcc.1/by-name/boot1` 存在时也会自动将 `boot` 同步复制一份到 `boot1`，因此同时兼容小米 4 原厂双系统分区表与合并后的单系统分区表。

## 许可证与免责声明

本仓库的脚本与文档采用 [MIT License](LICENSE)。该许可**仅涵盖脚本与文档**；小米、高通及其他原权利人的固件、镜像、库文件和商标归原权利人所有，不在 MIT 许可范围内，也不因本仓库而授予额外权利。

刷机会改写 `boot` 与 `/system`，可能导致无法启动、数据丢失或保修失效。请仅在对设备、底包、槽位和恢复方式有把握时操作，并自行备份。本项目按“现状”提供，不附带任何明示或默示担保；因刷机或使用造成的损失由使用者自行承担。本项目并非小米、高通或三星的官方项目。
