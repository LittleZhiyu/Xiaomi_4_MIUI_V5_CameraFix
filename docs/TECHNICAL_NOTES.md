# 技术说明：cancro MIUI V5 相机修复

[返回项目说明](../README.md)

本文对应小米 4 LTE（`cancro`）后期批次、三星 `S5K3M2` 后置传感器的 MIUI V5 `KXDCNBH34.0`（Android 4.4.4 KitKat）。修复保持原生 V5 Camera APK、Android/MIUI 框架、SurfaceFlinger、Display HAL 与 Adreno GPU 库不变，只调整使这三类问题成立的兼容层。

## 1. 后期批次 S5K3M2 兼容：混合内核/DTB 与 V6 相机用户态

### 1.1 根因

目标 V5 底包的原内核为 `3.4.0-gbb551a9`，后期硬件的后置传感器是三星 `S5K3M2`，器件标识 `0x30d2`。V5 原内核、DTB 与相机用户态组合没有形成适用于该后期批次的可用链路，调用后置摄像头会失败或崩溃。问题位于硬件支持栈的版本错配，不是 V5 Camera APK 的界面层。

摄像头可用性同时依赖内核驱动、设备树、配套内核模块、相机 HAL、`mm-qcamera-daemon` 及传感器/ISP 等用户态库。仅移植 Camera APK、只改框架，或只替换某一个 `.so`，都不能补齐这条链路。V6 内核 `3.4.0-g8035498` 及其配套软件栈支持该后期批次，因此本项目把它作为兼容性材料来源，而不是把整个系统升级为 V6。

### 1.2 最终组成

| 层次 | 采用的版本 | 设计作用 |
| --- | --- | --- |
| Linux 内核 | V6 `3.4.0-g8035498` | 提供 S5K3M2 所需的驱动能力；与 V6 DTB、模块保持版本匹配。 |
| DTB | V6 配套设备树 | 与 V6 内核成对使用，提供对应的硬件描述。 |
| ramdisk | V5 为基础 | 保留 V5 的 init、挂载与服务语义；仅加入本修复需要的启动属性注入。 |
| 内核模块 | V6 的 `pronto_wlan.ko`、`radio-iris-transport.ko`、`scsi_wait_scan.ko` | 与 V6 内核 ABI 配套，不能拿 V5 `.ko` 与 V6 内核混用。 |
| 相机用户态 | V6 的 `camera.msm8974.so`、`mm-qcamera-daemon` 及依赖库 | 接通 S5K3M2 的 HAL/守护进程与 vendor sensor、ISP、tuning 等库；HAL 已含水印修补。 |
| 明确不改 | V5 Camera APK、Android/MIUI 框架、SurfaceFlinger、Display HAL、Adreno GPU 库 | 保留 100% 原生 V5 Camera APK 和框架；界面、相机 API 与显示/GPU 用户态组件不被替换。 |

最终常驻的 `boot.img` 是“V6 内核/DTB + V5 ramdisk”的混合启动镜像；`/system` 则增量替换相机相关的 124 个文件，而不整块重刷系统。启动后内核应能识别到 `3.4.0-g8035498`，但用户仍运行 MIUI V5 相机和 V5 框架。

## 2. 45° 斜屏：绕开不匹配的 MDP 叠层缩放路径

**根因。** 换入的 V6 内核带有较新的 `mdss_mdp` 显示合成实现，而项目保留的 V5 `hwcomposer.msm8974.so` 仍按 V5 的叠层缩放语义工作。快速按返回、桌面或后台切换时，转场帧会触发两者的 MDP 叠层缩放不匹配，表现为 45° 斜屏画面异常。这是内核与 V5 显示用户态组合带来的合成路径问题，不是 V5 框架或 GPU 库被替换造成的。

**修复。** 在 ramdisk 的 `init.target.rc` 的 `on boot` 阶段注入两项属性：

```text
persist.hwc.mdpcomp.enable=false
debug.mdpcomp.maxlayer=0
```

前者关闭 HWC 的 MDP composition，后者把允许的 MDP 叠层数限制为 0。两条共同使相关图层不再进入 V6 `mdss_mdp` 的叠层缩放路径，改由 Adreno 330 的 GLES 合成完成。SurfaceFlinger、`hwcomposer.msm8974.so`、V5 Display HAL 与 Adreno GPU 库本身都不改，改动仅限每次启动时选择哪条合成路径。

## 3. 时间水印崩溃：Camera Error 100 / media server died

### 3.1 从空参数到堆溢出

1. 在 MIUI V5 Camera APK 中开启「时间水印」拍照时，Camera 只传 `watermark=on`，不传 `watermark_value`。
2. V6 `camera.msm8974.so` 的 `android::Watermark::watermark_process` 先按空的 `watermark_value` 计算水印宽度，得到宽度 `0`，随即执行 `malloc(0)`。该 Android libc 的分配器为此返回一个 16 字节堆块。
3. 直到后面的兜底分支，函数才生成 16 字符时间戳 `YYYY-MM-DD HH:MM`，并调用 `watermark_render_text`。渲染按实际时间戳和字模写入约 168 KB（`1344 × 128`）数据，远超出先前分配的 16 字节堆块，造成堆溢出。
4. 释放损坏的堆块时，`free()` 进入 libc `dlfree` 的堆一致性检查，`mediaserver` 被中止。相机服务连接随之断开，日志出现 `Camera Error 100 / media server died`，界面弹出「相机故障，无法连接到相机，请重新启动相机」。

因此，缺陷不在于时间水印渲染功能本身，而在于 V5 调用方省略 `watermark_value`、V6 HAL 又把兜底时间戳生成放在零宽分配之后；实际绘图发生在过小缓冲区上。

### 3.2 76 字节 Thumb-2 原位修补

修补对象是负载中的 `system/lib/hw/camera.msm8974.so`（V6 版本）。在虚拟地址 `0x60a34..0x60a7f`（结束地址 `0x60a80` 不含）原位替换 76 字节、29 条 Thumb-2 指令；不增加代码洞、不搬移函数，也不改变文件布局。

原逻辑无法在空值时为下游提供正确的字符类别计数，并在循环内重复调用 `strlen`。补丁改为直接扫描字符并分类计数，不再在循环中重复 `strlen`。设 `r4` 为字符串指针：

- 当 `r4 == NULL` 或字符串为空（首字节为 `0`）时，按兜底格式 `YYYY-MM-DD HH:MM` 的精确组成赋初值：`hyphens=2`、`digits=12`、`colons=1`、`spaces=1`，共 16 个字符。
- 当有自定义 `watermark_value` 时，按实际数字、连字符、冒号和空格计数；因此自定义水印的路径继续兼容。
- 这些计数先于后续宽度计算与分配，使 `malloc` 从一开始就按非零的实际宽度分配，对 `font32`～`font128` 的全部字号都能容纳对应的字模写入，不会再让兜底时间戳写穿零宽堆块。

修补前后的文件大小均为 `2,860,716` 字节。构建器校验的 V6 原件 SHA-256 为 `8b5cdb3eb0f1c17f9faac745d88f803911a03624880b7be88412289a625fe4bf`；修补后为 `bed622a8338cc93f08dc03f8959fc6428e4c7a57477e594c9da457092d0e3b34`。

### 3.3 内建验证

`scripts/build_patches.py` 对上述 29 条指令编码保留受限 Thumb-2 解码与逐项核对，并在打包前执行 5 组仿真验证；同时检查原文件/原始指令字节及修补后的哈希。验证用于拒绝错误底包或修补偏移错误，不是设备运行时的校验器。

## 4. 两阶段免 Recovery Fastboot 内存注入

### 4.1 两个镜像的分工

设备没有第三方 Recovery、没有 Root，也不开启 USB 调试。Fastboot 的 `boot` 命令可以把镜像临时载入内存而不写入 `boot` 分区，因此可用一个短命的安装环境获得由 init 以 root 身份完成 `/system` 增量写入的机会。

- `boot_patcher.img` 是**临时安装器**：只在内存中启动，负责写入 `/system` 并交回 Fastboot。
- `boot.img` 是**常驻启动镜像**：V6 内核/DTB 加 V5 ramdisk，并带有第 2 节的启动属性注入；它在 `/system` 替换完成后才被写入 `boot` 分区。

两步顺序保证最终启用的 V6 内核/DTB 面对的是已经替换好的相机用户态，而不是在半完成状态下直接启动；也避免把每次都会重写系统的安装器作为日常 boot。

### 4.2 启动时序与交接

1. 主机侧脚本通过 Fastboot 临时启动 `boot_patcher.img`。它不在 `boot` 分区留下副本，流程不依赖 `adb` 或 USB 调试。
2. `boot_patcher.img` 的 init 在 `on post-fs-data` 阶段同步执行 `exec /sbin/patch_camfix.sh`。该脚本按清单的 mode、uid、gid 把 124 个文件写入 `/system`；同步 `exec` 会让 init 等到脚本返回，确保写入已完成。
3. init 继续到 `on boot` 阶段后，异步 `service camfix_reboot` 通过 `sys.powerctl=reboot,bootloader` 请求重启回 Bootloader。此时安装脚本已在前一阶段同步结束，设备重新进入 Fastboot 等待下一阶段。
4. 主机侧脚本再次与 Fastboot 设备握手，把最终的 `boot.img` 刷入 `boot`，再让设备正常启动。临时 `boot_patcher.img` 随重启从内存消失，常驻生效的是 `boot.img` 和已经替换的 `/system` 文件。

自动流程按普通单系统的 `boot` 分区设计，不自动适配双系统的 `boot1`。第二系统需要先确认其 boot/system 槽位对应关系，不能直接套用默认脚本。

Windows 发布包内的 platform-tools r33.0.3 提供主机侧所需的 `fastboot.exe`、其两个 DLL 和 `NOTICE.txt`，使 Fastboot 命令版本固定且无需另装 SDK；Linux/macOS 由运行环境提供 `fastboot`。这些是主机工具，不是 Android 相机驱动，也不替代 Windows USB 设备驱动。构建脚本只生成产物，不调用它们。

## 5. `/system` 替换文件清单（124 项）

下面 124 行逐项对应负载清单，格式为 `<mode> <uid> <gid> <path>`；路径相对负载根目录，落盘到设备的 `/system`。其中 `system/lib/hw/camera.msm8974.so` 是已应用第 3 节水印修补的版本（`2,860,716` 字节，SHA-256 `bed622a8338cc93f08dc03f8959fc6428e4c7a57477e594c9da457092d0e3b34`）。

```text
0755 0 2000 system/bin/mm-qcamera-daemon
0644 0 0 system/lib/hw/camera.msm8974.so
0644 0 0 system/lib/libchromatix_imx214_liveshot.so
0644 0 0 system/lib/libchromatix_imx219_liveshot.so
0644 0 0 system/lib/libchromatix_imx225_liveshot.so
0644 0 0 system/lib/libchromatix_imx226_liveshot.so
0644 0 0 system/lib/libchromatix_s5k3m2_liveshot.so
0644 0 0 system/lib/libmm-qcamera.so
0644 0 0 system/lib/libmmcamera_interface.so
0644 0 0 system/lib/libmmjpeg_interface.so
0644 0 0 system/lib/modules/pronto/pronto_wlan.ko
0644 0 0 system/lib/modules/radio-iris-transport.ko
0644 0 0 system/lib/modules/scsi_wait_scan.ko
0644 0 0 system/vendor/lib/libactuator_ak7345.so
0644 0 0 system/vendor/lib/libactuator_ak7345_camcorder.so
0644 0 0 system/vendor/lib/libactuator_ak7345_camera.so
0644 0 0 system/vendor/lib/libactuator_bu6313.so
0644 0 0 system/vendor/lib/libactuator_bu6313_camcorder.so
0644 0 0 system/vendor/lib/libactuator_bu6313_camera.so
0644 0 0 system/vendor/lib/libactuator_lc8214.so
0644 0 0 system/vendor/lib/libactuator_lc8214_camcorder.so
0644 0 0 system/vendor/lib/libactuator_lc8214_camera.so
0644 0 0 system/vendor/lib/libchromatix_imx132_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx132_liveshot.so
0644 0 0 system/vendor/lib/libchromatix_imx132_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx132_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx214_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx214_hfr_120.so
0644 0 0 system/vendor/lib/libchromatix_imx214_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_imx214_video_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx214_video_hdr_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx214_video_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx215_common.so
0644 0 0 system/vendor/lib/libchromatix_imx215_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx215_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_imx219_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx219_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx219_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx224_common.so
0644 0 0 system/vendor/lib/libchromatix_imx224_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx224_hfr_120.so
0644 0 0 system/vendor/lib/libchromatix_imx224_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_imx224_video_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx224_video_hdr_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx224_video_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx225_common.so
0644 0 0 system/vendor/lib/libchromatix_imx225_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx225_hfr_120.so
0644 0 0 system/vendor/lib/libchromatix_imx225_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_imx225_video_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx225_video_hdr_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx225_video_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx226_common.so
0644 0 0 system/vendor/lib/libchromatix_imx226_default_video.so
0644 0 0 system/vendor/lib/libchromatix_imx226_hfr_120.so
0644 0 0 system/vendor/lib/libchromatix_imx226_preview.so
0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_imx226_video_hdr.so
0644 0 0 system/vendor/lib/libchromatix_imx226_video_hdr_uhd.so
0644 0 0 system/vendor/lib/libchromatix_imx226_video_uhd.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_common.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_default_video.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_hfr.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_liveshot.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_preview.so
0644 0 0 system/vendor/lib/libchromatix_ov4689_zsl.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_common.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_default_video.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_hfr_120fps.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_preview.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot_hdr.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot_w.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_hdr.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_hdr_uhd.so
0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_uhd.so
0644 0 0 system/vendor/lib/libmmcamera2_c2d_module.so
0644 0 0 system/vendor/lib/libmmcamera2_cpp_module.so
0644 0 0 system/vendor/lib/libmmcamera2_frame_algorithm.so
0644 0 0 system/vendor/lib/libmmcamera2_iface_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_imglib_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_isp_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_pproc_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_q3a_special.so
0644 0 0 system/vendor/lib/libmmcamera2_sensor_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_stats_algorithm.so
0644 0 0 system/vendor/lib/libmmcamera2_stats_modules.so
0644 0 0 system/vendor/lib/libmmcamera2_vpe_module.so
0644 0 0 system/vendor/lib/libmmcamera_hdr_gb_lib.so
0644 0 0 system/vendor/lib/libmmcamera_hdr_lib.so
0644 0 0 system/vendor/lib/libmmcamera_imx132.so
0644 0 0 system/vendor/lib/libmmcamera_imx134.so
0644 0 0 system/vendor/lib/libmmcamera_imx135.so
0644 0 0 system/vendor/lib/libmmcamera_imx214.so
0644 0 0 system/vendor/lib/libmmcamera_imx215.so
0644 0 0 system/vendor/lib/libmmcamera_imx219.so
0644 0 0 system/vendor/lib/libmmcamera_imx224.so
0644 0 0 system/vendor/lib/libmmcamera_imx225.so
0644 0 0 system/vendor/lib/libmmcamera_imx226.so
0644 0 0 system/vendor/lib/libmmcamera_ofilm_oty5f03_eeprom.so
0644 0 0 system/vendor/lib/libmmcamera_ov4689.so
0644 0 0 system/vendor/lib/libmmcamera_s5k3m2.so
0644 0 0 system/vendor/lib/libmmcamera_sunny_p12v01m_eeprom.so
0644 0 0 system/vendor/lib/libmmcamera_sunny_p5v23c_eeprom.so
0644 0 0 system/vendor/lib/libmmcamera_sunny_q8v18a_eeprom.so
0644 0 0 system/vendor/lib/libmmcamera_tintless_algo.so
0644 0 0 system/vendor/lib/libmmcamera_tintless_bg_pca_algo.so
0644 0 0 system/vendor/lib/libmmcamera_tuning.so
0644 0 0 system/vendor/lib/libmmcamera_wavelet_lib.so
0644 0 0 system/vendor/lib/libmmcamera_x4_s5k3m2_eeprom.so
0644 0 0 system/vendor/lib/libmmcamera_x5_imx214_eeprom.so
0644 0 0 system/vendor/lib/libmmjpeg.so
0644 0 0 system/vendor/lib/liboemcamera.so
```
