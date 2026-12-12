# 一加 9R CN605 启动诊断与 r2 对照

范围限定为 LE2100、OnePlus9R、`LE2100_14.0.0.605(CN01)`、单 boot。旧 35345 两版和 01 的失败记录分开判断。目前没有本地对齐版本的云编结果或真机结论。无需重试旧镜像。

## 作者实际记录了什么

[故障记录](https://github.com/daxiaamu/ReSukiSU-OnePlus-Legacy/blob/v0.1.0-r2/docs/oneplus-9r-boot-failure.md)提到通过 ADB 核对系统版本。四次 `system_server` 看门狗的主线程都在 `SoundTriggerModule.attachToHal` 路径。pstore 另有内核初始化和 Zygote 重复退出信息，部分内容损坏。上一轮 logcat 未取到。作者保留了原始日志，没有在该文档中给出抓取命令或四份栈的存放位置。

[证书对照](https://github.com/daxiaamu/ReSukiSU-OnePlus-Legacy/blob/v0.1.0-r2/docs/module-signing.md)中，失败版开启强制模块验签，只内建新生成的签名证书。模块列表为空，声卡缺失，系统服务反复重启。只换回原厂公开证书的诊断版本能启动。[最终 r2 记录](https://github.com/daxiaamu/ReSukiSU-OnePlus-Legacy/blob/v0.1.0-r2/docs/device-validation/oneplus-9r-coloros-r2.json)为临时启动完成、加载 34 个模块、存在声卡。34 只代表当时的观测值。

## 可复用的只读检查

以下是按 Android 14 机制整理的等效方法。仅在已授权电脑上使用。若 ADB 未上线或显示 unauthorized，不能靠这些命令获取现场。先用 `adb devices -l` 选择序列号，以下示例在 Windows CMD 中运行。核实前三项输出与本页机型、代号及完整版本一致，再继续。

```bat
set "SN=替换为目标序列号"
adb -s "%SN%" shell getprop ro.product.model
adb -s "%SN%" shell getprop ro.product.device
adb -s "%SN%" shell getprop ro.build.display.id
```

卡动画且 ADB 已在线时，优先保存当轮缓冲区。以下命令只在电脑创建独立目录。保留原始输出，先不要只过滤音频关键字。最后一次启动 ID 与第一次不同时，要分开分析。

```bat
set "OUT=E:\codex-store\9r-logs-%RANDOM%-%RANDOM%"
mkdir "%OUT%"
adb -s "%SN%" shell cat /proc/sys/kernel/random/boot_id > "%OUT%\boot-id-start.txt" 2>&1
adb -s "%SN%" logcat -b all -d -v threadtime > "%OUT%\logcat.txt" 2>&1
adb -s "%SN%" shell getprop sys.boot_completed > "%OUT%\completed.txt" 2>&1
adb -s "%SN%" shell cat /proc/modules > "%OUT%\modules.txt" 2>&1
adb -s "%SN%" shell cat /proc/asound/cards > "%OUT%\cards.txt" 2>&1
adb -s "%SN%" shell dumpsys dropbox --print system_server_watchdog > "%OUT%\watchdog.txt" 2>&1
adb -s "%SN%" shell cat /proc/sys/kernel/random/boot_id > "%OUT%\boot-id-end.txt" 2>&1
```

如果恢复后才连上，另建一个目录。优先检查 `dumpsys dropbox --print system_server_watchdog` 留存的历史栈，再用 `adb -s "%SN%" shell ls -l /sys/fs/pstore` 查看是否有文件。仅在有权限且文件存在时读取对应条目，例如 `adb -s "%SN%" shell cat /sys/fs/pstore/console-ramoops-0`。检查时间、内核版本和上下文。当前启动的模块列表和声卡状态不能代表失败那一轮。权限不足、服务未启动、日志已轮转或格式化都可能造成记录缺失。日志可能包含个人信息，请只分享脱敏后的相关段落。

Android 14 的 [Watchdog](https://github.com/aosp-mirror/platform_frameworks_base/blob/android-14.0.0_r1/services/core/java/com/android/server/Watchdog.java#L851-L872) 会尝试把故障写入系统 DropBox。[DropBoxManagerService](https://github.com/aosp-mirror/platform_frameworks_base/blob/android-14.0.0_r1/services/core/java/com/android/server/DropBoxManagerService.java#L608-L625) 支持按标签查询。[logcat 文档](https://developer.android.com/tools/logcat)说明了环形缓冲区的限制。

## 本机如何判读

- 若日志出现 `init_user0_failed`，检查同轮 `vdc`、`vold`、`fscrypt`、`keystore2` 与 `/data` 的首个错误和退出码。单凭该标志无法判定数据损坏。01 曾出现此标记。
- 若已到 `system_server`，对齐看门狗主线程、Zygote 重启、模块加载错误和声卡状态。若出现 `SoundTrigger`，还要寻找此前的第一条 HAL 或驱动错误。
- 旧 35345 的 `CONFIG_MODULE_SIG=y`、`CONFIG_MODULE_SIG_FORCE=n`。在[该版内核](https://github.com/OnePlusOSS/android_kernel_oneplus_sm8250/blob/98d452cade9cddef5472fe96e878eebd5a3f61f7/kernel/module.c#L2819-L2847)中，非强制模式只对 `-ENOKEY` 放行。尚无旧失败现场的运行时强制状态和拒载记录。不要把作者的结论套用到 35345。

## 独立构建的范围

专用流程固定[参考仓库 r2](https://github.com/daxiaamu/ReSukiSU-OnePlus-Legacy/tree/6b5dab134488e8dd2ad3a3124ec190615ada1951)的内核、厂商源码、原机配置、Clang 14、GNU ld 2.38、厂商兼容补丁和 27 条 protobuf 消息布局。保留强制模块验签，增加 CN605 原厂公开证书，并检查最终 Image 证书表和 41 份参考模块涉及的 976 个不同内核符号 CRC。公钥来自已核对的原厂 Image。未更改手机上的模块。

该对照不含 ReSukiSU、Pro 或 SUSFS。保留原厂安全特性，不采用参考项目的安全选项覆盖。GSI 使用生成的 CRC，并检查兼容编辑前后 `.text` 不变。目标只输出裸 Image 和校验材料。成功构建仍需与真机验证分开记录。
