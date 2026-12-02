# AzaharPlus Mask Build（改包名 + 遮罩保留版）

把 **Azahar Plus**（Lime3DS/`io.github.lime3ds.android` + LSPatch 模块 `com.eagle.emulator` 提供「遮罩 & 字体」）
重新打包为**独立包名** `io.github.lime3dsplus.app`（显示名 **Lime3DS Plus**），可与原版共存。

> 起因：原版包名会被某些前端/识别库误判为官方 Azahar；本仓库记录完整的重打包方法。

## 重打包做了哪些事（缺一不可）

| 位置 | 改动 | 为什么 |
|---|---|---|
| `AndroidManifest.xml` | `package` → 新包名；`android:label` → `Lime3DS Plus` | 换名/共存 |
| `resources.arsc`（外层 APK） | 资源表包名 → 新包名 | `getIdentifier(name,type,pkg)` 才能查到宿主资源 |
| `assets/lspatch/origin.apk!resources.arsc` | 同上 | App 运行时用的是这份资源表（**关键**，不改则遮罩菜单项消失） |
| `assets/lspatch/modules/com.eagle.emulator.apk` | 包名字符串替换 + `switch(packageName.hashCode())` 的 case 常量改成 `hash(新包名)`，并重算 DEX 校验和 | 模块靠 `packageName` 分支决定是否注入遮罩（**关键**） |
| 签名 | APK Signature Scheme **v2**，RSA 2048 自签 | 重打包必须重签 |
| zip 对齐 | `assets/lspatch/so/**/*.so` **4096 字节对齐** | LSPatch 的 `liblspatch.so` 需 `dlopen`，不对齐会 `UnsatisfiedLinkError` |

## 遮罩图片放哪

```
/sdcard/Android/data/io.github.lime3dsplus.app/files/overlay/
    original/  single_screen/  large_screen/  side_screen/  hybrid_screen/  custom_layout/
        每个目录里：default.png（1920x1080）、game/<游戏名>.png、group/
```

从原版迁移：

```bash
adb shell mkdir -p /sdcard/Android/data/io.github.lime3dsplus.app/files
adb shell cp -r /sdcard/Android/data/io.github.lime3ds.android/files/overlay \
                 /sdcard/Android/data/io.github.lime3dsplus.app/files/
adb shell chmod -R 777 /sdcard/Android/data/io.github.lime3dsplus.app/files/overlay
```

## 构建

见 `scripts/`：

| 脚本 | 作用 |
|---|---|
| `stage2.py` | 改 manifest / arsc 包名；修补 LSPatch 模块（字符串 + switch 常量 + DEX 校验和） |
| `patch_origin.py` | 修补 `assets/lspatch/origin.apk` 内的 `resources.arsc` 包名 |
| `apksign_core.py` | 纯 Python 的 RSA 密钥生成 / X.509 自签证书 / PKCS#1 签名 |
| `sign_v2b.py` | 生成 APK Signature Scheme v2 签名块 |
| `axml2.py` | 二进制 `AndroidManifest.xml` 解析与修改 |

用法（需要原版 `base.apk` 作为输入）：

```bash
python scripts/stage2.py          # -> stage1.zip
python scripts/patch_origin.py    # 修补 origin.apk 内的资源表
python scripts/sign_v2b.py        # -> 签名后的 APK
```

## 已知限制

- **从第三方启动器（如游典/Freedeck）启动会报 `Invalid application format`**：这些启动器传的是自家 `content://` provider URI，App 只认 `externalstorage` 文档 URI，只能退化成 fd 流式读取，`.cia` 需要随机访问因此失败。
  解决办法：从 App 自己的游戏列表启动，或把游戏「安装」到 NAND 后用任意内核启动。

## 版权

- Azahar / Lime3DS / Citra 为 GPL 项目，版权归原作者
- 遮罩模块 `com.eagle.emulator` 为第三方作品，本仓库**不重新分发其源码**，只说明重打包所需的最小二进制修改
