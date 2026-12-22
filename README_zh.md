# 小米 10S（	hyme）— Linux 4.19.113 内核源码（凌星澎湃 OS4）

[English](README.md) | [中文说明](README_zh.md)

本仓库为 **小米 10S（	hyme / M2102J2SC）** 澎湃 OS4（Android 17，严格 SELinux Enforcing）所使用的 **Linux 4.19.113** 官方基线修改内核源码。

## 分支说明
| 分支 | 说明 |
|---|---|
| `main` | 通用基线（无 Root / Magisk / FolkPatch） |
| `sukisu-nova` | **SukiSU-Nova #57** + **SUSFS v2.4.0**（已补齐 `ksu_handle_sys_read` 与带白名单校验的 `sucompat` 用户态指针 hook） |
| `resukisu` | **ReSukiSU v4.2.0-rc1**（手动 hook） |
| `kernelsu` | **KernelSU v3.3.1** |

## 编译示例（ARM64 + Clang 14）
```bash
export LC_ALL=C TARGET_PRODUCT=thyme LOCALVERSION='' \
       KBUILD_BUILD_USER=lingxing KBUILD_BUILD_HOST=lingxing-a17
make O=out ARCH=arm64 CC=clang-14 \
     CROSS_COMPILE=aarch64-linux-gnu- \
     CROSS_COMPILE_ARM32=arm-linux-gnueabi- \
     GCC_TOOLCHAIN_DIR=/usr/aarch64-linux-gnu/bin/ \
     HOSTCC=gcc HOSTCXX=g++ HOSTCFLAGS=-fcommon \
     KCFLAGS=-Wno-error=unused-but-set-variable \
     -j$(nproc) Image
```

## 许可证
Linux 内核源码遵循 **GPL-2.0** 协议。