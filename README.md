# Xiaomi 10S (	hyme) — Kernel 4.19.113 (LingXing HyperOS 4)

[English](README.md) | [中文说明](README_zh.md)

Modified official Linux **4.19.113** kernel source for **Xiaomi 10S (	hyme / M2102J2SC)** running HyperOS 4 (Android 17, Enforcing).

## Branches
| Branch | Description |
|---|---|
| `main` | Common baseline (No Root / Magisk / FolkPatch) |
| `sukisu-nova` | **SukiSU-Nova #57** + **SUSFS v2.4.0** (includes `ksu_handle_sys_read` and allowlisted `sucompat` user-pointer hooks) |
| `resukisu` | **ReSukiSU v4.2.0-rc1** (manual hooks) |
| `kernelsu` | **KernelSU v3.3.1** |

## Build Example (ARM64 + Clang 14)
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

## License
Linux kernel source is licensed under **GPL-2.0**.