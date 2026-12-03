"""Pinned, public release metadata. No device-specific data belongs here."""

_UBOOT_SOURCE = "https://github.com/naoki66/uboot-an758x/tree/v2026.10.23"
_UBOOT_DOWNLOAD = "https://github.com/naoki66/uboot-an758x/releases/download/v2026.10.23/"
_FIRMWARE_NAME = (
    "immortalwrt-naoki66-20261129-98f6bc3a-airoha-an7581-"
    "gemtek_xg2010g-ubi-squashfs-sysupgrade.itb"
)

PROFILE = {
    "id": "naoki66-20261129",
    "model": "Gemtek XG2010G",
    "board_name": "gemtek,xg2010g-ubi",
    "ram_bytes": 1073741824,
    "flash_bytes": 536870912,
    "stock_kernel": "5.4.55",
    "stock_firmware": "XG2010G_fw_1.0.0.13",
    "uboot_version": "U-Boot 2026.10-ga4bdf508863e (Oct 23 2026 - 08:03:42 +0000)",
    "firmware_version": "20261129-98f6bc3a",
    "artifacts": {
        "installer": {
            "filename": "an758x-stock2ubi",
            "size": 1014744,
            "sha256": "a4e08ab8df5c0f12e314b885ab2280b19cd702fe0d371e8fe5fb20b466334f41",
            "url": "https://github.com/pbs05/an758x-stock2ubi/releases/download/v0.1.14/an758x-stock2ubi",
            "source": "https://github.com/pbs05/an758x-stock2ubi/tree/v0.1.14",
            "license": "GPL-2.0-only; see upstream Cargo.toml and source files",
            "license_url": "https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/Cargo.toml",
        },
        "bl2": {
            "filename": "an7581-gemtek-xg2010g-preloader.bin",
            "size": 113664,
            "sha256": "0c73e8779ccca5292946479b63e2dbe8e27c2f9114e8f4de7f8b0f54e205ac43",
            "url": _UBOOT_DOWNLOAD + "an7581-gemtek-xg2010g-preloader.bin",
            "source": _UBOOT_SOURCE,
            "license": "TF-A BSD-3-Clause with component-specific licenses; see upstream source",
            "license_url": "https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/tf-a/docs/license.rst",
        },
        "fip": {
            "filename": "an7581-gemtek-xg2010g-bl31-u-boot.fip",
            "size": 334848,
            "sha256": "27c2cbe4763d71122f0da83eae1793078542dd6a7caedc3450456e4496e75d90",
            "url": _UBOOT_DOWNLOAD + "an7581-gemtek-xg2010g-bl31-u-boot.fip",
            "source": _UBOOT_SOURCE,
            "license": "U-Boot GPL-2.0 and TF-A BSD-3-Clause, with component-specific licenses",
            "license_url": "https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/Licenses/README",
        },
        "firmware": {
            "filename": _FIRMWARE_NAME,
            "size": 48325806,
            "sha256": "847440487611bba4a811684cff25db3b0b6bd7f7e082513fcc2cbc93f64ea8e8",
            "url": "https://github.com/naoki66/ImmortalWrt-for-Gemtek-brightspeed/releases/download/20261129/" + _FIRMWARE_NAME,
            "source": "https://github.com/naoki66/ImmortalWrt-for-Gemtek-brightspeed/tree/20261129",
            "license": "ImmortalWrt GPL-2.0-only; firmware packages have additional individual licenses",
            "license_url": "https://github.com/naoki66/ImmortalWrt-for-Gemtek-brightspeed/blob/20261129/COPYING",
        },
    },
}
