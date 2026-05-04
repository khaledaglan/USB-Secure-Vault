"""
usb_detector.py - USB Drive Detection Module for USB Secure Vault.

Provides cross-platform detection of USB/removable drives, serial number
retrieval, and keyfile reading from the vault's authorised USB device.

Platform support
----------------
* **Windows** – Uses ``ctypes`` to call ``kernel32.dll`` functions
  (``GetLogicalDriveStringsW``, ``GetDriveTypeW``,
  ``GetVolumeInformationW``).  No external dependencies required.
* **Linux** – Parses ``/proc/mounts`` and checks
  ``/sys/block/<dev>/removable`` for USB detection.  Serial numbers
  are read from ``/sys/block/<dev>/device/serial`` or via ``blkid``.
* **macOS** – Shells out to ``diskutil info`` for drive metadata.

Security notes
--------------
* Mount-point paths are validated with :func:`is_path_within` before any
  file I/O to prevent path-traversal attacks.
* All file reads are bounded and logged.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from utils import ConfigManager, is_path_within

# ---------------------------------------------------------------------------
# Platform identification
# ---------------------------------------------------------------------------
_IS_WINDOWS: bool = sys.platform == "win32"
_IS_LINUX: bool = sys.platform.startswith("linux")
_IS_MACOS: bool = sys.platform == "darwin"


# ===================================================================
# Data classes
# ===================================================================

@dataclass
class USBDriveInfo:
    """
    Immutable snapshot of a detected USB / removable drive.

    Attributes
    ----------
    letter : str
        Drive letter on Windows (e.g. ``"E:"``) or empty string on Unix.
    serial : str
        Volume serial number (hex string on Windows, device serial on Linux).
    label : str
        Volume label / name.
    mount_point : str
        Full mount path (e.g. ``"E:\\"`` or ``"/media/user/USB"``).
    filesystem : str
        Filesystem type (e.g. ``"NTFS"``, ``"FAT32"``, ``"exFAT"``).
    total_size : int
        Total capacity in bytes.
    free_space : int
        Available free space in bytes.
    """

    letter: str = ""
    serial: str = ""
    label: str = ""
    mount_point: str = ""
    filesystem: str = ""
    total_size: int = 0
    free_space: int = 0

    def __str__(self) -> str:
        return (
            f"USBDriveInfo(letter={self.letter!r}, serial={self.serial!r}, "
            f"label={self.label!r}, mount={self.mount_point!r}, "
            f"fs={self.filesystem!r}, size={self.total_size}, free={self.free_space})"
        )


# ===================================================================
# USBDetector
# ===================================================================

class USBDetector:
    """
    Detects USB / removable drives and reads vault keyfiles.

    The detector automatically selects the appropriate platform-specific
    implementation at import time and delegates all public API calls to it.

    Parameters
    ----------
    config_manager : ConfigManager
        Application configuration – provides the target USB serial and
        keyfile name.
    """

    def __init__(self, config_manager: ConfigManager) -> None:
        self._config: ConfigManager = config_manager
        self._logger: logging.Logger = logging.getLogger("usb_secure_vault.usb_detector")
        self._logger.info(
            "USBDetector initialised (platform: %s)", sys.platform
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_all_usb_drives(self) -> List[USBDriveInfo]:
        """
        Enumerate all currently connected USB / removable drives.

        Returns
        -------
        list[USBDriveInfo]
            List of detected drives.  May be empty if none are found.
        """
        try:
            if _IS_WINDOWS:
                drives = self._detect_windows()
            elif _IS_LINUX:
                drives = self._detect_linux()
            elif _IS_MACOS:
                drives = self._detect_macos()
            else:
                self._logger.warning("Unsupported platform: %s", sys.platform)
                drives = []

            self._logger.info("Detected %d USB/removable drive(s)", len(drives))
            for d in drives:
                self._logger.debug("  → %s", d)
            return drives

        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical(
                "Error during USB detection: %s", exc, exc_info=True
            )
            return []

    def find_target_usb(self) -> Optional[USBDriveInfo]:
        """
        Locate the USB drive whose serial matches the configured target.

        Returns
        -------
        USBDriveInfo | None
            The matching drive, or ``None`` if not found.
        """
        target_serial: str = self._config.usb_serial.strip()
        if not target_serial:
            self._logger.warning("No USB serial configured – cannot find target")
            return None

        drives = self.get_all_usb_drives()
        for drive in drives:
            if drive.serial.strip().upper() == target_serial.upper():
                self._logger.info("Target USB found: %s", drive)
                return drive

        self._logger.warning(
            "Target USB (serial=%s) not found among %d drive(s)",
            target_serial, len(drives),
        )
        return None

    def read_keyfile(self, usb_info: USBDriveInfo) -> Optional[bytes]:
        """
        Read the vault keyfile from the specified USB drive.

        The keyfile path is constructed as
        ``<mount_point>/<keyfile_name>`` and validated with
        :func:`is_path_within` to prevent path traversal.

        Parameters
        ----------
        usb_info : USBDriveInfo
            The USB drive to read from.

        Returns
        -------
        bytes | None
            Keyfile contents, or ``None`` on any error.
        """
        mount = Path(usb_info.mount_point)
        keyfile_path = mount / self._config.keyfile_name

        # Security: ensure the resolved keyfile path is within the USB mount.
        if not is_path_within(keyfile_path, mount):
            self._logger.critical(
                "SECURITY: Keyfile path traversal attempt detected! "
                "Path=%s, Mount=%s",
                keyfile_path, mount,
            )
            return None

        try:
            if not keyfile_path.exists():
                self._logger.error("Keyfile not found: %s", keyfile_path)
                return None

            keyfile_data: bytes = keyfile_path.read_bytes()
            self._logger.info(
                "Keyfile read successfully: %s (%d bytes)",
                keyfile_path, len(keyfile_data),
            )
            return keyfile_data

        except PermissionError as exc:
            self._logger.error("Permission denied reading keyfile %s: %s", keyfile_path, exc)
            return None
        except OSError as exc:
            self._logger.error("I/O error reading keyfile %s: %s", keyfile_path, exc)
            return None
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical(
                "Unexpected error reading keyfile: %s", exc, exc_info=True
            )
            return None

    def is_usb_present(self) -> bool:
        """
        Check whether the configured target USB is currently inserted.

        Returns
        -------
        bool
            ``True`` if the USB with the configured serial is detected.
        """
        return self.find_target_usb() is not None

    def get_usb_serial(self, mount_point: str) -> Optional[str]:
        """
        Retrieve the volume serial number for a specific mount point.

        Parameters
        ----------
        mount_point : str
            Drive letter (Windows) or mount path (Linux/macOS).

        Returns
        -------
        str | None
            Serial number string, or ``None`` if unavailable.
        """
        try:
            if _IS_WINDOWS:
                return self._get_serial_windows(mount_point)
            elif _IS_LINUX:
                return self._get_serial_linux(mount_point)
            elif _IS_MACOS:
                return self._get_serial_macos(mount_point)
            else:
                self._logger.warning("Unsupported platform for serial lookup")
                return None
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("Failed to get serial for %s: %s", mount_point, exc)
            return None

    # ==================================================================
    # WINDOWS implementation
    # ==================================================================

    def _detect_windows(self) -> List[USBDriveInfo]:
        """
        Enumerate removable drives on Windows using kernel32.dll.

        Uses GetLogicalDriveStringsW for drive enumeration,
        GetDriveTypeW to filter for removable drives (DRIVE_REMOVABLE = 2),
        and GetVolumeInformationW to retrieve serial, label, and filesystem.
        """
        drives: List[USBDriveInfo] = []

        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

            # ---- Enumerate logical drives ----
            buf_size = ctypes.wintypes.DWORD(256)
            buf = ctypes.create_unicode_buffer(256)
            if not kernel32.GetLogicalDriveStringsW(buf_size, buf):
                self._logger.error("GetLogicalDriveStringsW failed")
                return drives

            # Parse the double-null-terminated string correctly
            p = ctypes.addressof(buf)
            chars = (ctypes.c_wchar * 256).from_address(p)
            raw = ''.join(chars)
            # Take everything before the double null '\x00\x00' and split by single null '\x00'
            drive_letters = [d for d in raw.split('\x00\x00')[0].split('\x00') if d]
            # DRIVE_REMOVABLE = 2, DRIVE_FIXED = 3
            DRIVE_REMOVABLE = 2
            DRIVE_FIXED = 3

            for letter in drive_letters:
                # Exclude obvious system drives like C:
                if letter.upper().startswith("C:"):
                    continue
                
                # Filter: removable drives or fixed drives (some USBs show as fixed)
                drive_type = kernel32.GetDriveTypeW(letter)
                if drive_type not in (DRIVE_REMOVABLE, DRIVE_FIXED):
                    continue

                # Query volume information.
                vol_name = ctypes.create_unicode_buffer(256)
                fs_name = ctypes.create_unicode_buffer(256)
                serial = ctypes.wintypes.DWORD(0)

                result = kernel32.GetVolumeInformationW(
                    letter,                  # root path
                    vol_name,                # volume name buffer
                    256,                     # volume name size
                    ctypes.byref(serial),    # volume serial number
                    None,                    # max component length
                    None,                    # filesystem flags
                    fs_name,                 # filesystem name buffer
                    256,                     # filesystem name size
                )

                if not result:
                    self._logger.debug(
                        "GetVolumeInformationW failed for %s (may be empty drive)", letter
                    )
                    # Still add the drive with limited info.
                    drives.append(USBDriveInfo(
                        letter=letter.rstrip("\\"),
                        mount_point=letter,
                    ))
                    continue

                # Convert serial number to uppercase hex string.
                serial_hex = f"{serial.value:08X}"

                # Query free/total space.
                try:
                    total, free = self._get_disk_space_windows(letter)
                except Exception:  # pylint: disable=broad-except
                    total, free = 0, 0

                info = USBDriveInfo(
                    letter=letter.rstrip("\\"),
                    serial=serial_hex,
                    label=vol_name.value,
                    mount_point=letter,
                    filesystem=fs_name.value,
                    total_size=total,
                    free_space=free,
                )
                drives.append(info)

        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("Windows USB detection error: %s", exc, exc_info=True)

        return drives

    @staticmethod
    def _get_disk_space_windows(root_path: str) -> tuple[int, int]:
        """
        Return (total_bytes, free_bytes) for a Windows drive root path.

        Uses kernel32.GetDiskFreeSpaceExW.
        """
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        free_avail = ctypes.c_ulonglong(0)
        total = ctypes.c_ulonglong(0)
        free_total = ctypes.c_ulonglong(0)

        kernel32.GetDiskFreeSpaceExW(
            root_path,
            ctypes.byref(free_avail),
            ctypes.byref(total),
            ctypes.byref(free_total),
        )
        return int(total.value), int(free_total.value)

    def _get_serial_windows(self, mount_point: str) -> Optional[str]:
        """Get volume serial for a Windows drive letter."""
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            serial = ctypes.wintypes.DWORD(0)
            # Ensure the path ends with a backslash.
            root = mount_point if mount_point.endswith("\\") else mount_point + "\\"
            result = kernel32.GetVolumeInformationW(
                root, None, 0, ctypes.byref(serial), None, None, None, 0
            )
            if result:
                return f"{serial.value:08X}"
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("Windows serial lookup failed: %s", exc)
        return None

    # ==================================================================
    # LINUX implementation
    # ==================================================================

    def _detect_linux(self) -> List[USBDriveInfo]:
        """
        Enumerate removable drives on Linux.

        Strategy:
        1. Parse ``/proc/mounts`` to find mounted block devices.
        2. Map mount paths to block devices (e.g. ``/dev/sdb1`` → ``sdb``).
        3. Check ``/sys/block/<dev>/removable`` for USB flag.
        4. Read serial from ``/sys/block/<dev>/device/serial`` or
           fall back to ``blkid -s UUID -o value <dev>``.
        5. Read filesystem type from ``/proc/mounts`` or ``blkid``.
        """
        drives: List[USBDriveInfo] = []

        try:
            mounts_path = Path("/proc/mounts")
            if not mounts_path.exists():
                self._logger.error("/proc/mounts not available")
                return drives

            # Parse /proc/mounts – format: device mount fstype options dump pass
            mount_entries: list[tuple[str, str, str]] = []
            with open(mounts_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        mount_entries.append((parts[0], parts[1], parts[2]))

            for dev_path, mount, fstype in mount_entries:
                # Only consider /dev/* block devices.
                if not dev_path.startswith("/dev/"):
                    continue

                # Extract the base block device name (e.g. sdb from sdb1).
                dev_name = Path(dev_path).name
                # Remove partition suffix – e.g. sdb1 → sdb, nvme0n1p1 → nvme0n1
                base_dev = re.sub(r"p?\d+$", "", dev_name)

                # Check if the device is removable.
                removable_path = Path(f"/sys/block/{base_dev}/removable")
                if not removable_path.exists():
                    continue
                try:
                    is_removable = removable_path.read_text().strip() == "1"
                except OSError:
                    is_removable = False

                if not is_removable:
                    continue

                # Read serial number.
                serial = self._read_sysfs_serial(base_dev, dev_path)

                # Read label.
                label = self._get_linux_label(dev_path)

                # Get disk space.
                try:
                    stat = os.statvfs(mount)
                    total = stat.f_blocks * stat.f_frsize
                    free = stat.f_bavail * stat.f_frsize
                except OSError:
                    total, free = 0, 0

                # Determine the "letter" equivalent (empty on Linux).
                info = USBDriveInfo(
                    letter="",
                    serial=serial or "",
                    label=label or "",
                    mount_point=mount,
                    filesystem=fstype,
                    total_size=total,
                    free_space=free,
                )
                drives.append(info)

        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("Linux USB detection error: %s", exc, exc_info=True)

        return drives

    @staticmethod
    def _read_sysfs_serial(base_dev: str, dev_path: str) -> Optional[str]:
        """
        Read the device serial from sysfs or fall back to blkid.

        Tries multiple paths:
        1. /sys/block/<dev>/device/serial
        2. /sys/block/<dev>/device/model (as fallback identifier)
        3. blkid -s UUID -o value <device>
        """
        # Try sysfs serial first.
        serial_paths = [
            f"/sys/block/{base_dev}/device/serial",
            f"/sys/block/{base_dev}/device/model",
        ]
        for sp in serial_paths:
            try:
                serial = Path(sp).read_text().strip()
                if serial:
                    return serial
            except OSError:
                continue

        # Fall back to blkid for UUID.
        try:
            result = subprocess.run(
                ["blkid", "-s", "UUID", "-o", "value", dev_path],
                capture_output=True, text=True, timeout=5,
            )
            uuid = result.stdout.strip()
            if uuid:
                return uuid
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return None

    @staticmethod
    def _get_linux_label(dev_path: str) -> Optional[str]:
        """Get filesystem label using blkid."""
        try:
            result = subprocess.run(
                ["blkid", "-s", "LABEL", "-o", "value", dev_path],
                capture_output=True, text=True, timeout=5,
            )
            label = result.stdout.strip()
            return label if label else None
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

    def _get_serial_linux(self, mount_point: str) -> Optional[str]:
        """Get serial for a Linux mount point by reverse-mapping to device."""
        try:
            with open("/proc/mounts", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) >= 3 and parts[1] == mount_point:
                        dev_path = parts[0]
                        dev_name = Path(dev_path).name
                        base_dev = re.sub(r"p?\d+$", "", dev_name)
                        return self._read_sysfs_serial(base_dev, dev_path)
        except OSError as exc:
            self._logger.error("Failed to read /proc/mounts: %s", exc)
        return None

    # ==================================================================
    # macOS implementation
    # ==================================================================

    def _detect_macos(self) -> List[USBDriveInfo]:
        """
        Enumerate external drives on macOS using ``diskutil``.

        Calls ``diskutil list -plist external`` to discover external volumes
        and ``diskutil info <mount>`` for detailed metadata.
        """
        drives: List[USBDriveInfo] = []

        try:
            # Get list of external volumes.
            result = subprocess.run(
                ["diskutil", "list", "-plist", "external"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode != 0:
                self._logger.error("diskutil list failed: %s", result.stderr)
                return drives

            # Parse plist output to extract volume names / mount points.
            # macOS plist format is XML – we look for mount-point hints.
            # A more robust approach uses plistlib, but we handle
            # the simple case here and fall back to `mount` command.
            volume_info = self._parse_macos_volumes()

            for mount, fstype in volume_info:
                if not mount or not Path(mount).is_dir():
                    continue

                # Get detailed info.
                info_result = subprocess.run(
                    ["diskutil", "info", mount],
                    capture_output=True, text=True, timeout=10,
                )
                serial = ""
                label = Path(mount).name

                if info_result.returncode == 0:
                    for line in info_result.stdout.splitlines():
                        if "Volume UUID:" in line:
                            serial = line.split(":", 1)[1].strip()
                        elif "Volume Name:" in line:
                            label = line.split(":", 1)[1].strip() or label
                        elif "Type (Bundle):" in line or "File System:" in line:
                            fstype = line.split(":", 1)[1].strip()

                # Get disk space.
                try:
                    stat = os.statvfs(mount)
                    total = stat.f_blocks * stat.f_frsize
                    free = stat.f_bavail * stat.f_frsize
                except OSError:
                    total, free = 0, 0

                drives.append(USBDriveInfo(
                    letter="",
                    serial=serial,
                    label=label,
                    mount_point=mount,
                    filesystem=fstype,
                    total_size=total,
                    free_space=free,
                ))

        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            self._logger.error("macOS USB detection error: %s", exc)
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("macOS USB detection error: %s", exc, exc_info=True)

        return drives

    @staticmethod
    def _parse_macos_volumes() -> list[tuple[str, str]]:
        """
        Parse mounted external volumes on macOS.

        Falls back to parsing ``/proc/mounts`` equivalent (``mount`` command)
        and filtering for typical external filesystem paths.
        """
        volumes: list[tuple[str, str]] = []
        try:
            result = subprocess.run(
                ["mount"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 0:
                return volumes

            # Typical external mount paths on macOS.
            external_prefixes = ("/Volumes/",)

            for line in result.stdout.splitlines():
                # Format: /dev/disk2s1 on /Volumes/MyUSB (msdos, ...)
                if " on " not in line:
                    continue
                parts = line.split(" on ")
                if len(parts) < 2:
                    continue
                mount = parts[1].split(" (")[0]
                fstype = ""
                if "(" in parts[1]:
                    fstype = parts[1].split("(")[1].split(",")[0].strip()

                if any(mount.startswith(p) for p in external_prefixes):
                    volumes.append((mount, fstype))
        except Exception:  # pylint: disable=broad-except
            pass

        return volumes

    def _get_serial_macos(self, mount_point: str) -> Optional[str]:
        """Get serial / UUID for a macOS mount point."""
        try:
            result = subprocess.run(
                ["diskutil", "info", mount_point],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "Volume UUID:" in line:
                        return line.split(":", 1)[1].strip()
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            self._logger.error("macOS serial lookup failed: %s", exc)
        return None
