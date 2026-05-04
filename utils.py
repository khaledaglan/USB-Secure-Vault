"""
utils.py - Helper Utilities Module for USB Secure Vault System.

Provides configuration management, logging setup, cryptographic helpers,
security utilities (path traversal prevention), file hashing, and
directory management. All functions use type hints and comprehensive
logging for security audit trails.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Global project directory – all other modules derive paths from this.
# ---------------------------------------------------------------------------
if getattr(sys, 'frozen', False):
    # Running as compiled PyInstaller executable (onedir)
    PROJECT_ROOT = Path(sys.executable).parent
else:
    # Running as a normal script
    PROJECT_ROOT = Path(__file__).resolve().parent

CONFIG_FILE: Path = PROJECT_ROOT / "config.json"

# Default configuration template used when config.json is missing or empty.
_DEFAULT_CONFIG: dict[str, Any] = {
    "protected_folder": "",
    "usb_serial": "",
    "keyfile_name": ".vault_key",
    "keyfile_size": 32,
    "use_password": False,
    "auto_lock_minutes": 5,
    "poll_interval_seconds": 2,
    "log_level": "INFO",
    "backup_dir": "./backups",
    "encryption_extension": ".enc",
    "max_retries": 3,
    "password_hash": "",  # PBKDF2-SHA256 hash stored as hex; empty = no password set
}


# ===================================================================
# Logging
# ===================================================================

def setup_logging(
    log_level: str = "INFO",
    log_dir: str = "logs",
) -> logging.Logger:
    """
    Configure application-wide logging with both file and console handlers.

    The file handler rotates daily and stores JSON-safe plain-text logs
    suitable for security auditing.  The console handler uses a coloured
    (where supported) compact format for operator feedback.

    Parameters
    ----------
    log_level : str
        Minimum log level – one of DEBUG, INFO, WARNING, ERROR, CRITICAL.
    log_dir : str
        Directory (relative to project root) where log files are stored.

    Returns
    -------
    logging.Logger
        Configured root logger for the vault application.
    """
    # Resolve the log directory relative to the project root.
    log_path: Path = PROJECT_ROOT / log_dir
    ensure_directory(log_path)

    # Create / retrieve the application logger.
    logger = logging.getLogger("usb_secure_vault")
    logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    # Avoid adding duplicate handlers when called multiple times (e.g. tests).
    if logger.handlers:
        return logger

    # ---- File handler --------------------------------------------------
    file_handler = logging.FileHandler(
        log_path / "vault.log",
        encoding="utf-8",
    )
    file_fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(funcName)s:%(lineno)d | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(file_fmt)
    file_handler.setLevel(logging.DEBUG)  # capture everything to file
    logger.addHandler(file_handler)

    # ---- Console handler -----------------------------------------------
    if sys.stdout is not None:
        console_handler = logging.StreamHandler(sys.stdout)
        console_fmt = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S",
        )
        console_handler.setFormatter(console_fmt)
        console_handler.setLevel(getattr(logging, log_level.upper(), logging.INFO))
        logger.addHandler(console_handler)

    logger.info("Logging initialised – level=%s, dir=%s", log_level, log_path)
    return logger


# ===================================================================
# Configuration Manager
# ===================================================================

class ConfigManager:
    """
    Loads, validates, and persists the vault configuration from ``config.json``.

    Every config key is exposed as a typed property with a sensible default
    so that the application can never crash due to a missing value.  Changes
    are written to disk immediately via :meth:`save`.

    Security notes
    --------------
    * Config is loaded once at construction; call :meth:`reload` to pick up
      external edits.
    * The password hash is stored as a hex-encoded PBKDF2-HMAC-SHA256 string.
      It is **never** logged or displayed.
    """

    def __init__(self, config_path: Optional[str | Path] = None) -> None:
        """
        Initialise the configuration manager.

        Parameters
        ----------
        config_path : str | Path | None
            Explicit path to ``config.json``.  When *None*, defaults to
            ``<project_root>/config.json``.
        """
        self._path: Path = Path(config_path) if config_path else CONFIG_FILE
        self._logger: logging.Logger = logging.getLogger("usb_secure_vault.config")
        self._data: dict[str, Any] = {}
        self._load()

    # ------------------------------------------------------------------
    # Persistence helpers
    # ------------------------------------------------------------------

    def _load(self) -> None:
        """Read config from disk, merging with defaults for any missing keys."""
        try:
            if self._path.exists():
                with open(self._path, "r", encoding="utf-8") as fh:
                    on_disk: dict[str, Any] = json.load(fh)
                # Merge: defaults are the base, on-disk values override.
                self._data = {**_DEFAULT_CONFIG, **on_disk}
                self._logger.info("Configuration loaded from %s", self._path)
            else:
                # First run – seed with defaults and persist.
                self._data = dict(_DEFAULT_CONFIG)
                self.save()
                self._logger.info("Default config written to %s", self._path)
        except (json.JSONDecodeError, OSError) as exc:
            self._logger.error("Failed to load config – using defaults: %s", exc)
            self._data = dict(_DEFAULT_CONFIG)

    def save(self) -> None:
        """Atomically write the current configuration to disk."""
        try:
            # Write to a temporary file first, then rename for atomicity.
            tmp_path = self._path.with_suffix(".tmp")
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, indent=2, ensure_ascii=False)
            # Atomic rename (works on POSIX; best-effort on Windows).
            tmp_path.replace(self._path)
            self._logger.debug("Configuration saved to %s", self._path)
        except OSError as exc:
            self._logger.error("Failed to save config: %s", exc)

    def reload(self) -> None:
        """Re-read configuration from disk (picks up external edits)."""
        self._load()

    # ------------------------------------------------------------------
    # Typed accessors – one property per config key
    # ------------------------------------------------------------------

    @property
    def protected_folder(self) -> str:
        """Path to the folder whose contents are encrypted when locked."""
        return str(self._data.get("protected_folder", ""))

    @protected_folder.setter
    def protected_folder(self, value: str) -> None:
        self._data["protected_folder"] = value
        self.save()

    @property
    def usb_serial(self) -> str:
        """Serial number of the authorised USB drive."""
        return str(self._data.get("usb_serial", ""))

    @usb_serial.setter
    def usb_serial(self, value: str) -> None:
        self._data["usb_serial"] = value
        self.save()

    @property
    def keyfile_name(self) -> str:
        """Name of the keyfile stored on the USB drive."""
        return str(self._data.get("keyfile_name", ".vault_key"))

    @keyfile_name.setter
    def keyfile_name(self, value: str) -> None:
        self._data["keyfile_name"] = value
        self.save()

    @property
    def keyfile_size(self) -> int:
        """Size of the generated keyfile in bytes (must be ≥ 16)."""
        val = self._data.get("keyfile_size", 32)
        return int(val) if val and int(val) >= 16 else 32

    @keyfile_size.setter
    def keyfile_size(self, value: int) -> None:
        self._data["keyfile_size"] = max(16, int(value))
        self.save()

    @property
    def use_password(self) -> bool:
        """Whether a secondary password is required alongside the USB key."""
        return bool(self._data.get("use_password", False))

    @use_password.setter
    def use_password(self, value: bool) -> None:
        self._data["use_password"] = bool(value)
        self.save()

    @property
    def auto_lock_minutes(self) -> int:
        """Minutes of USB absence before auto-lock triggers."""
        return int(self._data.get("auto_lock_minutes", 5))

    @auto_lock_minutes.setter
    def auto_lock_minutes(self, value: int) -> None:
        self._data["auto_lock_minutes"] = max(1, int(value))
        self.save()

    @property
    def poll_interval_seconds(self) -> int:
        """Seconds between USB-presence polling cycles."""
        return int(self._data.get("poll_interval_seconds", 2))

    @poll_interval_seconds.setter
    def poll_interval_seconds(self, value: int) -> None:
        self._data["poll_interval_seconds"] = max(1, int(value))
        self.save()

    @property
    def log_level(self) -> str:
        """Minimum logging level (DEBUG / INFO / WARNING / ERROR / CRITICAL)."""
        return str(self._data.get("log_level", "INFO")).upper()

    @log_level.setter
    def log_level(self, value: str) -> None:
        self._data["log_level"] = str(value).upper()
        self.save()

    @property
    def backup_dir(self) -> str:
        """Directory where encrypted KEY backups are stored."""
        p = PROJECT_ROOT / "Backup Key"
        try:
            p.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        return str(p.resolve())
        
    @property
    def data_backup_dir(self) -> str:
        """Directory where encrypted DATA (ZIP) backups are stored."""
        p = PROJECT_ROOT / "Backup Data"
        try:
            p.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        return str(p.resolve())

    @backup_dir.setter
    def backup_dir(self, value: str) -> None:
        self._data["backup_dir"] = value
        self.save()

    @property
    def encryption_extension(self) -> str:
        """File extension appended to encrypted files."""
        ext = str(self._data.get("encryption_extension", ".enc"))
        return ext if ext.startswith(".") else f".{ext}"

    @encryption_extension.setter
    def encryption_extension(self, value: str) -> None:
        if not value.startswith("."):
            value = f".{value}"
        self._data["encryption_extension"] = value
        self.save()

    @property
    def max_retries(self) -> int:
        """Maximum authentication retries before lockout."""
        return int(self._data.get("max_retries", 3))

    @max_retries.setter
    def max_retries(self, value: int) -> None:
        self._data["max_retries"] = max(1, int(value))
        self.save()

    @property
    def password_hash(self) -> str:
        """Hex-encoded PBKDF2 password hash (empty string if unset)."""
        return str(self._data.get("password_hash", ""))

    @password_hash.setter
    def password_hash(self, value: str) -> None:
        self._data["password_hash"] = value
        self.save()

    # ------------------------------------------------------------------
    # Dict-like access (used by GUI and other modules)
    # ------------------------------------------------------------------

    @property
    def config(self) -> dict[str, Any]:
        """
        Return a reference to the internal config dictionary.

        This allows dict-style access (``.config.get('key')``, ``.config['key'] = value``)
        which is used extensively by the GUI and settings dialogs.  After mutating
        the dict, call :meth:`save_config` to persist changes to disk.
        """
        return self._data

    def save_config(self) -> None:
        """Alias for :meth:`save` – persist current configuration to disk."""
        self.save()

    # ------------------------------------------------------------------
    # Convenience
    # ------------------------------------------------------------------

    def as_dict(self) -> dict[str, Any]:
        """Return a shallow copy of the raw config dictionary (excluding password_hash for safety)."""
        safe = {k: v for k, v in self._data.items() if k != "password_hash"}
        return safe


# ===================================================================
# Cryptographic / security helpers
# ===================================================================

def generate_random_bytes(n: int) -> bytes:
    """
    Return *n* cryptographically secure random bytes.

    Uses :func:`secrets.token_bytes` which delegates to the OS CSPRNG.

    Parameters
    ----------
    n : int
        Number of bytes to generate.

    Returns
    -------
    bytes
        Random byte string of length *n*.
    """
    if n <= 0:
        raise ValueError("Number of bytes must be positive")
    return secrets.token_bytes(n)


def format_bytes(size: int) -> str:
    """
    Convert a byte count into a human-readable string.

    Examples
    --------
    >>> format_bytes(1536)
    '1.50 KB'
    >>> format_bytes(1048576)
    '1.00 MB'
    """
    if size < 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    unit_index = 0
    float_size = float(size)
    while float_size >= 1024.0 and unit_index < len(units) - 1:
        float_size /= 1024.0
        unit_index += 1
    return f"{float_size:.2f} {units[unit_index]}"


def is_path_within(path: str | Path, parent: str | Path) -> bool:
    """
    Security check – verify that *path* resolves to a location inside *parent*.

    This prevents path-traversal attacks where a user might supply
    ``../../etc/passwd`` to escape the intended directory.

    Both arguments are resolved to their absolute, real paths (following
    symlinks) before comparison.

    Parameters
    ----------
    path : str | Path
        The candidate path to validate.
    parent : str | Path
        The allowed parent directory.

    Returns
    -------
    bool
        ``True`` if *path* is inside *parent*, ``False`` otherwise.
    """
    try:
        resolved_path = Path(path).resolve()
        resolved_parent = Path(parent).resolve()
    except (OSError, ValueError) as exc:
        logging.getLogger("usb_secure_vault.utils").error(
            "Path resolution failed for is_path_within: %s", exc
        )
        return False

    # ``is_relative_to`` is available from Python 3.9+.
    try:
        return resolved_path.is_relative_to(resolved_parent)
    except AttributeError:
        # Fallback for Python < 3.9
        try:
            resolved_path.relative_to(resolved_parent)
            return True
        except ValueError:
            return False


def get_file_hash(
    filepath: str | Path,
    algorithm: str = "sha256",
) -> Optional[str]:
    """
    Compute the hash of a file using the specified algorithm.

    Reads the file in 64 KiB chunks so that large files do not consume
    excessive memory.

    Parameters
    ----------
    filepath : str | Path
        Path to the file to hash.
    algorithm : str
        Any algorithm supported by :mod:`hashlib` (e.g. ``"sha256"``,
        ``"sha512"``, ``"md5"``).

    Returns
    -------
    str | None
        Hex-encoded digest, or ``None`` on error (file not found, I/O error,
        unsupported algorithm).
    """
    logger = logging.getLogger("usb_secure_vault.utils")
    try:
        hasher = __import__("hashlib").new(algorithm)
    except ValueError:
        logger.error("Unsupported hash algorithm: %s", algorithm)
        return None

    try:
        with open(filepath, "rb") as fh:
            while True:
                chunk = fh.read(65536)  # 64 KiB
                if not chunk:
                    break
                hasher.update(chunk)
        digest: str = hasher.hexdigest()
        logger.debug("Hashed %s (%s): %s", filepath, algorithm, digest[:16] + "…")
        return digest
    except OSError as exc:
        logger.error("Failed to hash file %s: %s", filepath, exc)
        return None


def ensure_directory(path: str | Path) -> Path:
    """
    Create a directory (and any missing parents) if it does not exist.

    Parameters
    ----------
    path : str | Path
        Directory to create.

    Returns
    -------
    Path
        Resolved absolute path of the directory.
    """
    resolved = Path(path).resolve()
    try:
        resolved.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logging.getLogger("usb_secure_vault.utils").error(
            "Failed to create directory %s: %s", resolved, exc
        )
    return resolved
