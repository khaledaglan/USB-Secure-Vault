"""
backup.py - Encrypted Backup and Recovery Module for USB Secure Vault.

Provides a secure mechanism for creating, storing, verifying, and
restoring encrypted backups of the vault keyfile.  Backups are
AES-256-GCM encrypted with a user-supplied password and include
structured metadata for identification and versioning.

Backup file format
------------------
All backup files use a binary envelope:

    [4-byte magic b'BKP1']            – identifies the file format
    [4-byte metadata length (uint32)] – length of the JSON metadata block
    [metadata_json (N bytes)]         – UTF-8 encoded JSON with creation
                                        date, type, version, salt, etc.
    [12-byte nonce]                   – GCM nonce
    [ciphertext + 16-byte GCM tag]    – encrypted keyfile data

The backup encryption key is derived from the user password via
PBKDF2-HMAC-SHA256 using a random salt stored in the metadata.

Security notes
--------------
* Each backup uses a **unique random salt** – even backups of the same
  keyfile encrypted with the same password produce different ciphertext.
* A separate random nonce is generated per backup.
* Metadata is stored in **plaintext JSON** (inside the envelope) so that
  ``list_backups()`` can display information without requiring decryption.
  The sensitive keyfile data is always encrypted.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils import ConfigManager, ensure_directory, is_path_within
from auth import AuthManager

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Backup envelope magic bytes.
_BACKUP_MAGIC: bytes = b"BKP1"

# Envelope field sizes (in bytes).
_MAGIC_SIZE: int = len(_BACKUP_MAGIC)       # 4
_META_LEN_SIZE: int = 4                      # uint32 big-endian
_NONCE_SIZE: int = 12                        # GCM standard nonce

# Minimum envelope size: magic + meta_len + at least 1 byte metadata + nonce + tag.
_MIN_ENVELOPE_SIZE: int = _MAGIC_SIZE + _META_LEN_SIZE + 1 + _NONCE_SIZE + 16

# PBKDF2 parameters for backup encryption keys.
_BACKUP_PBKDF2_ITERATIONS: int = 100_000
_BACKUP_PBKDF2_HASH: str = "sha256"
_BACKUP_SALT_LENGTH: int = 32  # bytes

# Backup format version (for future migration support).
_BACKUP_VERSION: int = 1


# ===================================================================
# BackupManager
# ===================================================================

class BackupManager:
    """
    Handles encrypted backup creation, restoration, listing, and verification.

    Backup files are stored in the configured ``backup_dir`` with the
    ``.backup_key`` extension.  Each backup is a self-contained envelope
    that includes metadata (creation time, type, version, salt) and the
    AES-256-GCM encrypted keyfile.

    Parameters
    ----------
    config_manager : ConfigManager
        Application configuration – provides backup_dir and keyfile settings.
    auth_manager : AuthManager
        Authentication manager – used for HMAC integrity operations.
    """

    def __init__(
        self,
        config_manager: ConfigManager,
        auth_manager: AuthManager,
    ) -> None:
        self._config: ConfigManager = config_manager
        self._auth: AuthManager = auth_manager
        self._logger: logging.Logger = logging.getLogger("usb_secure_vault.backup")

        # Ensure backup directory exists.
        backup_path: Path = Path(self._config.backup_dir).resolve()
        ensure_directory(backup_path)

        self._logger.info(
            "BackupManager initialised (dir=%s)", backup_path
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _backup_dir(self) -> Path:
        """Return the resolved absolute backup directory path."""
        return Path(self._config.backup_dir).resolve()

    def _derive_backup_key(self, password: str, salt: bytes) -> bytes:
        """
        Derive a 256-bit AES key from a password and salt using PBKDF2.

        Parameters
        ----------
        password : str
            User-supplied backup password.
        salt : bytes
            Random salt (stored in backup metadata).

        Returns
        -------
        bytes
            32-byte derived key.
        """
        return hashlib.pbkdf2_hmac(
            _BACKUP_PBKDF2_HASH,
            password.encode("utf-8"),
            salt,
            _BACKUP_PBKDF2_ITERATIONS,
            dklen=32,
        )

    @staticmethod
    def _build_metadata(
        backup_type: str,
        salt_hex: str,
    ) -> Dict[str, Any]:
        """
        Build the metadata dictionary for a new backup.

        Parameters
        ----------
        backup_type : str
            Type identifier (e.g. ``"local"``, ``"usb"``).
        salt_hex : str
            Hex-encoded PBKDF2 salt.

        Returns
        -------
        dict
            Metadata ready for JSON serialization.
        """
        return {
            "version": _BACKUP_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "backup_type": backup_type,
            "pbkdf2_iterations": _BACKUP_PBKDF2_ITERATIONS,
            "pbkdf2_hash": _BACKUP_PBKDF2_HASH,
            "salt": salt_hex,
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_backup(
        self,
        keyfile_data: bytes,
        password: str,
        backup_type: str = "local",
    ) -> str:
        """
        Create an encrypted backup of the keyfile.

        Process
        -------
        1. Generate a random 32-byte salt.
        2. Derive a backup encryption key from the password and salt
           using PBKDF2-HMAC-SHA256 (100 000 iterations).
        3. Generate a random 12-byte GCM nonce.
        4. Encrypt the keyfile data with AES-256-GCM.
        5. Build a metadata JSON block (creation date, type, version,
           salt, PBKDF2 params).
        6. Assemble the envelope:
           ``[BKP1][4-byte meta_len][metadata_json][nonce][ciphertext+tag]``
        7. Write to ``<backup_dir>/vault_backup_<timestamp>.backup_key``.

        Parameters
        ----------
        keyfile_data : bytes
            Raw keyfile bytes to back up.
        password : str
            Password used to encrypt the backup.
        backup_type : str
            Type identifier for the backup (default ``"local"``).

        Returns
        -------
        str
            Absolute path of the created backup file.

        Raises
        ------
        ValueError
            If *keyfile_data* is empty or *password* is too short.
        OSError
            If the backup file cannot be written.
        """
        if not keyfile_data:
            raise ValueError("keyfile_data must not be empty")
        if len(password) < 4:
            raise ValueError("Password must be at least 4 characters")

        self._logger.info("Creating %s backup (%d bytes of keyfile data)", backup_type, len(keyfile_data))

        # Step 1: Generate random salt.
        salt: bytes = secrets.token_bytes(_BACKUP_SALT_LENGTH)
        salt_hex: str = salt.hex()

        # Step 2: Derive backup encryption key.
        backup_key: bytes = self._derive_backup_key(password, salt)
        self._logger.debug("Backup encryption key derived (salt=%s…)", salt_hex[:8])

        # Step 3: Generate random nonce.
        nonce: bytes = secrets.token_bytes(_NONCE_SIZE)

        # Step 4: Encrypt keyfile data with AES-256-GCM.
        aesgcm = AESGCM(backup_key)
        ciphertext_and_tag: bytes = aesgcm.encrypt(nonce, keyfile_data, None)

        # Step 5: Build metadata JSON.
        metadata: Dict[str, Any] = self._build_metadata(backup_type, salt_hex)
        metadata_json: bytes = json.dumps(metadata, indent=2).encode("utf-8")

        # Step 6: Assemble binary envelope.
        #   [BKP1][4-byte meta_len (big-endian)][metadata_json][nonce][ciphertext+tag]
        meta_len_bytes: bytes = struct.pack(">I", len(metadata_json))
        envelope: bytes = (
            _BACKUP_MAGIC
            + meta_len_bytes
            + metadata_json
            + nonce
            + ciphertext_and_tag
        )

        # Step 7: Write backup file.
        timestamp: str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename: str = f"vault_backup_{timestamp}.backup_key"
        dest: Path = self._backup_dir() / filename

        # Write atomically via temp file.
        ensure_directory(dest.parent)
        tmp_path: Path = dest.with_suffix(".tmp")
        try:
            tmp_path.write_bytes(envelope)
            tmp_path.replace(dest)
        except OSError:
            # Clean up temp file on failure.
            if tmp_path.exists():
                tmp_path.unlink()
            raise

        self._logger.info("Backup created: %s (%s)", dest, len(envelope))
        self._logger.debug("Backup metadata: %s", json.dumps(metadata, indent=2))
        return str(dest)

    def restore_from_backup(
        self, backup_path: str, password: str
    ) -> Optional[bytes]:
        """
        Restore keyfile data from an encrypted backup.

        Process
        -------
        1. Read and validate the backup envelope.
        2. Verify the ``BKP1`` magic bytes.
        3. Extract and parse the JSON metadata block.
        4. Derive the decryption key from the password and the stored salt.
        5. Decrypt with AES-256-GCM (which verifies the auth tag).
        6. Return the recovered keyfile bytes.

        Parameters
        ----------
        backup_path : str
            Path to the ``.backup_key`` file.
        password : str
            Password that was used to create the backup.

        Returns
        -------
        bytes | None
            Recovered keyfile data, or ``None`` on any error (wrong
            password, corrupt file, etc.).
        """
        src = Path(backup_path).resolve()

        # Security: validate path is within backup directory.
        if not is_path_within(src, self._backup_dir()):
            # Allow restoring from any path for flexibility (e.g. USB),
            # but log a warning if it's outside the configured dir.
            self._logger.warning(
                "Backup file is outside configured backup_dir: %s", src
            )

        if not src.is_file():
            self._logger.error("Backup file not found: %s", src)
            return None

        self._logger.info("Restoring from backup: %s", src)

        try:
            # Read entire envelope.
            envelope: bytes = src.read_bytes()

            # Step 1: Validate minimum size.
            if len(envelope) < _MIN_ENVELOPE_SIZE:
                self._logger.error(
                    "Backup file too small (%d bytes) – corrupt?", len(envelope)
                )
                return None

            # Step 2: Verify magic bytes.
            if envelope[:_MAGIC_SIZE] != _BACKUP_MAGIC:
                self._logger.error(
                    "Invalid backup magic bytes – not a vault backup: %s", src
                )
                return None

            # Step 3: Extract metadata length (4-byte big-endian uint32).
            meta_len: int = struct.unpack(">I", envelope[_MAGIC_SIZE : _MAGIC_SIZE + _META_LEN_SIZE])[0]

            # Sanity check metadata length.
            if meta_len > len(envelope) - _MAGIC_SIZE - _META_LEN_SIZE:
                self._logger.error("Corrupt backup – metadata length exceeds file size")
                return None

            meta_start: int = _MAGIC_SIZE + _META_LEN_SIZE
            meta_end: int = meta_start + meta_len
            metadata_json: bytes = envelope[meta_start:meta_end]

            # Parse metadata.
            try:
                metadata: Dict[str, Any] = json.loads(metadata_json.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._logger.error("Failed to parse backup metadata: %s", exc)
                return None

            self._logger.debug("Backup metadata: version=%s, type=%s, created=%s",
                               metadata.get("version"),
                               metadata.get("backup_type"),
                               metadata.get("created_at"))

            # Step 4: Extract salt from metadata and derive decryption key.
            salt_hex: str = metadata.get("salt", "")
            if not salt_hex:
                self._logger.error("Backup metadata missing salt")
                return None

            try:
                salt: bytes = bytes.fromhex(salt_hex)
            except ValueError:
                self._logger.error("Invalid hex in backup salt")
                return None

            backup_key: bytes = self._derive_backup_key(password, salt)

            # Step 5: Extract nonce and ciphertext+tag.
            nonce: bytes = envelope[meta_end : meta_end + _NONCE_SIZE]
            ciphertext_and_tag: bytes = envelope[meta_end + _NONCE_SIZE:]

            # Decrypt with AES-256-GCM.
            aesgcm = AESGCM(backup_key)
            keyfile_data: bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, None)

            self._logger.info(
                "Backup restored successfully (%d bytes of keyfile data)",
                len(keyfile_data),
            )
            return keyfile_data

        except Exception as exc:  # pylint: disable=broad-except
            # Catch GCM tag verification failures (wrong password / tampered file)
            # and any other unexpected errors.
            self._logger.error(
                "Failed to restore backup: %s (wrong password or corrupt file?)",
                exc,
            )
            return None

    def list_backups(self) -> List[Dict[str, Any]]:
        """
        List all available backup files with their metadata.

        Scans the backup directory for ``.backup_key`` files, reads the
        envelope header to extract metadata (without decrypting the
        payload), and returns a summary list.

        Returns
        -------
        list[dict]
            Each dict contains:
            ``path``, ``filename``, ``size``, ``created_at``,
            ``backup_type``, ``version``.
        """
        backups: List[Dict[str, Any]] = []
        backup_dir: Path = self._backup_dir()

        if not backup_dir.is_dir():
            self._logger.warning("Backup directory does not exist: %s", backup_dir)
            return backups

        for filepath in sorted(backup_dir.glob("*.backup_key")):
            info: Dict[str, Any] = {
                "path": str(filepath),
                "filename": filepath.name,
                "size": filepath.stat().st_size,
            }

            # Try to extract metadata from the envelope header.
            try:
                with open(filepath, "rb") as fh:
                    header: bytes = fh.read(_MAGIC_SIZE + _META_LEN_SIZE + 8192)
                    # Increase read size to capture metadata.

                if len(header) < _MAGIC_SIZE + _META_LEN_SIZE:
                    info["error"] = "File too small"
                    backups.append(info)
                    continue

                # Verify magic.
                if header[:_MAGIC_SIZE] != _BACKUP_MAGIC:
                    info["error"] = "Invalid magic bytes"
                    backups.append(info)
                    continue

                # Read metadata length.
                meta_len: int = struct.unpack(
                    ">I", header[_MAGIC_SIZE : _MAGIC_SIZE + _META_LEN_SIZE]
                )[0]

                if meta_len > len(header) - _MAGIC_SIZE - _META_LEN_SIZE:
                    info["error"] = "Metadata extends beyond read buffer"
                    backups.append(info)
                    continue

                meta_bytes: bytes = header[
                    _MAGIC_SIZE + _META_LEN_SIZE :
                    _MAGIC_SIZE + _META_LEN_SIZE + meta_len
                ]
                metadata: Dict[str, Any] = json.loads(meta_bytes.decode("utf-8"))

                info.update({
                    "created_at": metadata.get("created_at", "unknown"),
                    "backup_type": metadata.get("backup_type", "unknown"),
                    "version": metadata.get("version", "unknown"),
                    "pbkdf2_iterations": metadata.get("pbkdf2_iterations", "unknown"),
                })

            except (json.JSONDecodeError, UnicodeDecodeError, OSError, struct.error) as exc:
                info["error"] = f"Failed to read metadata: {exc}"

            backups.append(info)

        self._logger.info("Listed %d backup(s)", len(backups))
        return backups

    def verify_backup(self, backup_path: str) -> bool:
        """
        Verify the structural integrity of a backup file.

        Checks:
        * File exists and is readable.
        * Magic bytes are ``BKP1``.
        * Metadata length is sane and JSON is valid.
        * Nonce and ciphertext+tag are present (minimum size check).
        * Required metadata fields exist (salt, version, etc.).

        **Note:** This does **not** verify the ciphertext (decryption is
        required for that – use :meth:`restore_from_backup`).

        Parameters
        ----------
        backup_path : str
            Path to the ``.backup_key`` file.

        Returns
        -------
        bool
            ``True`` if the backup envelope is structurally valid.
        """
        src = Path(backup_path).resolve()
        self._logger.info("Verifying backup integrity: %s", src)

        # Check file exists.
        if not src.is_file():
            self._logger.error("Backup file not found: %s", src)
            return False

        try:
            envelope: bytes = src.read_bytes()

            # Check minimum size.
            if len(envelope) < _MIN_ENVELOPE_SIZE:
                self._logger.error(
                    "Backup too small: %d bytes (minimum %d)",
                    len(envelope), _MIN_ENVELOPE_SIZE,
                )
                return False

            # Check magic.
            if envelope[:_MAGIC_SIZE] != _BACKUP_MAGIC:
                self._logger.error("Invalid backup magic bytes")
                return False

            # Extract and validate metadata.
            meta_len: int = struct.unpack(">I", envelope[_MAGIC_SIZE : _MAGIC_SIZE + _META_LEN_SIZE])[0]

            meta_start: int = _MAGIC_SIZE + _META_LEN_SIZE
            meta_end: int = meta_start + meta_len

            # Sanity check: metadata must not extend past the file.
            if meta_end > len(envelope):
                self._logger.error("Metadata length (%d) exceeds file size", meta_len)
                return False

            # Parse JSON.
            metadata_json: bytes = envelope[meta_start:meta_end]
            metadata: Dict[str, Any] = json.loads(metadata_json.decode("utf-8"))

            # Validate required metadata fields.
            required_fields = ["version", "created_at", "salt"]
            for field_name in required_fields:
                if field_name not in metadata:
                    self._logger.error("Missing required metadata field: %s", field_name)
                    return False

            # Validate salt is valid hex.
            try:
                bytes.fromhex(metadata["salt"])
            except ValueError:
                self._logger.error("Invalid salt hex in metadata")
                return False

            # Check that ciphertext+tag region exists.
            cipher_start: int = meta_end + _NONCE_SIZE
            if cipher_start >= len(envelope):
                self._logger.error("No ciphertext data in backup")
                return False

            self._logger.info(
                "Backup verification PASSED: version=%s, created=%s, size=%d",
                metadata.get("version"),
                metadata.get("created_at"),
                len(envelope),
            )
            return True

        except json.JSONDecodeError as exc:
            self._logger.error("Invalid metadata JSON: %s", exc)
            return False
        except struct.error as exc:
            self._logger.error("Invalid metadata length encoding: %s", exc)
            return False
        except OSError as exc:
            self._logger.error("I/O error reading backup: %s", exc)
            return False
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical(
                "Unexpected error verifying backup: %s", exc, exc_info=True
            )
            return False

    def create_usb_backup(
        self,
        usb_path: str,
        keyfile_data: bytes,
        password: str,
    ) -> str:
        """
        Create an encrypted backup on an external USB drive.

        The backup file is written to ``<usb_path>/vault_backup/<filename>``.
        The target directory is created if it does not exist.

        Parameters
        ----------
        usb_path : str
            Root path of the USB drive (e.g. ``"E:\\"`` or ``"/media/user/USB"``).
        keyfile_data : bytes
            Raw keyfile bytes to back up.
        password : str
            Password for encrypting the backup.

        Returns
        -------
        str
            Absolute path of the created backup file.

        Raises
        ------
        ValueError
            If *usb_path* does not exist or is not a directory.
        OSError
            If the backup cannot be written.
        """
        usb_root = Path(usb_path).resolve()

        if not usb_root.is_dir():
            self._logger.error("USB path does not exist or is not a directory: %s", usb_root)
            raise ValueError(f"USB path is not a directory: {usb_root}")

        # Create a dedicated backup subdirectory on the USB.
        backup_subdir: Path = usb_root / "vault_backup"
        ensure_directory(backup_subdir)

        self._logger.info("Creating USB backup at: %s", backup_subdir)

        # Temporarily override the backup directory and delegate to create_backup.
        original_backup_dir: str = self._config.backup_dir

        try:
            # Save backup to USB path.
            self._config.backup_dir = str(backup_subdir)
            result: str = self.create_backup(
                keyfile_data=keyfile_data,
                password=password,
                backup_type="usb",
            )
            self._logger.info("USB backup created: %s", result)
            return result
        finally:
            # Restore original backup directory.
            self._config.backup_dir = original_backup_dir

    def delete_backup(self, backup_path: str) -> bool:
        """
        Delete a backup file.

        Parameters
        ----------
        backup_path : str
            Path to the backup file to delete.

        Returns
        -------
        bool
            ``True`` on success, ``False`` on error.
        """
        src = Path(backup_path).resolve()

        # Security: only allow deletion within the backup directory.
        if not is_path_within(src, self._backup_dir()):
            self._logger.error(
                "SECURITY: Refused to delete backup outside backup_dir: %s", src
            )
            return False

        try:
            src.unlink()
            self._logger.info("Backup deleted: %s", src)
            return True
        except OSError as exc:
            self._logger.error("Failed to delete backup %s: %s", src, exc)
            return False
