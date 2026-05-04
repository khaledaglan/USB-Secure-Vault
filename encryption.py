"""
encryption.py - AES-256-GCM File Encryption Engine for USB Secure Vault.

This module implements the core cryptographic operations of the vault:
  * Single-file encrypt / decrypt using AES-256-GCM with HMAC-SHA256
    integrity envelopes.
  * Bulk encrypt / decrypt for entire directory trees.
  * Cryptographically secure file deletion (multi-pass overwrite).
  * Keyfile generation.

All encrypted files use a custom binary envelope format:
    [4-byte magic b'VLT1'][32-byte HMAC-SHA256][12-byte nonce][ciphertext+16-byte-GCM-tag]

Security considerations
-----------------------
* The nonce is randomly generated per file (12 bytes → negligible collision
  probability for practical file counts).
* HMAC is computed over the *entire* encrypted blob (nonce ‖ ciphertext+tag)
  using a separate HMAC key derived from the master key, providing
  authenticated-encryption-with-associated-data (AEAD) on top of GCM.
* Secure delete performs three overwrite passes plus an OS sync before unlink.
"""

from __future__ import annotations

import logging
import os
import secrets
import shutil
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac

from utils import ConfigManager, ensure_directory, format_bytes, is_path_within

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Envelope magic bytes – used to quickly identify vault-encrypted files.
_MAGIC: bytes = b"VLT1"

# Sizes (in bytes) of each envelope field.
_HMAC_SIZE: int = 32  # SHA-256 output
_NONCE_SIZE: int = 12  # NIST recommendation for GCM
_MAGIC_SIZE: int = len(_MAGIC)  # 4

# Total header size (everything before ciphertext+tag).
_HEADER_SIZE: int = _MAGIC_SIZE + _HMAC_SIZE + _NONCE_SIZE  # 48 bytes


# ===================================================================
# FileEncryptor
# ===================================================================

class FileEncryptor:
    """
    Handles AES-256-GCM file encryption, decryption, and secure deletion.

    Every encrypted file is wrapped in a binary envelope that stores the
    magic identifier, an HMAC-SHA256 integrity tag, the GCM nonce, and the
    ciphertext (which already includes the 16-byte GCM auth tag appended
    by the ``cryptography`` library).

    Parameters
    ----------
    config_manager : ConfigManager
        Application configuration – used for the ``encryption_extension``
        setting and path validation.
    """

    def __init__(self, config_manager: ConfigManager) -> None:
        self._config: ConfigManager = config_manager
        self._logger: logging.Logger = logging.getLogger("usb_secure_vault.encryption")
        self._logger.info("FileEncryptor initialised")

    # ------------------------------------------------------------------
    # Internal cryptographic helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _derive_hmac_key(master_key: bytes) -> bytes:
        """
        Derive a dedicated HMAC key from the master encryption key.

        We use SHA-256(master_key || b'HMAC') so that the HMAC key is
        cryptographically independent of the AES key even though both are
        derived from the same source.

        Parameters
        ----------
        master_key : bytes
            32-byte master key.

        Returns
        -------
        bytes
            32-byte HMAC key.
        """
        import hashlib
        return hashlib.sha256(master_key + b"HMAC").digest()

    @staticmethod
    def _compute_hmac(data: bytes, hmac_key: bytes) -> bytes:
        """
        Compute HMAC-SHA256 over *data* using *hmac_key*.

        Parameters
        ----------
        data : bytes
            Data to authenticate.
        hmac_key : bytes
            HMAC key.

        Returns
        -------
        bytes
            32-byte HMAC digest.
        """
        h = crypto_hmac.HMAC(hmac_key, hashes.SHA256())
        h.update(data)
        return h.finalize()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def encrypt_file(self, filepath: str, key: bytes) -> bool:
        """
        Encrypt a single file using AES-256-GCM.

        Process
        -------
        1. Read the plaintext file into memory.
        2. Generate a random 12-byte nonce.
        3. Encrypt with AES-256-GCM.  The ``cryptography`` library appends
           the 16-byte authentication tag to the ciphertext.
        4. Compute HMAC-SHA256 over ``nonce ‖ ciphertext+tag`` using a
           derived HMAC key.
        5. Assemble the envelope:
           ``[VLT1][HMAC][nonce][ciphertext+tag]``
        6. Write the envelope to ``<original_path><enc_extension>``.
        7. Securely delete the original plaintext file.

        Parameters
        ----------
        filepath : str
            Path to the plaintext file.
        key : bytes
            32-byte encryption key.

        Returns
        -------
        bool
            ``True`` on success, ``False`` on any error.
        """
        src = Path(filepath).resolve()
        if not src.is_file():
            self._logger.error("Encrypt failed – file not found: %s", src)
            return False

        # Skip files that already have the encryption extension.
        if src.name.endswith(self._config.encryption_extension):
            self._logger.debug("Skipping already-encrypted file: %s", src)
            return True

        try:
            # Step 1: Read plaintext.
            plaintext: bytes = src.read_bytes()
            self._logger.debug("Read %s from %s", format_bytes(len(plaintext)), src)

            # Step 2: Generate random nonce (12 bytes).
            nonce: bytes = secrets.token_bytes(_NONCE_SIZE)

            # Step 3: Encrypt with AES-256-GCM.
            #   AESGCM.encrypt returns ciphertext+tag (tag is 16 bytes, appended).
            aesgcm = AESGCM(key)
            ciphertext_and_tag: bytes = aesgcm.encrypt(nonce, plaintext, None)

            # Step 4: Compute HMAC over nonce ‖ ciphertext+tag.
            hmac_key: bytes = self._derive_hmac_key(key)
            blob: bytes = nonce + ciphertext_and_tag  # data covered by HMAC
            file_hmac: bytes = self._compute_hmac(blob, hmac_key)

            # Step 5: Assemble envelope.
            envelope: bytes = _MAGIC + file_hmac + blob

            # Step 6: Write encrypted file.
            enc_path = Path(str(src) + self._config.encryption_extension)
            enc_path.write_bytes(envelope)
            self._logger.info("Encrypted file written: %s (%s)", enc_path, format_bytes(len(envelope)))

            # Step 7: Securely delete plaintext.
            self.secure_delete(str(src))
            return True

        except PermissionError as exc:
            self._logger.error("Permission denied encrypting %s: %s", src, exc)
            return False
        except OSError as exc:
            self._logger.error("I/O error encrypting %s: %s", src, exc)
            return False
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical("Unexpected error encrypting %s: %s", src, exc, exc_info=True)
            return False

    def decrypt_file(self, filepath: str, key: bytes) -> bool:
        """
        Decrypt a single vault-encrypted file.

        Process
        -------
        1. Verify the 4-byte magic header ``VLT1``.
        2. Extract and verify the 32-byte HMAC-SHA256.  **Verification
           failure is a critical security event** – the file is rejected
           and the attempt is logged.
        3. Extract the 12-byte nonce and the ciphertext+tag.
        4. Decrypt with AES-256-GCM (which implicitly verifies the GCM
           authentication tag).
        5. Write the recovered plaintext to a filename with the
           encryption extension removed.
        6. Securely delete the encrypted file.

        Parameters
        ----------
        filepath : str
            Path to the ``.enc`` file.
        key : bytes
            32-byte decryption key.

        Returns
        -------
        bool
            ``True`` on success, ``False`` if HMAC or GCM verification
            fails, or on any I/O error.
        """
        src = Path(filepath).resolve()
        if not src.is_file():
            self._logger.error("Decrypt failed – file not found: %s", src)
            return False

        # The file must end with the encryption extension.
        if not src.name.endswith(self._config.encryption_extension):
            self._logger.error("Decrypt failed – not an encrypted file: %s", src)
            return False

        try:
            # Read the entire encrypted envelope.
            envelope: bytes = src.read_bytes()
            self._logger.debug("Read %s from %s", format_bytes(len(envelope)), src)

            # Step 1: Verify minimum envelope size.
            if len(envelope) < _HEADER_SIZE + 16:  # at least 16-byte tag after header
                self._logger.error(
                    "Decrypt failed – file too small (%d bytes): %s",
                    len(envelope), src,
                )
                return False

            # Step 1 (cont): Verify magic bytes.
            if envelope[:_MAGIC_SIZE] != _MAGIC:
                self._logger.error("Decrypt failed – invalid magic bytes in %s", src)
                return False

            # Step 2: Extract and verify HMAC.
            stored_hmac: bytes = envelope[_MAGIC_SIZE : _MAGIC_SIZE + _HMAC_SIZE]
            hmac_key: bytes = self._derive_hmac_key(key)
            blob: bytes = envelope[_MAGIC_SIZE + _HMAC_SIZE:]  # nonce ‖ ciphertext+tag
            expected_hmac: bytes = self._compute_hmac(blob, hmac_key)

            # Constant-time comparison to prevent timing attacks.
            if not secrets.compare_digest(stored_hmac, expected_hmac):
                # SECURITY: HMAC mismatch – possible tampering or wrong key.
                self._logger.critical(
                    "SECURITY: HMAC verification FAILED for %s – "
                    "file may be tampered with or wrong key used",
                    src,
                )
                return False

            # Step 3: Extract nonce and ciphertext+tag.
            nonce: bytes = blob[:_NONCE_SIZE]
            ciphertext_and_tag: bytes = blob[_NONCE_SIZE:]

            # Step 4: Decrypt with AES-256-GCM (verifies auth tag internally).
            aesgcm = AESGCM(key)
            plaintext: bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, None)

            # Step 5: Determine output path (strip encryption extension).
            dec_path = Path(str(src)[: -len(self._config.encryption_extension)])
            # Handle edge-case where stripping the extension yields the same name.
            if dec_path.exists():
                self._logger.warning(
                    "Output file already exists, overwriting: %s", dec_path
                )
            dec_path.write_bytes(plaintext)
            self._logger.info("Decrypted file written: %s (%s)", dec_path, format_bytes(len(plaintext)))

            # Step 6: Securely delete the encrypted file.
            self.secure_delete(str(src))
            return True

        except crypto_hmac.InvalidSignature:
            # GCM tag verification failed – the ciphertext was altered.
            self._logger.critical(
                "SECURITY: GCM authentication tag INVALID for %s", src
            )
            return False
        except PermissionError as exc:
            self._logger.error("Permission denied decrypting %s: %s", src, exc)
            return False
        except OSError as exc:
            self._logger.error("I/O error decrypting %s: %s", src, exc)
            return False
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical("Unexpected error decrypting %s: %s", src, exc, exc_info=True)
            return False

    def encrypt_directory(self, directory: str, key: bytes) -> dict[str, list[str]]:
        """
        Encrypt all files in *directory* recursively.

        Files that already have the encryption extension are skipped.
        Sub-directories are traversed but not encrypted themselves.

        Parameters
        ----------
        directory : str
            Root directory to encrypt.
        key : bytes
            32-byte encryption key.

        Returns
        -------
        dict
            ``{'success': [path, ...], 'failed': [path, ...]}``
        """
        root = Path(directory).resolve()
        if not root.is_dir():
            self._logger.error("Encrypt directory failed – not a directory: %s", root)
            return {"success": [], "failed": []}

        results: dict[str, list[str]] = {"success": [], "failed": []}
        ext = self._config.encryption_extension

        for item in sorted(root.rglob("*")):
            if not item.is_file():
                continue
            # Skip already-encrypted files and the keyfile itself.
            if item.name.endswith(ext):
                self._logger.debug("Skipping encrypted file: %s", item)
                continue
            if item.name == self._config.keyfile_name:
                self._logger.debug("Skipping keyfile: %s", item)
                continue

            if self.encrypt_file(str(item), key):
                results["success"].append(str(item))
            else:
                results["failed"].append(str(item))

        self._logger.info(
            "Directory encryption complete – %d ok, %d failed",
            len(results["success"]), len(results["failed"]),
        )
        return results

    def decrypt_directory(self, directory: str, key: bytes) -> dict[str, list[str]]:
        """
        Decrypt all ``.enc`` files in *directory* recursively.

        Parameters
        ----------
        directory : str
            Root directory to decrypt.
        key : bytes
            32-byte decryption key.

        Returns
        -------
        dict
            ``{'success': [path, ...], 'failed': [path, ...]}``
        """
        root = Path(directory).resolve()
        if not root.is_dir():
            self._logger.error("Decrypt directory failed – not a directory: %s", root)
            return {"success": [], "failed": []}

        results: dict[str, list[str]] = {"success": [], "failed": []}
        ext = self._config.encryption_extension

        for item in sorted(root.rglob(f"*{ext}")):
            if not item.is_file():
                continue
            if self.decrypt_file(str(item), key):
                results["success"].append(str(item))
            else:
                results["failed"].append(str(item))

        self._logger.info(
            "Directory decryption complete – %d ok, %d failed",
            len(results["success"]), len(results["failed"]),
        )
        return results

    def secure_delete(self, filepath: str, passes: int = 3) -> bool:
        """
        Securely delete a file by overwriting it before unlinking.

        The three-pass overwrite scheme is:
          * **Pass 1** – cryptographically random bytes.
          * **Pass 2** – all-zero bytes (0x00).
          * **Pass 3** – all-one bytes (0xFF).

        After overwriting, the file is truncated to zero length, removed
        via :func:`os.remove`, and :func:`os.sync` is called to flush
        filesystem buffers (where supported).

        .. note::
            On modern SSDs with wear-levelling, multi-pass overwriting
            provides limited benefit.  This method is a defence-in-depth
            measure primarily effective on magnetic media.

        Parameters
        ----------
        filepath : str
            Path to the file to delete.
        passes : int
            Number of overwrite passes (default 3).

        Returns
        -------
        bool
            ``True`` on success, ``False`` on error.
        """
        target = Path(filepath).resolve()
        if not target.exists():
            self._logger.debug("Secure delete skipped – file does not exist: %s", target)
            return True

        try:
            file_size: int = target.stat().st_size
            self._logger.debug(
                "Secure deleting %s (%s, %d passes)",
                target, format_bytes(file_size), passes,
            )

            # Overwrite patterns for each pass.
            patterns: list[bytes] = [
                secrets.token_bytes(file_size),  # Pass 1: random
                b"\x00" * file_size,            # Pass 2: zeros
                b"\xFF" * file_size,            # Pass 3: ones
            ]

            # Extend patterns list if the caller requests more passes
            # by cycling through random data.
            while len(patterns) < passes:
                patterns.append(secrets.token_bytes(file_size))

            with open(target, "wb") as fh:
                for i in range(passes):
                    fh.seek(0)
                    fh.write(patterns[i])
                    fh.flush()
                    # Ensure data is written to physical media.
                    os.fsync(fh.fileno())

            # Truncate and remove.
            target.unlink()
            try:
                os.sync()  # POSIX-only; ignored on Windows.
            except AttributeError:
                pass

            self._logger.info("Secure delete complete: %s", target)
            return True

        except PermissionError as exc:
            self._logger.error("Permission denied during secure delete of %s: %s", target, exc)
            return False
        except OSError as exc:
            self._logger.error("I/O error during secure delete of %s: %s", target, exc)
            return False
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.critical(
                "Unexpected error during secure delete of %s: %s",
                target, exc, exc_info=True,
            )
            return False

    def generate_keyfile(self, output_path: str) -> str:
        """
        Generate a cryptographically secure 32-byte keyfile.

        The keyfile contains raw random bytes suitable for use as an
        AES-256 key material source.  It is written with restricted
        permissions (owner-read-only) where the OS supports it.

        Parameters
        ----------
        output_path : str
            Destination path for the keyfile.

        Returns
        -------
        str
            Absolute path of the generated keyfile.

        Raises
        ------
        OSError
            If the file cannot be written.
        """
        dest = Path(output_path).resolve()
        key_data: bytes = secrets.token_bytes(self._config.keyfile_size)

        # Ensure parent directory exists.
        ensure_directory(dest.parent)

        # Write with owner-only permissions (0o600).
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key_data)
        finally:
            os.close(fd)

        # On Windows, try to restrict access via _winapi if available.
        try:
            import stat
            # Re-stat to confirm permissions on POSIX.
            current_mode = dest.stat().st_mode & 0o777
            if current_mode != 0o600:
                dest.chmod(0o600)
                self._logger.debug("Keyfile permissions corrected to 0o600: %s", dest)
        except OSError as exc:
            self._logger.warning("Could not set keyfile permissions: %s", exc)

        self._logger.info(
            "Keyfile generated: %s (%d bytes)", dest, self._config.keyfile_size
        )
        return str(dest)
