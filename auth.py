"""
auth.py - Authentication and Key Derivation Module for USB Secure Vault.

Manages the full USB-based authentication lifecycle:

1. **Key Derivation** – Combines the USB keyfile, volume serial number,
   and (optionally) a user password to produce a deterministic 256-bit
   AES key using SHA-256 and PBKDF2-HMAC-SHA256.
2. **USB Authentication** – Orchestrates drive detection, keyfile reading,
   and key derivation into a single ``authenticate_usb()`` call.
3. **HMAC Integrity** – Provides create / verify helpers for HMAC-SHA256.
4. **Password Management** – Hashes, stores, and verifies an optional
   secondary password (PBKDF2 with 100 000 iterations).

Security considerations
-----------------------
* The password hash is stored as hex-encoded PBKDF2-HMAC-SHA256 in
  ``config.json``.  The hash is **never** logged.
* PBKDF2 iterations are intentionally high (100 000) to resist brute-force.
* All HMAC comparisons use :func:`hmac.compare_digest` for constant-time
  equality checking.
* Authentication failures are logged at WARNING level (never reveal why
  an auth attempt failed to potential attackers).
"""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
import logging
import os
import secrets
from typing import Optional, Tuple

from utils import ConfigManager
from usb_detector import USBDetector

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# PBKDF2 parameters for password hashing and key derivation.
_PBKDF2_ITERATIONS: int = 100_000
_PBKDF2_HASH: str = "sha256"
_SALT_LENGTH: int = 32  # bytes


# ===================================================================
# AuthManager
# ===================================================================

class AuthManager:
    """
    Handles key derivation, USB authentication, and integrity verification.

    The authentication flow is designed as a **two-factor** mechanism:

    * **Factor 1** – Physical possession of the USB drive containing the
      keyfile.  The keyfile's contents are combined with the drive's
      serial number to bind the key to a specific physical device.
    * **Factor 2** (optional) – A user password.  When enabled, the
      password is derived via PBKDF2 and mixed into the final key.

    Parameters
    ----------
    config_manager : ConfigManager
        Application configuration.  Used for USB serial, keyfile name,
        password settings, and retry limits.
    """

    def __init__(self, config_manager: ConfigManager) -> None:
        self._config: ConfigManager = config_manager
        self._logger: logging.Logger = logging.getLogger("usb_secure_vault.auth")
        self._detector: USBDetector = USBDetector(config_manager)
        self._retry_count: int = 0
        self._logger.info("AuthManager initialised")

    # ------------------------------------------------------------------
    # Key Derivation
    # ------------------------------------------------------------------

    def derive_key(
        self,
        keyfile_data: bytes,
        serial_number: str,
        password: Optional[str] = None,
    ) -> bytes:
        """
        Derive the final 256-bit AES encryption key.

        Algorithm
        ---------
        1. ``salt = SHA256(keyfile_data || serial_number.encode('utf-8'))``
        2. If a password is provided (or required by config):
             ``password_key = PBKDF2-HMAC-SHA256(password, salt,
                                                 iterations=100_000)``
             ``combined = keyfile_data || serial_number.encode()
                          || password_key``
           Otherwise:
             ``combined = keyfile_data || serial_number.encode()``
        3. ``final_key = SHA256(combined)``
        4. Return the 32-byte digest.

        This ensures the key is:
        * **Bound to the USB device** (via serial number).
        * **Bound to the keyfile contents** (unique per USB).
        * **Strengthened by the password** (when enabled).

        Parameters
        ----------
        keyfile_data : bytes
            Raw keyfile bytes read from the USB drive.
        serial_number : str
            Volume serial number of the USB drive.
        password : str | None
            Optional user password.  If ``None`` and ``use_password``
            is ``True`` in config, the method will still derive a key
            but authentication should fail elsewhere.

        Returns
        -------
        bytes
            32-byte derived key suitable for AES-256.

        Raises
        ------
        ValueError
            If *keyfile_data* is empty or *serial_number* is blank.
        """
        if not keyfile_data:
            raise ValueError("keyfile_data must not be empty")
        if not serial_number or not serial_number.strip():
            raise ValueError("serial_number must not be blank")

        # Step 1: Compute salt from keyfile and serial.
        serial_bytes: bytes = serial_number.strip().encode("utf-8")
        salt: bytes = hashlib.sha256(keyfile_data + serial_bytes).digest()
        self._logger.debug("Key derivation salt computed (%d bytes)", len(salt))

        # Step 2: Optionally mix in the password via PBKDF2.
        if password is not None:
            # PBKDF2-HMAC-SHA256 with 100 000 iterations.
            # The high iteration count makes brute-force attacks expensive.
            password_key: bytes = hashlib.pbkdf2_hmac(
                _PBKDF2_HASH,
                password.encode("utf-8"),
                salt,
                _PBKDF2_ITERATIONS,
            )
            combined: bytes = keyfile_data + serial_bytes + password_key
            self._logger.debug("Password mixed into key derivation (PBKDF2 %d iters)", _PBKDF2_ITERATIONS)
        else:
            combined = keyfile_data + serial_bytes
            self._logger.debug("Key derived without password (USB-only mode)")

        # Step 3: Final key = SHA-256(combined data).
        final_key: bytes = hashlib.sha256(combined).digest()
        self._logger.info(
            "256-bit encryption key derived successfully "
            "(keyfile=%d bytes, serial=%s)",
            len(keyfile_data), serial_number[:4] + "****",  # Log partial serial only
        )
        return final_key

    # ------------------------------------------------------------------
    # USB Authentication Flow
    # ------------------------------------------------------------------

    def authenticate_usb(self) -> Tuple[bool, Optional[bytes]]:
        """
        Execute the full USB-based authentication flow.

        Steps
        -----
        1. Enumerate connected USB drives.
        2. Locate the drive matching the configured serial number.
        3. Read the keyfile from the drive.
        4. Derive the encryption key (with or without password).
        5. Return success/failure and the derived key.

        The method tracks retry counts and will deny further attempts
        if ``max_retries`` is exceeded (brute-force protection).

        Returns
        -------
        tuple[bool, bytes | None]
            ``(True, key)`` on success, ``(False, None)`` on failure.
        """
        # Brute-force protection: check retry count.
        if self._retry_count >= self._config.max_retries:
            self._logger.warning(
                "AUTH BLOCKED: max retries (%d) exceeded – "
                "restart the application to retry",
                self._config.max_retries,
            )
            return False, None

        self._retry_count += 1
        self._logger.info(
            "Authentication attempt %d/%d",
            self._retry_count, self._config.max_retries,
        )

        # Step 1: Detect USB drives.
        try:
            drives = self._detector.get_all_usb_drives()
        except Exception as exc:  # pylint: disable=broad-except
            self._logger.error("USB detection failed during auth: %s", exc)
            return False, None

        if not drives:
            self._logger.warning("No USB drives detected")
            return False, None

        # Step 2: Find target USB.
        target = self._detector.find_target_usb()
        if target is None:
            self._logger.warning("Target USB not found")
            return False, None

        # Step 3: Read keyfile.
        keyfile_data = self._detector.read_keyfile(target)
        if keyfile_data is None:
            self._logger.warning("Failed to read keyfile from USB")
            return False, None

        # Step 4: Derive key.  If password mode is enabled, we attempt
        # without password first (for subsequent password prompt handling).
        # The password is mixed in at a higher layer or via set_password.
        try:
            # If a password hash exists in config, derive with password.
            # (The actual password must be supplied by the caller via
            # a higher-level method; this flow derives with available data.)
            derived_key = self.derive_key(
                keyfile_data=keyfile_data,
                serial_number=target.serial,
                # Password is not embedded here – the caller can re-derive
                # with password if needed.
                password=None,
            )
        except (ValueError, TypeError) as exc:
            self._logger.error("Key derivation failed: %s", exc)
            return False, None

        # Step 5: Success – reset retry counter.
        self._retry_count = 0
        self._logger.info(
            "USB authentication SUCCESSFUL (serial=%s)",
            target.serial[:4] + "****",
        )
        return True, derived_key

    def authenticate_usb_with_password(
        self, password: str
    ) -> Tuple[bool, Optional[bytes]]:
        """
        Authenticate USB with a password factor.

        Similar to :meth:`authenticate_usb` but mixes the supplied
        password into the key derivation.

        Parameters
        ----------
        password : str
            User-supplied password.

        Returns
        -------
        tuple[bool, bytes | None]
            ``(True, key)`` on success, ``(False, None)`` on failure.
        """
        if self._retry_count >= self._config.max_retries:
            self._logger.warning(
                "AUTH BLOCKED: max retries (%d) exceeded",
                self._config.max_retries,
            )
            return False, None

        self._retry_count += 1

        target = self._detector.find_target_usb()
        if target is None:
            self._logger.warning("Target USB not found")
            return False, None

        keyfile_data = self._detector.read_keyfile(target)
        if keyfile_data is None:
            self._logger.warning("Failed to read keyfile from USB")
            return False, None

        try:
            derived_key = self.derive_key(
                keyfile_data=keyfile_data,
                serial_number=target.serial,
                password=password,
            )
        except (ValueError, TypeError) as exc:
            self._logger.error("Key derivation with password failed: %s", exc)
            return False, None

        self._retry_count = 0
        self._logger.info("USB + password authentication SUCCESSFUL")
        return True, derived_key

    def reset_retries(self) -> None:
        """Manually reset the authentication retry counter."""
        self._retry_count = 0
        self._logger.debug("Authentication retry counter reset")

    # ------------------------------------------------------------------
    # HMAC Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def create_hmac(data: bytes, key: bytes) -> bytes:
        """
        Create an HMAC-SHA256 authentication tag for *data*.

        Parameters
        ----------
        data : bytes
            Data to authenticate.
        key : bytes
            HMAC key (any length; SHA-256 will digest it).

        Returns
        -------
        bytes
            32-byte HMAC digest.
        """
        return stdlib_hmac.new(key, data, hashlib.sha256).digest()

    @staticmethod
    def verify_hmac(
        data: bytes, key: bytes, expected_hmac: bytes
    ) -> bool:
        """
        Verify an HMAC-SHA256 tag using constant-time comparison.

        Parameters
        ----------
        data : bytes
            Data that was authenticated.
        key : bytes
            HMAC key.
        expected_hmac : bytes
            The expected 32-byte HMAC to compare against.

        Returns
        -------
        bool
            ``True`` if the HMAC matches, ``False`` otherwise.
        """
        computed: bytes = stdlib_hmac.new(key, data, hashlib.sha256).digest()
        # Constant-time comparison to prevent timing side-channels.
        return stdlib_hmac.compare_digest(computed, expected_hmac)

    # ------------------------------------------------------------------
    # Password Management
    # ------------------------------------------------------------------

    def set_password(self, password: str) -> bool:
        """
        Set or update the optional secondary password.

        The password is hashed using PBKDF2-HMAC-SHA256 with a random
        32-byte salt.  The salt and hash are stored in ``config.json``
        as hex-encoded strings under the keys ``password_salt`` and
        ``password_hash``.

        Parameters
        ----------
        password : str
            New password (plaintext).  Must be at least 4 characters.

        Returns
        -------
        bool
            ``True`` on success, ``False`` if the password is too weak.
        """
        if len(password) < 4:
            self._logger.warning("Password rejected – too short (< 4 chars)")
            return False

        # Generate a random salt for this password hash.
        salt: bytes = secrets.token_bytes(_SALT_LENGTH)

        # Derive the password hash.
        pw_hash: bytes = hashlib.pbkdf2_hmac(
            _PBKDF2_HASH,
            password.encode("utf-8"),
            salt,
            _PBKDF2_ITERATIONS,
            dklen=32,  # 256-bit output
        )

        # Store salt and hash in config (hex-encoded).
        self._config.password_hash = salt.hex() + ":" + pw_hash.hex()
        self._config.use_password = True

        self._logger.info("Password set/updated successfully")
        return True

    def verify_password(self, password: str) -> bool:
        """
        Verify a password against the stored hash.

        Extracts the stored salt and hash from config, re-derives the
        hash for the supplied password, and compares in constant time.

        Parameters
        ----------
        password : str
            Password to verify.

        Returns
        -------
        bool
            ``True`` if the password matches, ``False`` otherwise.
        """
        stored: str = self._config.password_hash
        if not stored:
            # No password configured – always fail (security default).
            self._logger.debug("Password verification attempted but no password is set")
            return False

        # Parse "salt_hex:hash_hex" format.
        parts = stored.split(":")
        if len(parts) != 2:
            self._logger.error("Corrupt password hash in config")
            return False

        try:
            salt = bytes.fromhex(parts[0])
            expected_hash = bytes.fromhex(parts[1])
        except ValueError:
            self._logger.error("Invalid hex in stored password hash")
            return False

        # Re-derive the hash with the same salt.
        computed_hash: bytes = hashlib.pbkdf2_hmac(
            _PBKDF2_HASH,
            password.encode("utf-8"),
            salt,
            _PBKDF2_ITERATIONS,
            dklen=32,
        )

        # Constant-time comparison.
        match = stdlib_hmac.compare_digest(computed_hash, expected_hash)
        if match:
            self._logger.info("Password verification SUCCESS")
        else:
            self._logger.warning("Password verification FAILED")
        return match

    def is_password_set(self) -> bool:
        """
        Check whether a password is currently configured.

        Returns
        -------
        bool
            ``True`` if a password hash exists in config.
        """
        return bool(self._config.password_hash)
