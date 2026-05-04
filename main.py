#!/usr/bin/env python3
"""
USB-Based Smart Secure Vault System
====================================
Entry point — initializes all components and starts the GUI.

This module is responsible for:
    1. Setting up application-wide logging
    2. Loading (or creating) the persistent configuration
    3. Instantiating all core backend components
    4. Launching the PyQt5 GUI event loop
    5. Handling graceful shutdown on SIGINT / SIGTERM

Usage:
    python main.py
"""

from __future__ import annotations

import os
import sys
import signal
import logging
from pathlib import Path

# ---------------------------------------------------------------------------
# Ensure the project root is on sys.path so that sibling modules can be
# imported regardless of the working directory.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from PyQt5.QtWidgets import QApplication

from utils import ConfigManager, setup_logging
from encryption import FileEncryptor
from usb_detector import USBDetector
from auth import AuthManager
from backup import BackupManager
from gui import SecureVaultGUI


def _install_signal_handlers(app: QApplication) -> None:
    """
    Install POSIX signal handlers for graceful shutdown.

    On SIGINT (Ctrl-C) or SIGTERM the application will save config
    and cleanly exit rather than abruptly terminating.
    """

    def _handle_signal(signum: int, _frame) -> None:
        sig_name = signal.Signals(signum).name
        logging.getLogger(__name__).info("Received %s — shutting down…", sig_name)
        # Use QTimer.singleShot to schedule the quit on the Qt event loop
        # so we don't call QApplication.quit() from a signal handler (which
        # is not reentrant-safe on some platforms).
        from PyQt5.QtCore import QTimer
        QTimer.singleShot(0, app.quit)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)


def main() -> int:
    """Application entry point. Returns 0 on success, non-zero on error."""
    # ------------------------------------------------------------------
    # 1. Setup logging
    # ------------------------------------------------------------------
    log_dir = _PROJECT_ROOT / "logs"
    log_dir.mkdir(exist_ok=True)
    # Use a sensible default if the config hasn't been loaded yet.
    logger = setup_logging("DEBUG", str(log_dir))
    logger.info("=" * 60)
    logger.info("USB Secure Vault starting…")
    logger.info("Project root: %s", _PROJECT_ROOT)

    # ------------------------------------------------------------------
    # 2. Load configuration
    # ------------------------------------------------------------------
    config_path = _PROJECT_ROOT / "config.json"
    config_manager = ConfigManager(str(config_path))
    logger.info("Configuration loaded from %s", config_path)

    # ------------------------------------------------------------------
    # 3. Initialize core components
    # ------------------------------------------------------------------
    try:
        encryptor = FileEncryptor(config_manager)
        logger.info("FileEncryptor initialized")

        usb_detector = USBDetector(config_manager)
        logger.info("USBDetector initialized")

        auth_manager = AuthManager(config_manager)
        logger.info("AuthManager initialized")

        backup_manager = BackupManager(config_manager, auth_manager)
        logger.info("BackupManager initialized")
    except Exception as exc:
        logger.critical("Failed to initialize core components: %s", exc, exc_info=True)
        return 1

    # ------------------------------------------------------------------
    # 4. Create QApplication and GUI
    # ------------------------------------------------------------------
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)  # keep alive in system tray

    # Install signal handlers (must happen after QApplication is created
    # so we can safely schedule Qt calls from the handler).
    _install_signal_handlers(app)

    window = SecureVaultGUI(
        config_manager=config_manager,
        encryptor=encryptor,
        usb_detector=usb_detector,
        auth_manager=auth_manager,
        backup_manager=backup_manager,
    )
    window.show()

    # ------------------------------------------------------------------
    # 5. Start USB monitor
    # ------------------------------------------------------------------
    window._usb_monitor_thread.start()
    logger.info("USB monitor thread started")

    # ------------------------------------------------------------------
    # 6. Run Qt event loop
    # ------------------------------------------------------------------
    exit_code: int = app.exec_()

    # ------------------------------------------------------------------
    # 7. Cleanup
    # ------------------------------------------------------------------
    logger.info("Shutting down…")

    # Stop USB monitor
    if window._usb_monitor_thread.isRunning():
        window._usb_monitor_thread.stop()
        window._usb_monitor_thread.wait(3000)
    logger.info("USB monitor stopped")

    # Ensure config is persisted
    try:
        config_manager.save_config()
        logger.info("Configuration saved")
    except Exception as exc:
        logger.error("Failed to save configuration: %s", exc)

    logger.info("USB Secure Vault exited cleanly")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
