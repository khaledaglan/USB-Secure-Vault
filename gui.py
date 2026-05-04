"""
gui.py - PyQt5-based dashboard GUI for the USB-Based Smart Secure Vault System.

Provides the main application window with:
    - Real-time USB status monitoring and auto-encrypt/decrypt
    - Manual encrypt / decrypt / backup / restore operations
    - System tray integration for background operation
    - Modern dark theme with purple accent (security aesthetic)
    - Drag-and-drop folder selection
    - Auto-lock inactivity timer
    - Collapsible activity log with colour-coded entries
"""

import sys
import os
import logging
import time
import threading
from pathlib import Path
from typing import Optional

from PyQt5.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QGroupBox,
    QLabel,
    QPushButton,
    QTextEdit,
    QProgressBar,
    QStatusBar,
    QSystemTrayIcon,
    QMenu,
    QAction,
    QFileDialog,
    QMessageBox,
    QDialog,
    QComboBox,
    QLineEdit,
    QCheckBox,
    QSpinBox,
    QDialogButtonBox,
    QScrollArea,
    QFrame,
    QSplitter,
    QToolButton,
    QGraphicsDropShadowEffect,
    QSizeGrip,
    QInputDialog,
)
from PyQt5.QtCore import (
    Qt,
    QObject,
    pyqtSignal,
    pyqtSlot,
    QThread,
    QTimer,
    QPoint,
    QSize,
    QRect,
    QRectF,
    QPropertyAnimation,
)
from PyQt5.QtGui import (
    QIcon,
    QPixmap,
    QColor,
    QFont,
    QPainter,
    QBrush,
    QPen,
    QRadialGradient,
    QPalette,
)

# ---------------------------------------------------------------------------
# Imports of project modules (they are expected to exist alongside this file)
# ---------------------------------------------------------------------------
from utils import ConfigManager, setup_logging
from encryption import FileEncryptor
from usb_detector import USBDetector
from auth import AuthManager
from backup import BackupManager
from file_backup import FileBackupManager
from monitor import USBMonitor, USBState

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ENCRYPTED_EXT = ".enc"

# ---------------------------------------------------------------------------
# Worker threads
# ---------------------------------------------------------------------------


class EncryptionWorker(QThread):
    """
    Background worker for encryption / decryption of the protected directory.

    Signals:
        progress(int): Percent complete (0-100).
        finished(bool, str): Operation succeeded *flag* and human-readable summary.
        error(str): Human-readable error message on failure.
    """

    progress = pyqtSignal(int)
    finished = pyqtSignal(bool, str)
    error = pyqtSignal(str)

    def __init__(
        self,
        encryptor: FileEncryptor,
        auth_manager: AuthManager,
        config_manager: ConfigManager,
        mode: str = "encrypt",
        key: Optional[bytes] = None,
    ) -> None:
        super().__init__()
        self._encryptor = encryptor
        self._auth_manager = auth_manager
        self._config_manager = config_manager
        self._mode = mode  # "encrypt" or "decrypt"
        self._key = key

    def run(self) -> None:
        try:
            # Authenticate with USB first (or use provided key).
            success: bool
            key: Optional[bytes]
            if self._key is not None:
                success = True
                key = self._key
            else:
                success, key = self._auth_manager.authenticate_usb()
                
            if not success or key is None:
                self.error.emit("USB authentication failed. Ensure the correct USB is inserted.")
                return

            directory: str = self._config_manager.config.get("protected_folder", "")
            if not directory or not os.path.isdir(directory):
                self.error.emit(f"Protected folder does not exist: {directory}")
                return

            self.progress.emit(5)

            # Scan files first to know the total count.
            ext = self._config_manager.config.get("encryption_extension", ENCRYPTED_EXT)
            files: list[str] = []
            for root, _dirs, filenames in os.walk(directory):
                for fname in filenames:
                    fpath = os.path.join(root, fname)
                    if self._mode == "encrypt":
                        if not fname.endswith(ext):
                            files.append(fpath)
                    else:
                        if fname.endswith(ext):
                            files.append(fpath)

            total: int = len(files)
            if total == 0:
                self.progress.emit(100)
                self.finished.emit(True, "No files to process.")
                return

            self.progress.emit(10)

            if self._mode == "encrypt":
                result = self._encryptor.encrypt_directory(directory, key)
            else:
                result = self._encryptor.decrypt_directory(directory, key)

            self.progress.emit(90)

            ok_count: int = len(result.get("success", []))
            fail_count: int = len(result.get("failed", []))

            self.progress.emit(100)

            summary: str = (
                f"{'Encrypted' if self._mode == 'encrypt' else 'Decrypted'} "
                f"{ok_count} file(s)."
            )
            if fail_count:
                summary += f" Failed: {fail_count} file(s)."
            self.finished.emit(fail_count == 0, summary)

        except Exception as exc:
            self.error.emit(str(exc))


class BackupWorker(QThread):
    """Background worker for backup / restore operations."""

    progress = pyqtSignal(int)
    finished = pyqtSignal(bool, str)
    error = pyqtSignal(str)

    def __init__(
        self,
        backup_manager: BackupManager,
        auth_manager: AuthManager,
        config_manager: ConfigManager,
        action: str = "backup",
        backup_path: Optional[str] = None,
    ) -> None:
        super().__init__()
        self._backup_manager = backup_manager
        self._auth_manager = auth_manager
        self._config_manager = config_manager
        self._action = action  # "backup" or "restore"
        self._backup_path = backup_path

    def run(self) -> None:
        try:
            success, key = self._auth_manager.authenticate_usb()
            if not success or key is None:
                self.error.emit("USB authentication failed.")
                return

            self.progress.emit(10)

            if self._action == "backup":
                password: Optional[str] = self._config_manager.config.get("use_password", False)
                pwd_str: Optional[str] = None
                # We rely on the GUI to have collected the password; it is stored
                # temporarily in the backup_manager.  For simplicity we pass key.
                path = self._backup_manager.create_backup(key, pwd_str)
                self.progress.emit(100)
                self.finished.emit(True, f"Backup created:\n{path}")
            else:
                if not self._backup_path:
                    self.error.emit("No backup path specified.")
                    return
                restored = self._backup_manager.restore_from_backup(
                    self._backup_path, None
                )
                if restored is not None:
                    self.progress.emit(100)
                    self.finished.emit(True, "Backup restored successfully.")
                else:
                    self.error.emit("Backup restoration failed.")

        except Exception as exc:
            self.error.emit(str(exc))


class USBMonitorThread(QThread):
    """
    Thin QThread wrapper that starts/stops the ``USBMonitor``.
    Uses signals to relay state changes back to the GUI thread safely.
    """

    usb_inserted = pyqtSignal()
    usb_removed = pyqtSignal()
    usb_error = pyqtSignal(str)

    def __init__(self, monitor: USBMonitor) -> None:
        super().__init__()
        self._monitor = monitor

    def run(self) -> None:
        self._monitor.on_inserted(self.usb_inserted.emit)
        self._monitor.on_removed(self.usb_removed.emit)
        self._monitor.on_error(lambda e: self.usb_error.emit(str(e)))
        self._monitor.start()
        # Keep the QThread alive while monitor runs.
        while self._monitor.is_running():
            self.msleep(200)

    def stop(self) -> None:
        self._monitor.stop()


# ---------------------------------------------------------------------------
# Reusable widgets
# ---------------------------------------------------------------------------


class StatusIndicator(QWidget):
    """A coloured circle indicator (green = OK, red = fail, grey = unknown)."""

    def __init__(self, size: int = 16, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._size = size
        self._color = QColor(100, 100, 100)
        self.setFixedSize(size, size)
        self._pulse_timer = QTimer(self)
        self._pulse_timer.timeout.connect(self._pulse)
        self._pulse_phase = 0.0
        self._pulsing = False

    def set_color(self, color: QColor) -> None:
        self._color = color
        self.update()

    def set_connected(self, connected: bool) -> None:
        if connected:
            self._color = QColor(34, 197, 94)  # green
            self._start_pulse()
        else:
            self._color = QColor(239, 68, 68)  # red
            self._stop_pulse()
        self.update()

    def set_unknown(self) -> None:
        self._color = QColor(100, 100, 100)
        self._stop_pulse()
        self.update()

    def _start_pulse(self) -> None:
        self._pulsing = True
        self._pulse_phase = 0.0
        if not self._pulse_timer.isActive():
            self._pulse_timer.start(40)

    def _stop_pulse(self) -> None:
        self._pulsing = False
        self._pulse_timer.stop()
        self._pulse_phase = 0.0

    def _pulse(self) -> None:
        self._pulse_phase += 0.1
        if self._pulse_phase > 6.2832:
            self._pulse_phase -= 6.2832
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        center = self._size / 2.0
        radius = self._size / 2.0 - 1.0

        # Glow effect when pulsing
        if self._pulsing:
            glow_alpha = int(40 + 25 * (0.5 + 0.5 * (1 if self._pulse_phase < 3.14 else -1)))
            glow_color = QColor(self._color)
            glow_color.setAlpha(glow_alpha)
            painter.setBrush(QBrush(glow_color))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QRect(0, 0, self._size, self._size))

        # Main circle
        gradient = QRadialGradient(center, center, radius)
        lighter = QColor(self._color).lighter(150)
        gradient.setColorAt(0.0, lighter)
        gradient.setColorAt(1.0, self._color)
        painter.setBrush(QBrush(gradient))
        painter.setPen(QPen(QColor(255, 255, 255, 40), 0.5))
        painter.drawEllipse(QRectF(1, 1, self._size - 2, self._size - 2))
        painter.end()


class CardWidget(QFrame):
    """A rounded-corner card with a subtle shadow for grouping UI elements."""

    def __init__(self, title: str = "", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("CardWidget")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        if title:
            title_label = QLabel(title)
            title_label.setObjectName("CardTitle")
            layout.addWidget(title_label)

        self._content_layout = layout

    def add_widget(self, widget: QWidget) -> None:
        self._content_layout.addWidget(widget)

    def add_layout(self, layout) -> None:
        self._content_layout.addLayout(layout)


class CollapsibleLog(QGroupBox):
    """A collapsible activity log with colour-coded entries."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__("📋 Activity Log", parent)
        self._collapsed = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(8, 20, 8, 8)
        outer.setSpacing(4)

        # Collapse toggle button
        self._toggle_btn = QToolButton()
        self._toggle_btn.setText("▼")
        self._toggle_btn.setStyleSheet(
            "QToolButton { border: none; color: #a0a0c0; font-size: 12px; }"
        )
        self._toggle_btn.clicked.connect(self._toggle)
        self._header_layout = QHBoxLayout()
        self._header_layout.addWidget(self._toggle_btn)
        self._header_layout.addStretch()
        self._header_layout.addWidget(QLabel(""))  # placeholder

        self._log_text = QTextEdit()
        self._log_text.setReadOnly(True)
        self._log_text.setMaximumHeight(160)
        self._log_text.setMinimumHeight(60)
        self._log_text.setObjectName("ActivityLog")

        outer.addLayout(self._header_layout)
        outer.addWidget(self._log_text)

    def _toggle(self) -> None:
        self._collapsed = not self._collapsed
        self._log_text.setVisible(not self._collapsed)
        self._toggle_btn.setText("▶" if self._collapsed else "▼")

    def add_entry(self, message: str, level: str = "INFO") -> None:
        color_map = {
            "INFO": "#8b8baa",
            "SUCCESS": "#22c55e",
            "WARNING": "#f59e0b",
            "ERROR": "#ef4444",
            "DEBUG": "#6b7280",
        }
        color = color_map.get(level.upper(), "#8b8baa")
        timestamp = time.strftime("%H:%M:%S")
        html = (
            f'<span style="color:#555;">[{timestamp}]</span> '
            f'<span style="color:{color};font-weight:bold;">[{level.upper()}]</span> '
            f'<span style="color:#c0c0d8;">{message}</span>'
        )
        self._log_text.append(html)
        # Auto-scroll to bottom
        scrollbar = self._log_text.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())


# ---------------------------------------------------------------------------
# Setup Wizard Dialog
# ---------------------------------------------------------------------------


class SetupUSBWizard(QDialog):
    """Multi-step wizard for initial USB key setup."""

    def __init__(
        self,
        usb_detector: USBDetector,
        config_manager: ConfigManager,
        encryptor: FileEncryptor,
        auth_manager: AuthManager,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._detector = usb_detector
        self._config = config_manager
        self._encryptor = encryptor
        self._auth = auth_manager
        self._step = 0
        self._selected_usb = None
        self._keyfile_data: Optional[bytes] = None
        self.setWindowTitle("USB Key Setup Wizard")
        if parent:
            self.setWindowIcon(parent.windowIcon())
        self.setMinimumSize(500, 400)
        self.setStyleSheet(parent.styleSheet() if parent else "")

        self._layout = QVBoxLayout(self)
        self._stack = QWidget()
        self._stack_layout = QVBoxLayout(self._stack)

        self._build_pages()
        self._layout.addWidget(self._stack)

        # Navigation buttons
        nav = QHBoxLayout()
        self._btn_back = QPushButton("⬅ Back")
        self._btn_next = QPushButton("Next ➡")
        self._btn_back.clicked.connect(self._prev_step)
        self._btn_next.clicked.connect(self._next_step)
        nav.addWidget(self._btn_back)
        nav.addStretch()
        nav.addWidget(self._btn_next)
        self._layout.addLayout(nav)

        self._update_navigation()
        self._show_step()

    def _build_pages(self) -> None:
        # --- Page 0: Welcome ---
        page0 = QWidget()
        p0 = QVBoxLayout(page0)
        p0.addWidget(QLabel("Welcome to USB Secure Vault Setup"))
        p0.addWidget(QLabel(
            "This wizard will guide you through setting up a USB security key.\n\n"
            "You will:\n"
            "  1. Select a USB drive\n"
            "  2. Generate an encryption key on the USB\n"
            "  3. Optionally set a password\n\n"
            "⚠ Make sure your USB drive is inserted before continuing."
        ))
        p0.addStretch()
        self._pages = [page0]

        # --- Page 1: Select USB ---
        page1 = QWidget()
        p1 = QVBoxLayout(page1)
        p1.addWidget(QLabel("Select your USB drive:"))
        self._usb_combo = QComboBox()
        p1.addWidget(self._usb_combo)
        self._usb_info_label = QLabel("No USB detected.")
        self._usb_combo.currentIndexChanged.connect(self._on_usb_selected)
        p1.addWidget(self._usb_info_label)
        p1.addStretch()
        self._pages.append(page1)

        # --- Page 2: Generate key ---
        page2 = QWidget()
        p2 = QVBoxLayout(page2)
        p2.addWidget(QLabel("Generate encryption key on USB..."))
        self._key_status_label = QLabel("Waiting...")
        p2.addWidget(self._key_status_label)
        p2.addStretch()
        self._pages.append(page2)

        # --- Page 3: Optional password ---
        page3 = QWidget()
        p3 = QVBoxLayout(page3)
        p3.addWidget(QLabel("Set an additional password (optional):"))
        p3.addWidget(QLabel("Leave blank if you don't want password protection."))
        self._pwd_input = QLineEdit()
        self._pwd_input.setEchoMode(QLineEdit.Password)
        self._pwd_input.setPlaceholderText("Enter password...")
        p3.addWidget(self._pwd_input)
        self._pwd_confirm = QLineEdit()
        self._pwd_confirm.setEchoMode(QLineEdit.Password)
        self._pwd_confirm.setPlaceholderText("Confirm password...")
        p3.addWidget(self._pwd_confirm)
        p3.addStretch()
        self._pages.append(page3)

        # --- Page 4: Done ---
        page4 = QWidget()
        p4 = QVBoxLayout(page4)
        self._done_label = QLabel("Setup complete!")
        self._done_label.setWordWrap(True)
        p4.addWidget(self._done_label)
        p4.addStretch()
        self._pages.append(page4)

    def _show_step(self) -> None:
        for page in self._pages:
            page.setVisible(False)
            self._stack_layout.removeWidget(page)
        self._pages[self._step].setVisible(True)
        self._stack_layout.addWidget(self._pages[self._step])
        self._update_navigation()

        if self._step == 1:
            self._refresh_usb_list()

    def _update_navigation(self) -> None:
        self._btn_back.setEnabled(self._step > 0)
        if self._step == len(self._pages) - 1:
            self._btn_next.setText("✅ Finish")
        else:
            self._btn_next.setText("Next ➡")

    def _refresh_usb_list(self) -> None:
        self._usb_combo.clear()
        drives = self._detector.get_all_usb_drives()
        for d in drives:
            self._usb_combo.addItem(f"{d.label or 'USB'} ({d.serial}) — {d.mount_point}", d)

    def _on_usb_selected(self, index: int) -> None:
        if index >= 0:
            usb = self._usb_combo.itemData(index)
            self._selected_usb = usb
            if usb:
                self._usb_info_label.setText(
                    f"Serial: {usb.serial}\n"
                    f"Label: {usb.label}\n"
                    f"Mount: {usb.mount_point}\n"
                    f"Filesystem: {usb.filesystem}\n"
                    f"Size: {usb.total_size} bytes\n"
                    f"Free: {usb.free_space} bytes"
                )

    def _prev_step(self) -> None:
        if self._step > 0:
            self._step -= 1
            self._show_step()

    def _next_step(self) -> None:
        if self._step == 0:
            self._step = 1
            self._show_step()

        elif self._step == 1:
            if self._selected_usb is None:
                QMessageBox.warning(self, "No USB Selected", "Please select a USB drive.")
                return
            self._step = 2
            self._show_step()
            self._do_generate_key()

        elif self._step == 2:
            if self._keyfile_data is None:
                QMessageBox.warning(self, "Key Error", "Key generation failed or not complete.")
                return
            self._step = 3
            self._show_step()

        elif self._step == 3:
            pwd = self._pwd_input.text()
            pwd_c = self._pwd_confirm.text()
            if pwd and pwd != pwd_c:
                QMessageBox.warning(self, "Password Mismatch", "Passwords do not match.")
                return
            if pwd:
                self._auth.set_password(pwd)
            self._config.config["use_password"] = bool(pwd)
            self._config.save_config()
            self._step = 4
            self._show_step()
            self._done_label.setText(
                "✅ USB Key setup complete!\n\n"
                f"USB Serial: {self._selected_usb.serial if self._selected_usb else 'N/A'}\n"
                "Your files will be automatically encrypted when this USB is removed\n"
                "and decrypted when it is inserted.\n\n"
                "You can now select a folder to protect."
            )

        elif self._step == 4:
            self.accept()

    def _do_generate_key(self) -> None:
        if self._selected_usb is None:
            self._key_status_label.setText("❌ No USB selected.")
            return

        try:
            keyfile_name = self._config.config.get("keyfile_name", ".vault_key")
            keyfile_path = os.path.join(self._selected_usb.mount_point, keyfile_name)
            self._key_status_label.setText(f"Generating keyfile at {keyfile_path} ...")
            QApplication.processEvents()

            generated_path = self._encryptor.generate_keyfile(keyfile_path)
            self._keyfile_data = self._detector.read_keyfile(self._selected_usb)

            # Save config
            self._config.config["usb_serial"] = self._selected_usb.serial
            self._config.save_config()

            self._key_status_label.setText(f"✅ Key generated successfully at:\n{generated_path}")
        except Exception as exc:
            self._key_status_label.setText(f"❌ Key generation failed: {exc}")


# ---------------------------------------------------------------------------
# Settings Dialog
# ---------------------------------------------------------------------------


class SettingsDialog(QDialog):
    """Application settings dialog."""

    def __init__(
        self,
        config_manager: ConfigManager,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._config = config_manager
        self.setWindowTitle("⚙ Settings")
        self.setMinimumSize(420, 350)
        self.setStyleSheet(parent.styleSheet() if parent else "")

        layout = QVBoxLayout(self)

        # Poll interval
        form = QGridLayout()
        form.addWidget(QLabel("USB Poll Interval (s):"), 0, 0)
        self._poll_spin = QSpinBox()
        self._poll_spin.setRange(1, 30)
        self._poll_spin.setValue(int(config_manager.config.get("poll_interval_seconds", 2)))
        form.addWidget(self._poll_spin, 0, 1)

        # Auto-lock minutes
        form.addWidget(QLabel("Auto-lock after (min):"), 1, 0)
        self._lock_spin = QSpinBox()
        self._lock_spin.setRange(1, 120)
        self._lock_spin.setValue(int(config_manager.config.get("auto_lock_minutes", 5)))
        form.addWidget(self._lock_spin, 1, 1)

        # Keyfile name
        form.addWidget(QLabel("Keyfile Name:"), 2, 0)
        self._keyfile_edit = QLineEdit(config_manager.config.get("keyfile_name", ".vault_key"))
        form.addWidget(self._keyfile_edit, 2, 1)

        # Encryption extension
        form.addWidget(QLabel("Encrypted Extension:"), 3, 0)
        self._ext_edit = QLineEdit(config_manager.config.get("encryption_extension", ".enc"))
        form.addWidget(self._ext_edit, 3, 1)

        # Max retries
        form.addWidget(QLabel("Max Auth Retries:"), 4, 0)
        self._retries_spin = QSpinBox()
        self._retries_spin.setRange(1, 10)
        self._retries_spin.setValue(int(config_manager.config.get("max_retries", 3)))
        form.addWidget(self._retries_spin, 4, 1)

        # Use password
        self._pwd_check = QCheckBox("Require password")
        self._pwd_check.setChecked(config_manager.config.get("use_password", False))
        form.addWidget(self._pwd_check, 5, 0, 1, 2)

        layout.addLayout(form)
        layout.addStretch()

        # Buttons
        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(self._save)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def _save(self) -> None:
        self._config.config["poll_interval_seconds"] = self._poll_spin.value()
        self._config.config["auto_lock_minutes"] = self._lock_spin.value()
        self._config.config["keyfile_name"] = self._keyfile_edit.text()
        self._config.config["encryption_extension"] = self._ext_edit.text()
        self._config.config["max_retries"] = self._retries_spin.value()
        self._config.config["use_password"] = self._pwd_check.isChecked()
        self._config.save_config()
        self.accept()


# ---------------------------------------------------------------------------
# Main Window
# ---------------------------------------------------------------------------


class SecureVaultGUI(QMainWindow):
    """
    Main GUI window for USB Secure Vault.

    Provides a card-based dashboard with:
      - USB status card with live indicator
      - Protected folder selector (drag-and-drop supported)
      - Encryption status with progress bar
      - Action buttons: Encrypt, Decrypt, Setup USB, Backup, Restore, Settings
      - Collapsible activity log
      - System tray integration
      - Auto-lock inactivity timer
    """

    def __init__(
        self,
        config_manager: ConfigManager,
        encryptor: FileEncryptor,
        usb_detector: USBDetector,
        auth_manager: AuthManager,
        backup_manager: BackupManager,
    ) -> None:
        super().__init__()
        self._config_manager = config_manager
        self._encryptor = encryptor
        self._usb_detector = usb_detector
        self._auth_manager = auth_manager
        self._backup_manager = backup_manager
        self._file_backup_manager = FileBackupManager()

        self._locked = False
        self._worker: Optional[EncryptionWorker] = None
        self._current_key: Optional[bytes] = None
        self._logger = logging.getLogger(__name__)

        self.setWindowTitle("USB Secure Vault")
        self.setMinimumSize(640, 720)
        self.resize(680, 780)
        self.setAcceptDrops(True)

        self._setup_styles()
        self._setup_ui()
        self._setup_system_tray()
        self._setup_auto_lock_timer()

        # USB monitor
        self._usb_monitor = USBMonitor(
            self._usb_detector,
            poll_interval=self._config_manager.config.get("poll_interval_seconds", 2.0),
        )
        self._usb_monitor_thread = USBMonitorThread(self._usb_monitor)
        self._usb_monitor_thread.usb_inserted.connect(self._on_usb_inserted)
        self._usb_monitor_thread.usb_removed.connect(self._on_usb_removed)
        self._usb_monitor_thread.usb_error.connect(lambda msg: self._add_log_entry(msg, "ERROR"))

        # Initial status refresh
        self._refresh_usb_status()
        self._refresh_folder_status()

        self._add_log_entry("USB Secure Vault started.", "INFO")
        self._add_log_entry("Waiting for USB device...", "INFO")

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _setup_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(12, 12, 12, 12)
        main_layout.setSpacing(10)

        # --- Title bar label ---
        title = QLabel("USB Secure Vault")
        title.setObjectName("AppTitle")
        title.setAlignment(Qt.AlignCenter)
        main_layout.addWidget(title)

        # Scrollable area for cards
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll_content = QWidget()
        scroll_layout = QVBoxLayout(scroll_content)
        scroll_layout.setContentsMargins(0, 0, 4, 0)
        scroll_layout.setSpacing(10)

        # --- USB Status Card ---
        self._usb_card = CardWidget("🔌  USB Status")
        usb_layout = QGridLayout()
        self._usb_indicator = StatusIndicator(size=18)
        self._usb_status_label = QLabel("Checking...")
        self._usb_status_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        self._usb_serial_label = QLabel("Serial: —")
        self._usb_label_label = QLabel("Label: —")
        self._usb_mount_label = QLabel("Mount: —")
        for lbl in (self._usb_serial_label, self._usb_label_label, self._usb_mount_label):
            lbl.setStyleSheet("color: #8888a8; font-size: 12px;")
        usb_layout.addWidget(self._usb_indicator, 0, 0)
        usb_layout.addWidget(self._usb_status_label, 0, 1)
        usb_layout.addWidget(self._usb_serial_label, 1, 0, 1, 2)
        usb_layout.addWidget(self._usb_label_label, 2, 0, 1, 2)
        usb_layout.addWidget(self._usb_mount_label, 3, 0, 1, 2)
        self._usb_card.add_layout(usb_layout)
        scroll_layout.addWidget(self._usb_card)

        # --- Protected Folder Card ---
        self._folder_card = CardWidget("📁  Protected Folder")
        folder_layout = QVBoxLayout()
        self._folder_path_label = QLabel(
            self._config_manager.config.get("protected_folder", "Not set — click below or drag a folder")
        )
        self._folder_path_label.setObjectName("FolderPathLabel")
        self._folder_path_label.setWordWrap(True)
        self._folder_path_label.setStyleSheet("font-size: 12px; padding: 4px;")
        folder_layout.addWidget(self._folder_path_label)
        btn_select = QPushButton("📂  Select Folder")
        btn_select.setObjectName("ActionBtnSecondary")
        btn_select.clicked.connect(self._select_folder)
        folder_layout.addWidget(btn_select)
        self._folder_card.add_layout(folder_layout)
        self._folder_card.setAcceptDrops(True)
        scroll_layout.addWidget(self._folder_card)

        # --- Encryption Status Card ---
        self._enc_card = CardWidget("📊  Encryption Status")
        enc_layout = QVBoxLayout()
        self._enc_files_label = QLabel("Scanning...")
        self._enc_files_label.setStyleSheet("font-size: 13px;")
        self._enc_progress = QProgressBar()
        self._enc_progress.setRange(0, 100)
        self._enc_progress.setValue(0)
        self._enc_progress.setTextVisible(True)
        self._enc_progress.setObjectName("EncProgressBar")
        enc_layout.addWidget(self._enc_files_label)
        enc_layout.addWidget(self._enc_progress)
        self._enc_card.add_layout(enc_layout)
        scroll_layout.addWidget(self._enc_card)

        # --- Action Buttons ---
        actions_layout = QGridLayout()
        actions_layout.setSpacing(8)

        self._btn_encrypt = self._make_action_button("🔒  Encrypt Now", "#7c3aed")
        self._btn_decrypt = self._make_action_button("🔓  Decrypt Now", "#7c3aed")
        self._btn_setup = self._make_action_button("🔑  Setup USB Key", "#6d28d9")
        self._btn_backup = self._make_action_button("💾  Backup Key", "#0891b2")
        self._btn_restore = self._make_action_button("📥  Restore Key", "#0891b2")
        self._btn_settings = self._make_action_button("⚙  Settings", "#475569")

        self._btn_encrypt.clicked.connect(self._encrypt_now)
        self._btn_decrypt.clicked.connect(self._decrypt_now)
        self._btn_setup.clicked.connect(self._setup_usb_key)
        self._btn_backup.clicked.connect(self._create_backup)
        self._btn_restore.clicked.connect(self._restore_backup)
        self._btn_settings.clicked.connect(self._show_settings)

        actions_layout.addWidget(self._btn_encrypt, 0, 0)
        actions_layout.addWidget(self._btn_decrypt, 0, 1)
        actions_layout.addWidget(self._btn_setup, 0, 2)
        actions_layout.addWidget(self._btn_backup, 1, 0)
        actions_layout.addWidget(self._btn_restore, 1, 1)
        actions_layout.addWidget(self._btn_settings, 1, 2)
        scroll_layout.addLayout(actions_layout)

        # --- Data Backup Card ---
        self._data_backup_card = CardWidget("📦  Data Backup")
        db_layout = QGridLayout()
        self._auto_backup_check = QCheckBox("Auto backup files before encryption")
        self._auto_backup_check.setChecked(self._config_manager.config.get("auto_backup_files", True))
        self._auto_backup_check.toggled.connect(self._on_auto_backup_toggled)
        
        self._btn_data_backup = self._make_action_button("🗜  Backup Files", "#f97316")
        self._btn_data_restore = self._make_action_button("📂  Restore Files", "#f97316")
        
        self._btn_data_backup.clicked.connect(self._create_data_backup)
        self._btn_data_restore.clicked.connect(self._restore_data_backup)
        
        db_layout.addWidget(self._auto_backup_check, 0, 0, 1, 2)
        db_layout.addWidget(self._btn_data_backup, 1, 0)
        db_layout.addWidget(self._btn_data_restore, 1, 1)
        self._data_backup_card.add_layout(db_layout)
        scroll_layout.addWidget(self._data_backup_card)

        # --- Activity Log ---
        self._log = CollapsibleLog()
        scroll_layout.addWidget(self._log)

        scroll_layout.addStretch()
        scroll.setWidget(scroll_content)
        main_layout.addWidget(scroll, stretch=1)

        # --- Bottom bar: auto-lock status + lock button ---
        bottom_layout = QHBoxLayout()
        self._lock_status_label = QLabel(
            f"Auto-lock: {self._config_manager.config.get('auto_lock_minutes', 5)} min"
        )
        self._lock_status_label.setStyleSheet("color: #6b7280; font-size: 11px;")
        
        self._credits_label = QLabel("Developed by Khaled Aglan ")
        self._credits_label.setStyleSheet("color: #8b8baa; font-size: 11px; font-weight: bold;")
        self._credits_label.setAlignment(Qt.AlignCenter)
        
        self._lock_btn = QPushButton("🔒  Lock")
        self._lock_btn.setObjectName("LockBtn")
        self._lock_btn.setFixedWidth(90)
        self._lock_btn.clicked.connect(self._toggle_lock)
        bottom_layout.addWidget(self._lock_status_label)
        bottom_layout.addStretch()
        bottom_layout.addWidget(self._credits_label)
        bottom_layout.addStretch()
        bottom_layout.addWidget(self._lock_btn)
        main_layout.addLayout(bottom_layout)

        # --- Status bar ---
        self._status_bar = QStatusBar()
        self.setStatusBar(self._status_bar)
        self._status_bar.showMessage("Ready")

    @staticmethod
    def _make_action_button(text: str, color: str) -> QPushButton:
        btn = QPushButton(text)
        btn.setObjectName("ActionBtn")
        btn.setMinimumHeight(42)
        btn.setCursor(Qt.PointingHandCursor)
        return btn

    # ------------------------------------------------------------------
    # Stylesheet
    # ------------------------------------------------------------------

    def _setup_styles(self) -> None:
        self.setStyleSheet("""
            /* ── Global ──────────────────────────────────── */
            QMainWindow, QDialog {
                background-color: #1e1e2e;
                color: #c0c0d8;
                font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif;
                font-size: 13px;
            }
            QWidget {
                background-color: transparent;
                color: #c0c0d8;
            }
            QScrollArea {
                background-color: transparent;
                border: none;
            }

            /* ── Cards ───────────────────────────────────── */
            #CardWidget {
                background-color: #2a2a3e;
                border: 1px solid #363650;
                border-radius: 12px;
            }
            #CardTitle {
                color: #e0e0f0;
                font-size: 14px;
                font-weight: bold;
                padding-bottom: 4px;
                border-bottom: 1px solid #363650;
            }

            /* ── Title ───────────────────────────────────── */
            #AppTitle {
                color: #e0e0f0;
                font-size: 22px;
                font-weight: bold;
                padding: 8px;
                letter-spacing: 1px;
            }

            /* ── Labels ──────────────────────────────────── */
            #FolderPathLabel {
                color: #a0a0c0;
                background-color: #23233a;
                border: 1px dashed #363650;
                border-radius: 6px;
                padding: 8px;
            }

            /* ── Push Buttons ────────────────────────────── */
            #ActionBtn {
                background-color: #7c3aed;
                color: #ffffff;
                border: none;
                border-radius: 8px;
                font-weight: bold;
                font-size: 13px;
                padding: 8px 12px;
            }
            #ActionBtn:hover {
                background-color: #6d28d9;
            }
            #ActionBtn:pressed {
                background-color: #5b21b6;
            }
            #ActionBtn:disabled {
                background-color: #3b3b52;
                color: #6b6b80;
            }

            #ActionBtnSecondary {
                background-color: #363650;
                color: #c0c0d8;
                border: 1px solid #46466a;
                border-radius: 8px;
                padding: 8px;
                font-size: 12px;
            }
            #ActionBtnSecondary:hover {
                background-color: #46466a;
                border-color: #5a5a80;
            }

            /* ── Lock Button ─────────────────────────────── */
            #LockBtn {
                background-color: #3b3b52;
                color: #c0c0d8;
                border: 1px solid #46466a;
                border-radius: 6px;
                font-size: 11px;
                padding: 4px 8px;
            }
            #LockBtn:hover {
                background-color: #46466a;
            }

            /* ── Progress Bar ────────────────────────────── */
            #EncProgressBar {
                border: 1px solid #363650;
                border-radius: 6px;
                text-align: center;
                color: #c0c0d8;
                background-color: #23233a;
                height: 20px;
                font-size: 11px;
            }
            #EncProgressBar::chunk {
                background-color: qlineargradient(
                    x1:0, y1:0, x2:1, y2:0,
                    stop:0 #7c3aed, stop:1 #a78bfa
                );
                border-radius: 5px;
            }

            /* ── Activity Log ────────────────────────────── */
            #ActivityLog {
                background-color: #1a1a2a;
                border: 1px solid #2a2a3e;
                border-radius: 6px;
                color: #a0a0c0;
                font-family: 'Consolas', 'Courier New', monospace;
                font-size: 11px;
                padding: 4px;
            }
            QGroupBox {
                color: #c0c0d8;
                border: none;
                border-radius: 12px;
                margin-top: 12px;
                padding-top: 8px;
                background-color: #2a2a3e;
                border: 1px solid #363650;
                border-radius: 12px;
                font-weight: bold;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 16px;
                padding: 0 6px;
                color: #e0e0f0;
            }

            /* ── Status Bar ──────────────────────────────── */
            QStatusBar {
                background-color: #181828;
                color: #8888a8;
                font-size: 11px;
                border-top: 1px solid #2a2a3e;
            }

            /* ── Combo Box ───────────────────────────────── */
            QComboBox {
                background-color: #23233a;
                border: 1px solid #363650;
                border-radius: 6px;
                padding: 6px 10px;
                color: #c0c0d8;
            }
            QComboBox::drop-down {
                border: none;
                width: 24px;
            }
            QComboBox QAbstractItemView {
                background-color: #2a2a3e;
                color: #c0c0d8;
                selection-background-color: #7c3aed;
                border: 1px solid #363650;
            }

            /* ── Line Edit ───────────────────────────────── */
            QLineEdit {
                background-color: #23233a;
                border: 1px solid #363650;
                border-radius: 6px;
                padding: 6px 10px;
                color: #c0c0d8;
            }
            QLineEdit:focus {
                border-color: #7c3aed;
            }

            /* ── Spin Box ────────────────────────────────── */
            QSpinBox {
                background-color: #23233a;
                border: 1px solid #363650;
                border-radius: 6px;
                padding: 4px 8px;
                color: #c0c0d8;
            }

            /* ── Check Box ───────────────────────────────── */
            QCheckBox {
                color: #c0c0d8;
                spacing: 8px;
            }
            QCheckBox::indicator {
                width: 16px;
                height: 16px;
                border-radius: 4px;
                border: 1px solid #46466a;
                background-color: #23233a;
            }
            QCheckBox::indicator:checked {
                background-color: #7c3aed;
                border-color: #7c3aed;
            }

            /* ── Dialog Button Box ───────────────────────── */
            QDialogButtonBox QPushButton {
                background-color: #7c3aed;
                color: white;
                border: none;
                border-radius: 6px;
                padding: 8px 20px;
                font-weight: bold;
                min-width: 80px;
            }
            QDialogButtonBox QPushButton:hover {
                background-color: #6d28d9;
            }

            /* ── Tool Button ─────────────────────────────── */
            QToolButton {
                border: none;
                background: transparent;
            }

            /* ── File Dialog ─────────────────────────────── */
            QFileDialog {
                background-color: #1e1e2e;
                color: #c0c0d8;
            }

            /* ── Message Box ─────────────────────────────── */
            QMessageBox {
                background-color: #2a2a3e;
            }
            QMessageBox QLabel {
                color: #c0c0d8;
                font-size: 13px;
            }
            QMessageBox QPushButton {
                background-color: #7c3aed;
                color: white;
                border: none;
                border-radius: 6px;
                padding: 6px 16px;
                min-width: 70px;
            }

            /* ── Scrollbar ───────────────────────────────── */
            QScrollBar:vertical {
                background-color: #1a1a2a;
                width: 10px;
                border-radius: 5px;
            }
            QScrollBar::handle:vertical {
                background-color: #46466a;
                border-radius: 5px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #5a5a80;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0;
            }
            QScrollBar:horizontal {
                background-color: #1a1a2a;
                height: 10px;
                border-radius: 5px;
            }
            QScrollBar::handle:horizontal {
                background-color: #46466a;
                border-radius: 5px;
                min-width: 20px;
            }
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
                width: 0;
            }
        """)

    # ------------------------------------------------------------------
    # System tray
    # ------------------------------------------------------------------

    def _setup_system_tray(self) -> None:
        self._tray_icon = QSystemTrayIcon(self)
        # Use a generated pixmap as the icon (purple shield)
        pixmap = QPixmap(32, 32)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        # Shield shape
        from PyQt5.QtGui import QPolygonF
        from PyQt5.QtCore import QPointF
        shield = QPolygonF([
            QPointF(16, 2), QPointF(28, 8), QPointF(28, 18),
            QPointF(16, 30), QPointF(4, 18), QPointF(4, 8),
        ])
        painter.setBrush(QBrush(QColor("#7c3aed")))
        painter.setPen(QPen(QColor("#a78bfa"), 1.5))
        painter.drawPolygon(shield)
        # Lock symbol
        painter.setPen(QPen(QColor("#ffffff"), 2))
        painter.drawLine(QPointF(13, 17), QPointF(19, 17))
        painter.drawLine(QPointF(16, 17), QPointF(16, 22))
        painter.drawEllipse(QRectF(12, 11, 8, 8))
        painter.end()
        icon = QIcon(pixmap)
        self.setWindowIcon(icon)
        self._tray_icon.setIcon(icon)
        self._tray_icon.setToolTip("USB Secure Vault")

        tray_menu = QMenu()
        action_show = tray_menu.addAction("🔍 Show Vault")
        action_show.triggered.connect(self._show_from_tray)
        tray_menu.addSeparator()
        action_lock = tray_menu.addAction("🔒 Lock Now")
        action_lock.triggered.connect(self._lock_app)
        tray_menu.addSeparator()
        action_quit = tray_menu.addAction("❌ Quit")
        action_quit.triggered.connect(self._quit_app)
        self._tray_icon.setContextMenu(tray_menu)
        self._tray_icon.activated.connect(self._on_tray_activated)
        self._tray_icon.show()

    def _on_tray_activated(self, reason) -> None:
        if reason == QSystemTrayIcon.DoubleClick:
            self._show_from_tray()

    def _show_from_tray(self) -> None:
        self._unlock_app()
        self.showNormal()
        self.activateWindow()
        self.raise_()

    # ------------------------------------------------------------------
    # Auto-lock timer
    # ------------------------------------------------------------------

    def _setup_auto_lock_timer(self) -> None:
        minutes = self._config_manager.config.get("auto_lock_minutes", 5)
        self._auto_lock_seconds = minutes * 60
        self._inactivity_timer = QTimer(self)
        self._inactivity_timer.setSingleShot(True)
        self._inactivity_timer.timeout.connect(self._auto_lock)
        self._reset_inactivity_timer()

    def _reset_inactivity_timer(self) -> None:
        if self._locked:
            return
        self._inactivity_timer.start(self._auto_lock_seconds * 1000)

    def _auto_lock(self) -> None:
        self._lock_app()
        self._add_log_entry("Auto-locked due to inactivity.", "WARNING")

    # ------------------------------------------------------------------
    # Lock / Unlock
    # ------------------------------------------------------------------

    def _toggle_lock(self) -> None:
        if self._locked:
            self._unlock_app()
        else:
            self._lock_app()

    def _lock_app(self) -> None:
        self._locked = True
        self._lock_btn.setText("🔓  Unlock")
        self._set_buttons_enabled(False)
        self._update_status("Application locked.", "warning")
        self._add_log_entry("Vault locked.", "WARNING")
        # Encrypt on lock
        self._encrypt_now()
        # Clear the key from memory so it can't be used until USB is re-inserted
        self._current_key = None

    def _unlock_app(self) -> None:
        if not self._locked:
            return
        # Verify USB is present
        if not self._usb_detector.is_usb_present():
            self._update_status("Cannot unlock: USB not present.", "error")
            self._add_log_entry("Unlock failed: USB not detected.", "ERROR")
            QMessageBox.warning(
                self, "Locked",
                "Insert the correct USB device to unlock the vault."
            )
            return
        success, _key = self._auth_manager.authenticate_usb()
        if not success:
            self._update_status("USB authentication failed.", "error")
            self._add_log_entry("Unlock failed: authentication error.", "ERROR")
            QMessageBox.warning(
                self, "Locked",
                "USB authentication failed. Ensure the correct USB is inserted."
            )
            return
        self._current_key = _key
        self._locked = False
        self._lock_btn.setText("🔒  Lock")
        self._set_buttons_enabled(True)
        self._reset_inactivity_timer()
        self._update_status("Vault unlocked.", "success")
        self._add_log_entry("Vault unlocked.", "SUCCESS")
        # Auto-decrypt on unlock
        self._decrypt_now()

    def _set_buttons_enabled(self, enabled: bool) -> None:
        for btn in (self._btn_encrypt, self._btn_decrypt, self._btn_backup,
                     self._btn_restore, self._btn_setup):
            btn.setEnabled(enabled)

    # ------------------------------------------------------------------
    # USB events
    # ------------------------------------------------------------------

    def _on_usb_inserted(self) -> None:
        self._add_log_entry("USB device inserted. Authenticating...", "INFO")
        self._update_status("USB detected — authenticating...", "info")
        self._refresh_usb_status()
        self._reset_inactivity_timer()

        success, key = self._auth_manager.authenticate_usb()
        if success:
            self._current_key = key
            # Auto-decrypt if not locked and folder is set
            if not self._locked and self._config_manager.config.get("protected_folder"):
                self._decrypt_now()
        else:
            self._update_status("USB Authentication Failed.", "error")
            self._add_log_entry("USB Auth failed on insertion.", "ERROR")

    def _on_usb_removed(self) -> None:
        self._add_log_entry("⚠ USB device removed! Encrypting files...", "WARNING")
        self._update_status("USB removed — encrypting files...", "warning")
        self._refresh_usb_status()
        self._lock_app()

    # ------------------------------------------------------------------
    # Folder selection
    # ------------------------------------------------------------------

    def _select_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(
            self, "Select Protected Folder",
            self._config_manager.config.get("protected_folder", "")
        )
        if path:
            self._config_manager.config["protected_folder"] = path
            self._config_manager.save_config()
            self._folder_path_label.setText(path)
            self._add_log_entry(f"Protected folder set: {path}", "INFO")
            self._update_status(f"Folder: {path}", "info")
            self._refresh_folder_status()

    def _on_auto_backup_toggled(self, checked: bool) -> None:
        self._config_manager.config["auto_backup_files"] = checked
        self._config_manager.save_config()

    def _trigger_data_backup_flow(self, folder: str) -> bool:
        password, ok = QInputDialog.getText(
            self, "Backup Password", "Enter password for ZIP backup:", QLineEdit.Password
        )
        if not ok or not password:
            self._add_log_entry("Backup cancelled by user.", "WARNING")
            return False
            
        backup_dir = self._config_manager.data_backup_dir
        default_name = os.path.join(backup_dir, os.path.basename(folder) + "_data_backup.zip")
        dest_path, _ = QFileDialog.getSaveFileName(
            self, "Save Backup ZIP", default_name, "ZIP Files (*.zip)"
        )
        if not dest_path:
            self._add_log_entry("Backup cancelled by user.", "WARNING")
            return False
            
        self._update_status("Creating secure backup...", "info")
        self._add_log_entry("Creating password-protected ZIP...", "INFO")
        QApplication.processEvents()
        
        success = self._file_backup_manager.create_secure_zip(folder, dest_path, password)
        if success:
            self._add_log_entry(f"Secure backup created: {dest_path}", "SUCCESS")
            return True
        else:
            self._add_log_entry("Secure backup failed.", "ERROR")
            QMessageBox.critical(self, "Backup Error", "Failed to create secure ZIP backup.")
            return False

    def _create_data_backup(self) -> None:
        folder = self._config_manager.config.get("protected_folder", "")
        if not folder or not os.path.isdir(folder):
            QMessageBox.warning(self, "No folder", "Please select a protected folder first.")
            return
        self._trigger_data_backup_flow(folder)

    def _restore_data_backup(self) -> None:
        backup_dir = self._config_manager.data_backup_dir
        zip_path, _ = QFileDialog.getOpenFileName(
            self, "Select Backup ZIP", backup_dir, "ZIP Files (*.zip);;All Files (*)"
        )
        if not zip_path:
            return
            
        extract_to: str = QFileDialog.getExistingDirectory(
            self, "Select Extract Location", os.path.dirname(zip_path)
        )
        if not extract_to:
            return
            
        password, ok = QInputDialog.getText(
            self, "Backup Password", "Enter password to decrypt ZIP:", QLineEdit.Password
        )
        if not ok or not password:
            return
            
        self._update_status("Extracting secure backup...", "info")
        self._add_log_entry("Extracting password-protected ZIP...", "INFO")
        QApplication.processEvents()
        
        success = self._file_backup_manager.extract_secure_zip(zip_path, extract_to, password)
        if success:
            self._add_log_entry("Backup extraction successful.", "SUCCESS")
            QMessageBox.information(self, "Restore Success", f"Files extracted to:\n{extract_to}")
            self._update_status("Extraction successful.", "success")
        else:
            self._add_log_entry("Backup extraction failed (wrong password?).", "ERROR")
            QMessageBox.critical(self, "Restore Error", "Failed to extract ZIP. Ensure password is correct.")
            self._update_status("Extraction failed.", "error")

    # ------------------------------------------------------------------
    # Encrypt / Decrypt
    # ------------------------------------------------------------------

    def _encrypt_now(self) -> None:
        folder = self._config_manager.config.get("protected_folder", "")
        if not folder or not os.path.isdir(folder):
            self._add_log_entry("No protected folder configured.", "WARNING")
            return

        if getattr(self, '_auto_backup_check', None) and self._auto_backup_check.isChecked():
            if not self._trigger_data_backup_flow(folder):
                return

        self._set_buttons_enabled(False)
        self._update_status("Encrypting files...", "info")
        self._add_log_entry("Starting encryption...", "INFO")

        self._worker = EncryptionWorker(
            self._encryptor, self._auth_manager, self._config_manager, mode="encrypt", key=self._current_key
        )
        self._worker.progress.connect(self._on_enc_progress)
        self._worker.finished.connect(self._on_enc_finished)
        self._worker.error.connect(self._on_enc_error)
        self._worker.start()

    def _decrypt_now(self) -> None:
        folder = self._config_manager.config.get("protected_folder", "")
        if not folder or not os.path.isdir(folder):
            self._add_log_entry("No protected folder configured.", "WARNING")
            return

        self._set_buttons_enabled(False)
        self._update_status("Decrypting files...", "info")
        self._add_log_entry("Starting decryption...", "INFO")

        self._worker = EncryptionWorker(
            self._encryptor, self._auth_manager, self._config_manager, mode="decrypt", key=self._current_key
        )
        self._worker.progress.connect(self._on_enc_progress)
        self._worker.finished.connect(self._on_dec_finished)
        self._worker.error.connect(self._on_enc_error)
        self._worker.start()

    @pyqtSlot(int)
    def _on_enc_progress(self, value: int) -> None:
        self._enc_progress.setValue(value)

    @pyqtSlot(bool, str)
    def _on_enc_finished(self, success: bool, message: str) -> None:
        if success:
            self._add_log_entry(f"Encryption complete: {message}", "SUCCESS")
            self._update_status("Encryption complete.", "success")
        else:
            self._add_log_entry(f"Encryption finished with issues: {message}", "WARNING")
            self._update_status("Encryption done (some failures).", "warning")
        self._set_buttons_enabled(True if not self._locked else False)
        self._refresh_folder_status()
        self._worker = None

    @pyqtSlot(bool, str)
    def _on_dec_finished(self, success: bool, message: str) -> None:
        if success:
            self._add_log_entry(f"Decryption complete: {message}", "SUCCESS")
            self._update_status("Decryption complete.", "success")
        else:
            self._add_log_entry(f"Decryption finished with issues: {message}", "WARNING")
            self._update_status("Decryption done (some failures).", "warning")
        self._set_buttons_enabled(True if not self._locked else False)
        self._refresh_folder_status()
        self._worker = None

    @pyqtSlot(str)
    def _on_enc_error(self, message: str) -> None:
        self._add_log_entry(f"Error: {message}", "ERROR")
        self._update_status(f"Error: {message}", "error")
        self._set_buttons_enabled(True if not self._locked else False)
        self._worker = None

    # ------------------------------------------------------------------
    # Setup wizard
    # ------------------------------------------------------------------

    def _setup_usb_key(self) -> None:
        wizard = SetupUSBWizard(
            self._usb_detector, self._config_manager,
            self._encryptor, self._auth_manager, parent=self
        )
        if wizard.exec_() == QDialog.Accepted:
            self._add_log_entry("USB key setup completed.", "SUCCESS")
            self._update_status("USB key configured.", "success")
            self._refresh_usb_status()

    # ------------------------------------------------------------------
    # Backup / Restore
    # ------------------------------------------------------------------

    def _create_backup(self) -> None:
        try:
            success, key = self._auth_manager.authenticate_usb()
            if not success or key is None:
                self._add_log_entry("USB authentication failed for backup.", "ERROR")
                QMessageBox.warning(self, "Error", "USB authentication failed.")
                return
            password, ok = QInputDialog.getText(
                self, "Backup Password", "Create a strong password for your Backup Key:", QLineEdit.Password
            )
            if not ok or not password:
                return

            backup_dir = self._config_manager.config.get("backup_dir", "")
            path = self._backup_manager.create_backup(key, password, backup_type="local")
            self._add_log_entry(f"Backup created: {path}", "SUCCESS")
            self._update_status("Backup created.", "success")
            QMessageBox.information(self, "Backup", f"Backup created:\n{path}")
        except Exception as exc:
            self._add_log_entry(f"Backup error: {exc}", "ERROR")
            QMessageBox.critical(self, "Backup Error", str(exc))

    def _restore_backup(self) -> None:
        backup_dir = self._config_manager.backup_dir
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Backup File", backup_dir, "Backup Files (*.backup_key *.bak);;All Files (*)"
        )
        if not path:
            return
            
        password, ok = QInputDialog.getText(
            self, "Backup Password", "Enter the password used to encrypt this Backup Key:", QLineEdit.Password
        )
        if not ok or not password:
            return
            
        try:
            self._set_buttons_enabled(False)
            self._add_log_entry(f"Restoring backup from: {path}", "INFO")
            self._update_status("Restoring backup...", "info")

            restored = self._backup_manager.restore_from_backup(path, password)
            if restored is not None:
                self._add_log_entry("Backup restored successfully.", "SUCCESS")
                self._update_status("Backup restored.", "success")
                QMessageBox.information(self, "Restore", "Backup restored successfully.")
            else:
                self._add_log_entry("Backup restoration failed.", "ERROR")
                QMessageBox.warning(self, "Restore", "Backup restoration failed.")
        except Exception as exc:
            self._add_log_entry(f"Restore error: {exc}", "ERROR")
            QMessageBox.critical(self, "Restore Error", str(exc))
        finally:
            self._set_buttons_enabled(True if not self._locked else False)

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def _show_settings(self) -> None:
        dlg = SettingsDialog(self._config_manager, parent=self)
        if dlg.exec_() == QDialog.Accepted:
            self._add_log_entry("Settings updated.", "INFO")
            # Update auto-lock timer
            minutes = self._config_manager.config.get("auto_lock_minutes", 5)
            self._auto_lock_seconds = minutes * 60
            self._lock_status_label.setText(f"Auto-lock: {minutes} min")
            self._reset_inactivity_timer()
            # Update poll interval
            self._usb_monitor._poll_interval = self._config_manager.config.get(
                "poll_interval_seconds", 2.0
            )

    # ------------------------------------------------------------------
    # Status helpers
    # ------------------------------------------------------------------

    def _update_status(self, message: str, status_type: str = "info") -> None:
        icon_map = {"info": "ℹ️", "success": "✅", "warning": "⚠️", "error": "❌"}
        prefix = icon_map.get(status_type, "ℹ️")
        self._status_bar.showMessage(f"{prefix}  {message}", 5000)

    def _add_log_entry(self, message: str, level: str = "INFO") -> None:
        self._log.add_entry(message, level)
        self._logger.log(
            getattr(logging, level.upper(), logging.INFO),
            "GUI: %s",
            message,
        )

    def _refresh_usb_status(self) -> None:
        usb_info = self._usb_detector.find_target_usb()
        if usb_info:
            self._usb_indicator.set_connected(True)
            self._usb_status_label.setText("● Connected")
            self._usb_status_label.setStyleSheet(
                "font-weight: bold; font-size: 14px; color: #22c55e;"
            )
            self._usb_serial_label.setText(f"Serial: {usb_info.serial}")
            self._usb_label_label.setText(f"Label: {usb_info.label or '—'}")
            self._usb_mount_label.setText(f"Mount: {usb_info.mount_point}")
            self._tray_icon.setToolTip(f"USB Secure Vault — Connected ({usb_info.label})")
        else:
            present = self._usb_detector.is_usb_present()
            if present:
                self._usb_indicator.set_unknown()
                self._usb_status_label.setText("● USB present (not configured)")
                self._usb_status_label.setStyleSheet(
                    "font-weight: bold; font-size: 14px; color: #f59e0b;"
                )
            else:
                self._usb_indicator.set_connected(False)
                self._usb_status_label.setText("○ Disconnected")
                self._usb_status_label.setStyleSheet(
                    "font-weight: bold; font-size: 14px; color: #ef4444;"
                )
            self._usb_serial_label.setText("Serial: —")
            self._usb_label_label.setText("Label: —")
            self._usb_mount_label.setText("Mount: —")
            self._tray_icon.setToolTip("USB Secure Vault — No USB")

    def _refresh_folder_status(self) -> None:
        folder = self._config_manager.config.get("protected_folder", "")
        if not folder or not os.path.isdir(folder):
            self._enc_files_label.setText("No folder configured.")
            self._enc_progress.setValue(0)
            return

        ext = self._config_manager.config.get("encryption_extension", ENCRYPTED_EXT)
        total: int = 0
        encrypted: int = 0
        for root, _dirs, files in os.walk(folder):
            for f in files:
                total += 1
                if f.endswith(ext):
                    encrypted += 1

        plain = total - encrypted
        pct = int((encrypted / total * 100)) if total else 0
        self._enc_files_label.setText(f"Files: {encrypted} encrypted / {plain} plain  (total: {total})")
        self._enc_progress.setValue(pct)
        self._enc_progress.setFormat(f"{pct}% encrypted")

    # ------------------------------------------------------------------
    # Drag and drop
    # ------------------------------------------------------------------

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            url = event.mimeData().urls()[0]
            if url.isLocalFile():
                event.acceptProposedAction()
            else:
                event.ignore()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802
        url = event.mimeData().urls()[0]
        path = url.toLocalFile()
        if os.path.isdir(path):
            self._config_manager.config["protected_folder"] = path
            self._config_manager.save_config()
            self._folder_path_label.setText(path)
            self._add_log_entry(f"Protected folder set (drag & drop): {path}", "INFO")
            self._update_status(f"Folder: {path}", "info")
            self._refresh_folder_status()
        else:
            self._add_log_entry("Only folders can be dropped.", "WARNING")

    # ------------------------------------------------------------------
    # Window events
    # ------------------------------------------------------------------

    def closeEvent(self, event) -> None:  # noqa: N802
        """Minimize to system tray instead of closing."""
        event.ignore()
        self.hide()
        self._tray_icon.showMessage(
            "USB Secure Vault",
            "Application is still running in the system tray.",
            QSystemTrayIcon.Information,
            2000,
        )

    def _quit_app(self) -> None:
        """Actually quit the application."""
        self._tray_icon.hide()
        if self._usb_monitor_thread.isRunning():
            self._usb_monitor_thread.stop()
            self._usb_monitor_thread.wait(3000)
        QApplication.instance().quit()

    # ------------------------------------------------------------------
    # Override event to reset inactivity timer on any user interaction
    # ------------------------------------------------------------------

    def mousePressEvent(self, event) -> None:  # noqa: N802
        super().mousePressEvent(event)
        self._reset_inactivity_timer()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        super().keyPressEvent(event)
        self._reset_inactivity_timer()
