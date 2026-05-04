<p align="center">
  <img src="assets/vault_icon.ico" alt="USB Secure Vault" width="100" height="100">
</p>

<h1 align="center">🔐 USB Secure Vault</h1>

<p align="center">
  <strong>A USB-based smart file encryption system that automatically protects your files using a physical USB key.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-7c3aed?style=for-the-badge&logo=letsencrypt&logoColor=white" alt="AES-256-GCM">
  <img src="https://img.shields.io/badge/GUI-PyQt5-41CD52?style=for-the-badge&logo=qt&logoColor=white" alt="PyQt5">
  <img src="https://img.shields.io/badge/Platform-Windows%20|%20Linux%20|%20macOS-lightgrey?style=for-the-badge" alt="Cross-Platform">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License">
</p>

---

## 📖 Overview

**USB Secure Vault** turns any ordinary USB flash drive into a **physical security key** for your files. When your registered USB is plugged in, your files are decrypted and accessible. The moment it's removed — everything is encrypted instantly and automatically.

```
🔓 USB Plugged In   →  Files decrypted & accessible
🔐 USB Removed      →  Files encrypted instantly (< 2 seconds)
```

> No manual interaction needed — everything runs in the background.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔐 **AES-256-GCM Encryption** | Military-grade authenticated encryption with built-in integrity verification |
| 🔄 **Auto Encrypt/Decrypt** | Triggered automatically on USB insertion/removal |
| 🧩 **Multi-Factor Key Derivation** | Key derived from: keyfile + USB serial number + optional password |
| 🖥️ **Professional Dark UI** | PyQt5 interface with dark theme, pulse indicators, and smooth animations |
| 📡 **Background USB Monitoring** | Dedicated thread polls USB status every 2 seconds |
| 🔔 **System Tray Integration** | Runs silently in the background with tray icon |
| ⏱️ **Inactivity Auto-Lock** | Locks and encrypts after configurable idle period |
| 📁 **Drag & Drop** | Drag any folder onto the window to protect it |
| 💾 **Encrypted Backup & Restore** | Backup your encryption key with AES-256-GCM protected files |
| 🛡️ **Secure File Deletion** | 3-pass overwrite (Random + Zeros + 0xFF) before deletion |
| 📋 **Live Activity Log** | Color-coded event log with collapsible view |
| ⚙️ **Configurable Settings** | All settings adjustable via config file |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      USB Secure Vault System                     │
│                                                                  │
│  ┌────────────┐    ┌────────────┐    ┌─────────────────────┐    │
│  │  gui.py    │    │ monitor.py │    │   System Tray       │    │
│  │  (PyQt5)   │◄──│ (Threading)│    │   (Background Mode) │    │
│  └─────┬──────┘    └─────┬──────┘    └─────────────────────┘    │
│        │                 │                                       │
│        ▼                 ▼                                       │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │                    Backend Core Layer                       │  │
│  │                                                            │  │
│  │  ┌────────────┐  ┌──────────────┐  ┌────────────────┐     │  │
│  │  │  auth.py   │  │encryption.py │  │usb_detector.py │     │  │
│  │  │ Key Derive │──│ AES-256-GCM  │  │ USB Detection  │     │  │
│  │  │ HMAC/PBKDF2│  │ Encrypt/Dec  │  │ Serial Numbers │     │  │
│  │  └────────────┘  └──────────────┘  └────────────────┘     │  │
│  │                                                            │  │
│  │  ┌────────────┐  ┌────────────┐  ┌────────────────┐       │  │
│  │  │  backup.py │  │  utils.py  │  │ file_backup.py │       │  │
│  │  │ Key Backup │  │ Config/Log │  │ ZIP Encryption │       │  │
│  │  └────────────┘  └────────────┘  └────────────────┘       │  │
│  └────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
USB-Secure-Vault/
├── main.py              # Entry point — initializes all components
├── gui.py               # PyQt5 GUI — windows, buttons, layout
├── monitor.py           # Background USB monitoring (Threading)
├── encryption.py        # AES-256-GCM encryption engine + secure delete
├── usb_detector.py      # USB detection (Windows/Linux/macOS)
├── auth.py              # Key derivation + authentication + HMAC
├── backup.py            # Encrypted key backup & restore
├── file_backup.py       # AES-encrypted ZIP file backup
├── utils.py             # Configuration management + logging + helpers
│
├── config.example.json  # Example configuration (template)
├── requirements.txt     # Python dependencies
├── assets/              # Application icons
│   └── vault_icon.ico
└── tests/               # Test files
    └── test_files/
```

---

## 🔒 Security Architecture

### Key Derivation (Multi-Factor)

The final AES-256 encryption key is derived from **three independent sources**:

```
┌─────────────────┐  ┌─────────────────┐  ┌─────────────────────┐
│   Keyfile        │  │  USB Serial     │  │  Optional Password  │
│   (32 bytes)     │  │  Number         │  │  (user-defined)     │
│   on USB drive   │  │  (hardware ID)  │  │                     │
└────────┬────────┘  └────────┬────────┘  └──────────┬──────────┘
         │                    │                       │
         └──────────┬─────────┘                       │
                    ▼                                  │
         salt = SHA256(keyfile + serial)               │
                    │                                  │
                    ├──────────────────────────────────┘
                    ▼
         password_key = PBKDF2(password, salt, 100K iterations)
                    │
                    ▼
         combined = keyfile + serial + password_key
                    │
                    ▼
         final_key = SHA256(combined) → 256-bit AES Key
```

> **Anti-Copy Protection:** Copying the keyfile to a different USB won't work — the key is bound to the USB's hardware serial number.

### Encrypted File Format

```
┌──────────┬────────────────┬──────────┬─────────────────────────┐
│  "VLT1"  │  HMAC-SHA256   │  Nonce   │  AES-256-GCM           │
│  Magic   │  (32 bytes)    │ (12 B)   │  Ciphertext + Auth Tag  │
│  (4 B)   │  Integrity     │ Random   │  (16 B tag appended)    │
└──────────┴────────────────┴──────────┴─────────────────────────┘
```

### Security Layers

| Layer | Protection |
|-------|------------|
| **Physical USB** | The registered USB drive must be physically present |
| **Keyfile** | 32-byte cryptographically random file stored on USB |
| **Serial Binding** | Key tied to USB hardware serial — no copying |
| **Password (Optional)** | PBKDF2 with 100,000 iterations |
| **HMAC + GCM Tag** | Dual integrity verification (Defense in Depth) |
| **Secure Delete** | 3-pass overwrite before file removal |
| **Timing-Safe Comparison** | Prevents timing side-channel attacks |
| **Path Traversal Protection** | All paths validated before read/write |

---

## 🚀 Getting Started

### Prerequisites

| Requirement | Details |
|-------------|---------|
| **Python** | 3.9 or newer |
| **OS** | Windows 10/11, Linux, or macOS |
| **USB Drive** | Any USB 2.0/3.0 (minimum 1 MB free space) |

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YOUR_USERNAME/USB-Secure-Vault.git
   cd USB-Secure-Vault
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application:**
   ```bash
   python main.py
   ```

### First-Time Setup

1. Insert your USB drive
2. Launch the application
3. Click **"🔑 Setup USB Key"**
4. Select your USB from the list
5. (Optional) Set an additional password
6. Choose a folder to protect — done!

---

## 📋 Usage

### Daily Workflow

| Event | What Happens |
|-------|-------------|
| **USB Inserted** | Files auto-decrypt → ready to use |
| **USB Removed** | Files auto-encrypt → fully protected |
| **Close Window** | App continues in System Tray |
| **Tray Double-Click** | Window reopens |

### Backup & Restore

- **Backup Key:** Click "💾 Backup Key" → enter a strong password → backup saved
- **Restore Key:** Click "📥 Restore" → select backup file → enter password

> ⚠️ **Warning:** If your USB is lost/damaged and you have no backup, your files **cannot be recovered**.

---

## ⚙️ Configuration

Copy `config.example.json` to `config.json`. The app will also auto-generate it on first run.

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `protected_folder` | string | `""` | Path to the protected folder |
| `usb_serial` | string | `""` | Registered USB serial number |
| `keyfile_name` | string | `.vault_key` | Keyfile name on USB |
| `use_password` | bool | `false` | Enable optional password |
| `auto_lock_minutes` | int | `5` | Inactivity timeout before auto-lock |
| `poll_interval_seconds` | float | `2` | USB check interval |
| `encryption_extension` | string | `.enc` | Extension for encrypted files |
| `max_retries` | int | `3` | Max authentication attempts |

---

## 🛠️ Build Executable

```bash
pyinstaller --noconfirm --onedir --windowed --icon "assets/vault_icon.ico" --name "USB SecureVault" main.py
```

---

## 🔧 Troubleshooting

| Problem | Solution |
|---------|----------|
| USB not detected | Ensure it's properly connected. Check `logs/vault.log` |
| Authentication fails | Verify it's the same USB used during setup |
| Files not encrypting | Check `protected_folder` in settings |
| App won't start | Run `pip install -r requirements.txt`, ensure Python 3.9+ |
| Backup won't restore | Verify the password is correct |

Enable debug logging by setting `"log_level": "DEBUG"` in `config.json`.

---

## 🧰 Tech Stack

| Technology | Usage |
|------------|-------|
| **AES-256-GCM** | File encryption (Authenticated Encryption) |
| **HMAC-SHA256** | File integrity verification |
| **PBKDF2-HMAC-SHA256** | Key derivation (100K iterations) |
| **PyQt5** | Professional desktop GUI |
| **Threading** | Background USB monitoring |
| **ctypes (kernel32.dll)** | Windows USB detection |
| **pyzipper** | AES-encrypted ZIP backups |

---

## 📄 License

This project is licensed under the MIT License.

---

<p align="center">
  <b>USB Secure Vault</b> — Secure your files with a single USB drive 🛡️<br>
  <i>Developed by Khaled Aglan</i>
</p>
