# User Guide - OpenSSL Encrypt

## Table of Contents

1. [Installation](#installation)
2. [Getting Started](#getting-started)
3. [Command-Line Interface](#command-line-interface)
4. [Graphical User Interface](#graphical-user-interface)
5. [Examples](#examples)
6. [Password Management](#password-management)
7. [Security Templates](#security-templates)
8. [Advanced Features](#advanced-features)
9. [Troubleshooting](#troubleshooting)
10. [Build from Source](cross-platform)

## Installation

### System Requirements

- **Python**: 3.11 or higher (3.11–3.14 supported)
- **Operating System**: Windows, macOS, Linux
- **Memory**: Minimum 512MB RAM (2GB+ recommended for paranoid security settings)
- **Storage**: 100MB for installation plus encrypted file storage space

## Flutter Desktop GUI Installation

### Overview

The desktop GUI is a separate application, developed and released in its own
project, **openssl_encrypt_gui** (https://gitlab.rm-rf.ch/world/openssl_encrypt_gui).
This repository and its Flatpak (`com.opensslencrypt.OpenSSLEncrypt`) contain
the command-line tool only; the GUI is not built from here. Building the GUI
from source needs the Flutter SDK; the prerequisites are in the GUI project's
README.

### Installation Options

#### Option 1: Flatpak (Linux only)

**Prerequisites**: Flatpak must be installed on your system.

```bash
# Add the repository
flatpak remote-add --if-not-exists openssl-encrypt https://flatpak.rm-rf.ch/openssl-encrypt.flatpakrepo

# Install the command-line app
flatpak install openssl-encrypt com.opensslencrypt.OpenSSLEncrypt

# Run it
flatpak run com.opensslencrypt.OpenSSLEncrypt --help
```

The desktop GUI is its own Flatpak app (`com.opensslencrypt.OpenSSLEncryptGui`), built
from the GUI project. To build the command-line Flatpak locally, run
`./build-flatpak.sh --local-install` in the `flatpak/` directory
(`--build-flutter` is no longer accepted).

#### Option 2: Manual Installation (All Platforms)

**Step 1: Clone the Repository**
```bash
git clone https://gitlab.rm-rf.ch/world/openssl_encrypt/
cd openssl_encrypt
```

**Step 2: Install OpenSSL Encrypt CLI**

Choose one of the following methods:

**Method A: Install from PyPI (Recommended)**
```bash
pip install openssl_encrypt
```

**Method B: Build and Install Locally**
```bash
# From the main project directory
pip install -e .
```

**Step 3: Install the Desktop GUI (separate project)**

The desktop GUI is now maintained and released as its own project,
**openssl_encrypt_gui** (https://gitlab.rm-rf.ch/world/openssl_encrypt_gui). It
is no longer built from this repository. Install it one of these ways:

- **Flatpak** — the GUI's own Flatpak app (`com.opensslencrypt.OpenSSLEncryptGui`).
- **From source** — clone `openssl_encrypt_gui` and follow its README to run
  `flutter build <linux|macos|windows> --release`, then put the resulting
  launcher on `PATH` as `openssl-encrypt-gui` (or point `OPENSSL_ENCRYPT_GUI` at
  it).

**Step 4: Launch the GUI**

With the CLI installed, `openssl-encrypt --gui` locates and starts the installed
desktop GUI (via the Flatpak, a known install location, `OPENSSL_ENCRYPT_GUI`,
or an `openssl-encrypt-gui` launcher on `PATH`). You can also start the GUI
directly.

### Integration with CLI

The desktop GUI shells out to the installed OpenSSL Encrypt CLI and adapts to the
CLI version it is paired with (via the CLI's `capabilities` manifest), so a
single GUI build works against the CLI it finds.

### Troubleshooting Flutter Installation

**Problem**: `flutter doctor` shows issues
**Solution**: Follow the specific recommendations provided by `flutter doctor` output

**Problem**: Build fails with missing dependencies
**Solution**:
```bash
# Linux: Install additional build dependencies
sudo apt-get install build-essential libgtk-3-dev

# Ensure Flutter is properly configured
flutter config --enable-linux-desktop  # Linux
flutter config --enable-macos-desktop  # macOS
flutter config --enable-windows-desktop  # Windows
```

**Problem**: GUI fails to find CLI installation
**Solution**: Ensure the `openssl_encrypt` Python package is installed and accessible from your PATH

### Installation Methods

#### From PyPI (Recommended)

The easiest way to install is via pip from PyPI:

```bash
pip install openssl_encrypt
```

#### From GitLab Package Registry

The package is also available from the custom GitLab package registry:

```bash
# Configure pip to use the custom package registry
pip config set global.extra-index-url https://gitlab.rm-rf.ch/api/v4/projects/world%2Fopenssl_encrypt/packages/pypi/simple

# Install the package
pip install openssl_encrypt
```

#### From Source

1. Clone or download the repository:
```bash
git clone https://gitlab.rm-rf.ch/world/openssl_encrypt.git
cd openssl_encrypt
```

2. Install required packages:
```bash
pip install -r requirements-prod.txt
```

3. Install the package:
```bash
pip install -e .
```
#### From Flatpak
See [here](https://flatpak.rm-rf.ch/)

### Core Dependencies

The installation automatically includes these critical dependencies:

- **cryptography**: Core cryptographic operations
- **argon2-cffi**: Memory-hard password hashing
- **PyYAML**: Configuration file support

### Optional Dependencies

#### Post-Quantum Cryptography
For extended post-quantum algorithm support:

**Standard Installation:**
```bash
pip install liboqs-python
```

**Manual Installation (if PyPI package unavailable):**

If the PyPI package is not available, you can manually install the required C libraries and Python bindings:

*Step 1: Install system dependencies and build C libraries:*
```bash
# On Fedora/CentOS/RHEL
sudo dnf install git gcc cmake ninja-build make golang python3-devel openssl-devel

# On Debian/Ubuntu (use apt instead)
sudo apt-get install git gcc cmake ninja-build make golang python3-dev libssl-dev

# Clone and build liboqs
git clone --recurse-submodules https://github.com/open-quantum-safe/liboqs.git
cd liboqs
mkdir build && cd build
cmake -GNinja -DCMAKE_INSTALL_PREFIX=/usr/local ..
ninja
sudo ninja install
```

*Step 2: Install Python bindings:*
```bash
pip install --user git+https://github.com/open-quantum-safe/liboqs-python.git
sudo ldconfig
```

*Step 3: Configure library path (if needed):*
```bash
export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:/usr/local/lib
```

*Step 4: Verify installation:*
```python
import oqs
print(oqs.get_enabled_kem_mechanisms())
```

#### Whirlpool Hash Algorithm

The package requires Python 3.11 or higher and installs the Whirlpool module `whirlpool-py311>=1.0.0` as a dependency.

If you encounter installation issues, see the [Whirlpool Troubleshooting](#whirlpool-troubleshooting) section.

### Development Installation

For development and testing:

```bash
# Install with development dependencies
pip install -e ".[dev]"

# Or manually install development tools
pip install pytest pylint black mypy bandit
```

### Verifying Installation

Test your installation:

```bash
# Check version
python -m openssl_encrypt.cli --version

# Run basic functionality test
python -m openssl_encrypt.crypt security-info

# Run unit tests (recommended)
python -m pytest openssl_encrypt/unittests/
```

### Offline Installation

For air-gapped systems:

1. Download the wheel file from PyPI or GitLab
2. Transfer to the target system
3. Install using:

```bash
pip install openssl_encrypt-*.whl
```

## Getting Started

### First Steps

1. **Verify Installation**:
```bash
python -m openssl_encrypt.crypt --help
```

2. **Create a Test File**:
```bash
echo "Hello, World!" > test.txt
```

3. **Encrypt the File**:
```bash
python -m openssl_encrypt.crypt encrypt -i test.txt
# You'll be prompted for a password
```

4. **Decrypt the File**:
```bash
python -m openssl_encrypt.crypt decrypt -i test.txt.enc -o decrypted.txt
```

5. **Verify the Content**:
```bash
cat decrypted.txt
```

### Choosing Your Interface

**Command-Line Interface (CLI)**:
- Best for automation, scripting, and advanced users
- Full feature access with extensive configuration options
- Ideal for server environments and batch operations

**Graphical User Interface (GUI)**:
- User-friendly for beginners
- Visual feedback and intuitive controls
- Great for occasional use and one-off operations

## Command-Line Interface

### Basic Syntax

```bash
python -m openssl_encrypt.crypt ACTION [OPTIONS]
```

### Available Actions

| Action | Description |
|--------|-------------|
| `encrypt` | Encrypt a file with a password |
| `decrypt` | Decrypt a file with a password |
| `shred` | Securely delete a file by overwriting its contents |
| `generate-password` | Generate a secure random password |
| `security-info` | Show security recommendations |
| `check-argon2` | Check Argon2 support |

### Core Options

| Option | Description |
|--------|-------------|
| `-i`, `--input` | Input file or directory |
| `-o`, `--output` | Output file (optional for decrypt to stdout) |
| `-p`, `--password` | Password (prompts if not provided) |
| `-q`, `--quiet` | Suppress all output except errors |
| `-f`, `--overwrite` | Overwrite input file with output |
| `-s`, `--shred` | Securely delete original file after operation |
| `--progress` | Show progress bar for large files |
| `--verbose` | Show detailed operation information |

### Algorithm Selection

| Option | Algorithm | Description |
|--------|-----------|-------------|
| `--algorithm fernet` | Fernet | AES-128-CBC with HMAC. The parser default, but only written when you give a hash or KDF option yourself; without one, `encrypt` uses the Standard profile and writes its AES-256-GCM → ChaCha20-Poly1305 cascade (see [Security Templates](#security-templates)) |
| `--algorithm aes-gcm` | AES-GCM | AES-256 with authentication |
| `--algorithm aes-gcm-siv` | AES-GCM-SIV | Nonce-misuse resistant |
| `--algorithm chacha20-poly1305` | ChaCha20-Poly1305 | Stream cipher alternative |
| `--algorithm xchacha20-poly1305` | XChaCha20-Poly1305 | Extended nonce space |

### Post-Quantum Options

| Option | Algorithm | Security Level |
|--------|-----------|---------------|
| `--algorithm ml-kem-512-hybrid` | ML-KEM-512 + AES | Level 1 (AES-128 equivalent) |
| `--algorithm ml-kem-768-hybrid` | ML-KEM-768 + AES | Level 3 (AES-192 equivalent) |
| `--algorithm ml-kem-1024-hybrid` | ML-KEM-1024 + AES | Level 5 (AES-256 equivalent) |

The HQC hybrids (`hqc-128-hybrid`, `hqc-192-hybrid`, `hqc-256-hybrid`) are
read-only: existing files still decrypt, encrypting with them is refused.

## Graphical User Interface

### Launching the GUI

```bash
# The desktop GUI is the separate openssl_encrypt_gui application and must
# be installed; the legacy tkinter interface no longer exists (1.4.10).
python -m openssl_encrypt.cli --gui
```

### GUI Features

#### 1. Encrypt Tab
- **File Selection**: Browse for input and output files
- **Password Entry**: Secure password input with confirmation
- **Algorithm Selection**: Choose from available encryption algorithms
- **Security Options**: Configure hash rounds and KDF parameters
- **Progress Display**: Real-time progress for large files

#### 2. Decrypt Tab
- **File Selection**: Select encrypted file and output location
- **Password Entry**: Enter decryption password
- **Display Options**: View decrypted content or save to file
- **Security Options**: Shred encrypted file after decryption

#### 3. Shred Tab
- **File Selection**: Choose files or use glob patterns
- **Preview**: Preview files to be deleted before confirmation
- **Shred Configuration**: Configure overwrite passes and recursion
- **Safety Features**: Confirmation dialogs to prevent accidents

#### 4. Advanced Tab
- **Security Templates**: Quick access to predefined security levels
- **Custom Configuration**: Fine-tune all security parameters
- **Algorithm Configuration**: Advanced algorithm-specific settings
- **Memory Settings**: Configure memory usage for key derivation

## Examples

### Basic Operations

#### File Encryption
```bash
# Simple encryption with prompt for password
python -m openssl_encrypt.crypt encrypt -i document.pdf

# Encrypt with specific output file
python -m openssl_encrypt.crypt encrypt -i document.pdf -o document.pdf.encrypted

# Encrypt and show progress
python -m openssl_encrypt.crypt encrypt -i largefile.zip --progress

# Encrypt with specific algorithm
python -m openssl_encrypt.crypt encrypt -i data.txt --algorithm aes-gcm
```

#### File Decryption
```bash
# Decrypt with automatic output filename
python -m openssl_encrypt.crypt decrypt -i document.pdf.enc

# Decrypt to specific output file
python -m openssl_encrypt.crypt decrypt -i document.pdf.enc -o restored_document.pdf

# Decrypt and display content (text files)
python -m openssl_encrypt.crypt decrypt -i config.txt.enc

# Decrypt and shred encrypted file
python -m openssl_encrypt.crypt decrypt -i secret.txt.enc --shred
```

#### Secure File Deletion
```bash
# Securely delete a single file
python -m openssl_encrypt.crypt shred -i sensitive.txt

# Securely delete with multiple passes
python -m openssl_encrypt.crypt shred -i confidential.doc --shred-passes 7

# Recursively shred directory contents
python -m openssl_encrypt.crypt shred -i /tmp/secret_folder/ --recursive

# Shred files matching pattern
python -m openssl_encrypt.crypt shred -i "*.tmp" --recursive
```

### Advanced Examples

#### Post-Quantum Encryption
```bash
# Encrypt with ML-KEM-768 (recommended for most use cases)
# --pqc-store-key keeps the private key in the file, encrypted with the password;
# without it, a key file or a keystore the command is refused (nobody could
# decrypt the result)
python -m openssl_encrypt.crypt encrypt -i important.txt --algorithm ml-kem-768-hybrid --pqc-store-key

# Maximum security with ML-KEM-1024
python -m openssl_encrypt.crypt encrypt -i top_secret.pdf --algorithm ml-kem-1024-hybrid --pqc-store-key

```

#### Custom Security Configuration
```bash
# High-memory Argon2 configuration
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --enable-argon2 --argon2-memory 2097152 --argon2-time 4

# Multiple hash layers
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --sha256-rounds 2000000 --sha512-rounds 1500000 --blake2b-rounds 1000000

# Custom Scrypt parameters
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --enable-scrypt --scrypt-n 1024 --scrypt-r 32 --scrypt-p 4
```

#### Keystore Operations
```bash
# Create a new keystore (the keystore tool is a module of its own;
# --keystore goes before the command)
python -m openssl_encrypt.modules.keystore_cli --keystore my_keys.pqc create

# Encrypt using the keystore (the first encryption creates the key)
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --keystore my_keys.pqc --algorithm ml-kem-768-hybrid

# List keys in keystore
python -m openssl_encrypt.modules.keystore_cli --keystore my_keys.pqc list-keys
```

## Password Management

### Password Security Guidelines

1. **Length**: Use passwords with at least 16 characters
2. **Complexity**: Mix uppercase, lowercase, numbers, and symbols
3. **Uniqueness**: Use different passwords for different files
4. **Storage**: Use a password manager for secure storage

### Password Generation

```bash
# Generate a 20-character password with all character types
python -m openssl_encrypt.crypt generate-password 20 \
    --use-lowercase --use-uppercase --use-digits --use-special

# Generate a simple alphanumeric password
python -m openssl_encrypt.crypt generate-password 16 \
    --use-lowercase --use-uppercase --use-digits

# Generate and use a random password for encryption.
# Write it to a file only you can read (created 0600, never overwritten):
python -m openssl_encrypt.crypt encrypt -i file.txt --random 24 \
    --random-password-out ~/secret-password.txt

# Or, at an interactive terminal, have it displayed once instead:
python -m openssl_encrypt.crypt encrypt -i file.txt --random 24
```

`--random-password-out` is **required** whenever the password cannot be
displayed -- when stderr is not a terminal, or under `--quiet`. Encrypting
anyway would seal the file under a password nobody holds, so the command
refuses instead.

The password is delivered *before* the file is encrypted. If delivery fails
you lose nothing; if the file were encrypted first and delivery then failed,
the data would be unrecoverable.

Note that the displayed form is inherently leaky: it goes to stderr, which is
merged into stdout by `2>&1` and lands in terminal scrollback, `script(1)`
transcripts and CI logs. The tool does not claim to erase it. Prefer
`--random-password-out` for anything you care about.

### Environment Variable Support

```bash
# Set password via environment variable (secure for scripts)
export CRYPT_PASSWORD="your-secure-password"
python -m openssl_encrypt.crypt encrypt -i file.txt

# Use password file
echo "your-secure-password" > password.txt
chmod 600 password.txt
python -m openssl_encrypt.crypt encrypt -i file.txt --password-file password.txt
```

## Security Templates

Pre-configured security profiles for different use cases:

### Quick Template
- **Use Case**: Fast encryption for temporary files
- **Security Level**: Good
- **Performance**: High
- **Configuration**:
  - Argon2id: 32 MB memory, time cost 2, parallelism 2, 1 round
  - Hash rounds: SHA-256 (1,000), SHA3-512 (10,000)
  - Cipher: AES-GCM-SIV

```bash
python -m openssl_encrypt.crypt encrypt -i file.txt --quick
```

### Standard Template (Default)
- **Use Case**: Balanced security and performance
- **Security Level**: High
- **Performance**: Medium
- **Configuration**:
  - Argon2id: 64 MB memory, time cost 3, parallelism 4, 10 rounds
  - RandomX: light mode, 10 rounds
  - Hash rounds: SHA3-512 (10,000), BLAKE3 (10,000)
  - Cipher: two-layer cascade, AES-256-GCM then ChaCha20-Poly1305

```bash
python -m openssl_encrypt.crypt encrypt -i file.txt --standard
# or simply:
python -m openssl_encrypt.crypt encrypt -i file.txt
```

### Paranoid Template
- **Use Case**: Maximum security for highly sensitive data
- **Security Level**: Maximum
- **Performance**: Low (about a minute or more per file)
- **Configuration**:
  - Argon2id: 128 MB memory, time cost 4, parallelism 8, 200 rounds
  - Scrypt (n=256, r=16, p=2) and Balloon (space cost 65536, time cost 3), each run once
  - Hash rounds: SHA-512, SHA-256 and SHA3-256 (10,000 each), SHA3-512 (800,000), BLAKE2b (800,000), SHAKE-256 (400,000)
  - Cipher: XChaCha20-Poly1305

```bash
python -m openssl_encrypt.crypt encrypt -i top_secret.txt --paranoid
```

No profile uses PBKDF2. In all three the stages are computed independently
from the password and combined (`info` on the encrypted file lists every
stage and its parameters).

### Custom Templates

`--template NAME` loads `NAME.json` (or `NAME.yaml` / `NAME.yml`) from the
`templates` directory of the installed package. `NAME` is a file name without
extension, not a path. The settings go into a `hash_config` object, which must
name `type` and `algorithm` and enable at least one hash or KDF stage.
`pbkdf2_iterations` must be 0 (or absent): the default key derivation does not
run PBKDF2 and refuses a count.

```bash
# Locate the template directory of the installed package
TEMPLATE_DIR=$(python -c "import openssl_encrypt, os; print(os.path.join(os.path.dirname(openssl_encrypt.__file__), 'templates'))")

# Create a custom template file
cat > "$TEMPLATE_DIR/my_template.json" << EOF
{
    "hash_config": {
        "sha3_512": 100000,
        "blake2b": 100000,
        "argon2": {
            "enabled": true,
            "time_cost": 3,
            "memory_cost": 262144,
            "parallelism": 4,
            "hash_len": 32,
            "type": 2,
            "rounds": 1
        },
        "pbkdf2_iterations": 0,
        "type": "id",
        "algorithm": "aes-gcm-siv"
    }
}
EOF

# Use your custom template
python -m openssl_encrypt.crypt encrypt -i file.txt --template my_template
```

The package also ships `quick.json`, `standard.json` and `paranoid.json` in
that directory. They are separate files with their own settings:
`--template standard` is not the same configuration as `--standard`.

## Advanced Features

### Streaming Chunked Encryption

For large files, OpenSSL Encrypt automatically uses streaming chunked encryption to maintain constant memory usage. Files are split into independently authenticated chunks, each encrypted with its own AEAD nonce.

#### When It Activates

Streaming mode activates automatically when all of the following are true:
- Input file size is **above 10 MB**
- An **AEAD algorithm** is selected (AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-SIV)
- Input is a **file** (not piped bytes)

Three options of the `encrypt` command change this:

- `--streaming-threshold SIZE` — the file size from which streaming is used (default `10M`)
- `--chunk-size SIZE` — the size of one chunk (default `1M`; 1 KiB to 64 MiB)
- `--no-streaming` — never stream; the whole file is read into memory

`SIZE` is a number of bytes or a number followed by `K`, `M` or `G`.

```bash
# Stream every file above 1 MiB, in 512 KiB chunks
python -m openssl_encrypt.crypt encrypt -i backup.tar -o backup.tar.enc \
    --algorithm aes-gcm --streaming-threshold 1M --chunk-size 512K

# Encrypt a large file in one piece
python -m openssl_encrypt.crypt encrypt -i backup.tar -o backup.tar.enc \
    --algorithm aes-gcm --no-streaming
```

#### Example

```bash
# Encrypt a large file (streaming auto-activates for files >10 MB)
python -m openssl_encrypt.crypt encrypt -i database_backup.sql --algorithm aes-gcm
```

### Dual Encryption

Combine password-based encryption with keystore keys for enhanced security:

```bash
# Create keystore and encrypt with dual protection
# (prompts for the file password and the keystore password)
python -m openssl_encrypt.crypt encrypt -i critical.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore secure.pqc --auto-create-keystore --dual-encrypt-key
```

### Batch Operations

```bash
# Encrypt multiple files
for file in *.txt; do
    python -m openssl_encrypt.crypt encrypt -i "$file" --standard
done

# Decrypt multiple files
for file in *.enc; do
    python -m openssl_encrypt.crypt decrypt -i "$file"
done
```

### Secure Workflows

```bash
# Secure encryption workflow
python -m openssl_encrypt.crypt encrypt -i sensitive.txt \
    --algorithm ml-kem-768-hybrid --pqc-store-key \
    --paranoid \
    --shred \
    --progress

# This will:
# 1. Use post-quantum encryption
# 2. Apply maximum security settings
# 3. Securely delete the original file
# 4. Show progress during operation
```

## Machine-Readable Output (--json)

Most commands support `--json` for scripting and GUI integration
(gitlab#268). The conventions:

- New JSON endpoints print exactly ONE document on stdout, in the envelope
  `{"status": "ok", "data": {...}}` on success or
  `{"status": "error", "error": {"message": "..."}}` on failure. Progress and
  human reports stay on stderr; exit codes are unchanged.
- A few older endpoints keep their historical bare documents (e.g. `info`,
  `list-available-algorithms`, `analyze-config`, `generate-password`,
  `verify-integrity`, `verify-signature`) — their shapes are frozen.
- `decrypt --json` requires an output path (`-o`); the JSON report cannot
  share stdout with the plaintext.
- Secrets appear only in the stdout document, never in logs
  (`generate-password`, `derive-password`; the raw byte format is refused in
  JSON mode).
- JSON values are raw and deliberately not display-sanitized — escape
  untrusted fields at your decode boundary before rendering to a terminal.
- Asking for `--json` from a command that cannot produce it is refused
  (exit 2) rather than silently ignored.
- The authoritative, per-version list of JSON-capable commands is the
  capabilities manifest: `crypt capabilities` (see `json_endpoints` and
  `json_fields`).

## Troubleshooting

### Common Issues

#### Installation Problems

**Problem**: `pip install` fails with SSL errors
**Solution**:
```bash
pip install --trusted-host pypi.org --trusted-host pypi.python.org openssl_encrypt
```

**Problem**: Permission denied during installation
**Solution**:
```bash
# Use user installation
pip install --user openssl_encrypt

# Or use virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows
pip install openssl_encrypt
```

#### Whirlpool Troubleshooting

**Problem**: `ImportError: No module named 'whirlpool'`
**Solution**:
```bash
# whirlpool-py311 is a requirement of the package: installing openssl_encrypt
# with pip brings it in. To install it from the hash-pinned lock file of a
# source checkout (recommended; the pin and hash are in that file):
pip install --require-hashes -r requirements-prod.txt

# Manual setup if needed: makes an installed build importable (it links a
# build made for another Python version). It installs nothing and contacts no
# server; neither does importing the package.
python -m openssl_encrypt.modules.setup_whirlpool
```

**Problem**: Whirlpool module installed but not recognized
**Solution**:
```bash
# Check Python environment
python -c "import sys; print(sys.executable)"
python -c "import whirlpool; print('OK')"

# Reinstall in correct environment
pip uninstall whirlpool whirlpool-py311
pip install whirlpool-py311  # For Python 3.11+
```

#### Runtime Issues

**Problem**: `MemoryError` during encryption
**Solution**:
```bash
# Use quick template for lower memory usage
python -m openssl_encrypt.crypt encrypt -i file.txt --quick

# Or set the Argon2 memory yourself (in KiB; the default profile uses
# 65536 = 64 MB and additionally runs RandomX)
python -m openssl_encrypt.crypt encrypt -i file.txt --algorithm aes-gcm-siv \
    --enable-argon2 --argon2-memory 32768  # 32 MB
```

**Problem**: GUI doesn't start
**Solution**: `--gui` starts the separately installed `openssl_encrypt_gui`
application. Install it (see "Install the Desktop GUI" above) or set
`OPENSSL_ENCRYPT_GUI` to its executable; the error message lists the places
that were searched.

**Problem**: Decryption fails with "Authentication failed"
**Solution**:
1. Verify the password is correct
2. Check the file hasn't been corrupted
3. Ensure you're using the correct algorithm
4. Try verbose mode for more information:
```bash
python -m openssl_encrypt.crypt decrypt -i file.enc --verbose
```

#### Performance Issues

**Problem**: Encryption is very slow
**Solution**:
```bash
# Use faster algorithm
python -m openssl_encrypt.crypt encrypt -i file.txt --algorithm chacha20-poly1305

# Use quick template
python -m openssl_encrypt.crypt encrypt -i file.txt --quick

# Set the key-derivation cost yourself instead of using a profile
python -m openssl_encrypt.crypt encrypt -i file.txt --algorithm aes-gcm-siv \
    --enable-argon2 --argon2-time 2 --argon2-memory 65536
```

#### Post-Quantum Issues

**Problem**: Post-quantum algorithms not available
**Solution**:
```bash
# Install liboqs-python for extended PQ support
pip install liboqs-python

# Check available algorithms
python -c "from openssl_encrypt.modules.pqc import get_supported_algorithms; print(get_supported_algorithms())"
```

#### Debug Mode for Troubleshooting

> **SECURITY WARNING**
>
> **The `--debug` flag outputs highly sensitive cryptographic information including:**
> - **Derived encryption keys in hex format**
> - **Nonces, salts, and initialization vectors**
> - **Plaintext data content in hex**
> - **Intermediate hash values and cryptographic parameters**
>
> **NEVER use `--debug` with sensitive or production data!**
>
> **Only use debug mode with:**
> - Test files and dummy data
> - Non-sensitive documents
> - Educational or development purposes
> - Troubleshooting with data you can safely expose
>
> **Debug output should NEVER be logged, shared, or stored when working with confidential information.**

The `--debug` flag provides comprehensive visibility into the encryption/decryption process, showing detailed information about every cryptographic operation. This is invaluable for troubleshooting, security analysis, and understanding how the tool works.

**Basic Debug Usage**:
```bash
# Debug encryption process
python -m openssl_encrypt.crypt encrypt -i document.txt --debug

# Debug decryption process
python -m openssl_encrypt.crypt decrypt -i document.txt.enc --debug
```

**Debug Output Categories**:

1. **Hash Processing Debug**: Shows INPUT/OUTPUT/FINAL hex values for every hash round
2. **Key Derivation Debug**: Details for Argon2, Scrypt, Balloon, PBKDF2, HKDF operations
3. **Encryption Algorithm Debug**: Algorithm-specific parameters, nonces, and data
4. **Post-Quantum Debug**: PQC algorithm details, key lengths, and hybrid operations

**Sample Debug Output**:

*Hash Processing Debug*:
```
DEBUG - SHA-512:INPUT Round 1/1000000: 48656c6c6f20576f726c64...
DEBUG - SHA-512:OUTPUT Round 1/1000000: e258d248fda94c63753607...
DEBUG - SHA-512:FINAL After 1000000 rounds: b94d27b9934d3e08a52e...
DEBUG - ARGON2:PARAMS time_cost=3, memory_cost=65536, parallelism=4
DEBUG - ARGON2:OUTPUT Round 1/1: a1b2c3d4e5f6789a0b1c2d3e...
```

*Encryption Debug*:
```
DEBUG - ENCRYPT:AES_GCM Key length: 32 bytes
DEBUG - ENCRYPT:AES_GCM Using 12-byte nonce for encryption
DEBUG - ENCRYPT:AES_GCM Nonce: a1b2c3d4e5f6789a12b3c4d5
DEBUG - ENCRYPT:AES_GCM Encrypted payload length: 45 bytes
DEBUG - ENCRYPT:AES_GCM Encrypted payload: def456abc123...
```

*Post-Quantum Debug*:
```
DEBUG - ENCRYPT:PQC_SIG Algorithm: mayo-1-hybrid
DEBUG - ENCRYPT:PQC_SIG HKDF salt: 4f70656e53534c2d456e63727970742d...
DEBUG - ENCRYPT:PQC_KEM Algorithm: ML-KEM-512
DEBUG - ENCRYPT:PQC_KEM Public key length: 800 bytes
DEBUG - ENCRYPT:PQC_KEM Symmetric encryption: aes-gcm
```

**Debug Use Cases**:

- **Troubleshooting failed operations**: See exactly where an error occurs
- **Security analysis**: Verify all cryptographic parameters are correct
- **Performance optimization**: Identify slow operations in the crypto pipeline
- **Educational purposes**: Learn how modern cryptography works step-by-step
- **Algorithm comparison**: Compare debug output between different algorithms

> **SECURITY REMINDER**
>
> Debug output exposes **ALL** cryptographic secrets including encryption keys, plaintext data, and intermediate values. **NEVER** use debug mode with sensitive data or in production environments. Debug information should never be saved, logged, or shared when working with confidential files.

### Getting Help

1. **Check version and basic info**:
```bash
python -m openssl_encrypt.crypt --version
python -m openssl_encrypt.crypt security-info
```

2. **Run with verbose output**:
```bash
python -m openssl_encrypt.crypt encrypt -i file.txt --verbose
```

3. **Check logs and error messages carefully**

4. **Use debug mode for detailed troubleshooting**:
```bash
python -m openssl_encrypt.crypt encrypt -i file.txt --debug
python -m openssl_encrypt.crypt decrypt -i file.enc --debug
```

5. **Report issues**: Use the project's issue tracking system

### Best Practices

1. **Always test decryption** before deleting original files
2. **Use the `--progress` flag** for large files
3. **Keep backups** of encrypted files
4. **Use strong, unique passwords** for each file
5. **Consider post-quantum encryption** for long-term data protection
6. **Regularly update** the software for security patches

---

This user guide provides comprehensive information for using OpenSSL Encrypt effectively and securely. For the security policy and advisories, refer to [SECURITY.md](../../SECURITY.md).

**Last updated**: March 5, 2026
