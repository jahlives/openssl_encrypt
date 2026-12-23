# Keystore Guide - OpenSSL Encrypt

## Table of Contents

1. [Overview](#overview)
2. [Getting Started](#getting-started)
3. [Keystore CLI Reference](#keystore-cli-reference)
4. [Integration with Main CLI](#integration-with-main-cli)
5. [Security Levels](#security-levels)
6. [Key Management](#key-management)
7. [Dual Encryption](#dual-encryption)
8. [Advanced Usage](#advanced-usage)
9. [Best Practices](#best-practices)
10. [Troubleshooting](#troubleshooting)

## Overview

The Post-Quantum Cryptography (PQC) keystore functionality provides a secure, centralized way to manage cryptographic keys for file encryption and decryption operations. It enables:

### Features
- **Centralized Key Management**: Store multiple post-quantum key pairs in a single encrypted container
- **Key Identification**: Reference keys by the ID the keystore assigns (shown by `list-keys`) instead of managing files
- **Automated Key Generation**: Automatically create appropriate keys for different algorithms
- **Enhanced Security**: Dual encryption using both passwords and keystore keys
- **Key Sharing**: Share encrypted files without exposing private keys

### Supported Algorithms
- **ML-KEM (Module Lattice KEM)**: NIST FIPS 203 standardized algorithms
  - ML-KEM-512 (Security Level 1)
  - ML-KEM-768 (Security Level 3)
  - ML-KEM-1024 (Security Level 5)
- **HQC (Hamming Quasi-Cyclic)**: read-only. Existing HQC files still decrypt; encrypting with HQC is refused, use ML-KEM for new files
- **Legacy Kyber**: Original CRYSTALS-Kyber implementation (deprecated naming)

## Getting Started

### Prerequisites
- OpenSSL Encrypt package installed
- Basic familiarity with command-line interfaces
- Understanding of public-key cryptography concepts

### Creating Your First Keystore

#### Method 1: Standalone Keystore Creation
```bash
# Create a keystore with standard security settings
python -m openssl_encrypt.modules.keystore_cli --keystore my_keystore.pqc create
# You'll be prompted for a keystore password
```

#### Method 2: Create During Encryption
```bash
# Create keystore automatically during first encryption
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore my_keystore.pqc \
    --auto-create-keystore \
    --auto-generate-key
```

### Basic Workflow Example

1. **Create a keystore**:
```bash
python -m openssl_encrypt.modules.keystore_cli \
    --keystore secure.pqc \
    create --keystore-high-security
```

2. **Encrypt a file** (the first encryption with an algorithm creates that
   algorithm's key in the keystore; `add-key` adds further keys):
```bash
python -m openssl_encrypt.crypt encrypt -i document.pdf \
    --keystore secure.pqc \
    --algorithm ml-kem-768-hybrid
```

3. **Look up the key ID** (optional; the file records which key it needs):
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore secure.pqc list-keys
```

4. **Decrypt the file**:
```bash
python -m openssl_encrypt.crypt decrypt -i document.pdf.enc \
    --keystore secure.pqc
```

In the examples below `<KEY-ID>` stands for an ID printed by `list-keys`
(a UUID such as `c6c21da9-0e65-402c-bd82-a93bbc8713ba`); quote it or put it
in a shell variable.

## Keystore CLI Reference

### Command Structure

The keystore tool is a Python module of its own. `--keystore`,
`--keystore-password`, `--keystore-password-file`, `--force-password` and
`--quiet` are global options and go **before** the command. Without
`--keystore` the file `keystore.pqc` in the current directory is used.

```bash
python -m openssl_encrypt.modules.keystore_cli [--keystore PATH] [--keystore-password-file FILE] COMMAND [OPTIONS]
```

### Available Commands

#### create
Create a new keystore with specified security settings.

**Syntax:**
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore PATH create [OPTIONS]
```

**Options:**
- `--keystore PATH` (before the command): Path for the new keystore file
- `--keystore-password PASSWORD` (before the command): Keystore password (will prompt if not provided)
- `--keystore-standard` / `--keystore-high-security` / `--keystore-paranoid`: Security level (default: standard)
- `--force`: Overwrite an existing keystore

**Examples:**
```bash
# Standard security keystore
python -m openssl_encrypt.modules.keystore_cli \
    --keystore company.pqc \
    create

# High security keystore with explicit password
python -m openssl_encrypt.modules.keystore_cli \
    --keystore secure.pqc \
    --keystore-password "my-secure-password" \
    create --keystore-high-security

# Maximum security keystore
python -m openssl_encrypt.modules.keystore_cli \
    --keystore paranoid.pqc \
    create --keystore-paranoid
```

#### list-keys
Display all keys stored in the keystore.

**Syntax:**
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore PATH list-keys
```

**Options:**
- `--keystore PATH` (before the command): Path to the keystore file
- `--keystore-password PASSWORD` (before the command): Keystore password (will prompt if not provided)
- `--json` (after the command): Print the list as a JSON document on stdout
  (IDs, algorithm, creation time, description, tags, `use_master_password`,
  `dual_encryption`; no key material)

**Examples:**
```bash
# List all keys with password prompt
python -m openssl_encrypt.modules.keystore_cli \
    --keystore my_keystore.pqc \
    list-keys

# List keys with explicit password
python -m openssl_encrypt.modules.keystore_cli \
    --keystore my_keystore.pqc \
    --keystore-password "password" \
    list-keys
```

#### add-key
Generate a new key pair and store it in an existing keystore, protected by
the keystore password. The key ID is printed on stdout (it is generated, not
chosen); everything else goes to stderr. The private key is never shown.

**Syntax:**
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore PATH add-key ALGORITHM [OPTIONS]
```

`ALGORITHM` is `ml-kem-512`, `ml-kem-768` or `ml-kem-1024` (a `-hybrid`
suffix is accepted and ignored).

**Options:**
- `--key-description TEXT`: Description shown by `list-keys`
- `--key-tags TAGS`: Comma-separated tags

**Examples:**
```bash
# Add a second ML-KEM-768 key, e.g. to rotate keys
python -m openssl_encrypt.modules.keystore_cli --keystore secure.pqc \
    add-key ml-kem-768 --key-description "rotation 2027"

# Encrypt to one specific key (the ID printed by add-key or list-keys)
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore secure.pqc --key-id KEY_ID
```

Without `--key-id`, an encryption uses the newest key of the algorithm that
the keystore password opens, so a key added with `add-key` is used from then
on. Older keys stay in the keystore and keep decrypting their files.

#### Keys created by encrypting
A key is also created by the main CLI the first time a file is encrypted
with an algorithm for which the keystore holds no key; later encryptions with
that algorithm reuse it.

**Examples:**
```bash
# First ML-KEM-768 encryption: creates the ML-KEM-768 key
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore secure.pqc

# First ML-KEM-1024 encryption: creates the ML-KEM-1024 key
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-1024-hybrid \
    --keystore secure.pqc
```

#### remove-key
Remove a key from the keystore. Files encrypted to that key can no longer be
decrypted with this keystore.

**Syntax:**
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore PATH remove-key KEY_ID
```

**Options:**
- `--keystore PATH` (before the command): Path to the keystore file
- `--keystore-password PASSWORD` (before the command): Keystore password (will prompt if not provided)
- `KEY_ID` (positional): ID of the key to remove, as printed by `list-keys`

**Examples:**
```bash
# Delete a specific key
python -m openssl_encrypt.modules.keystore_cli \
    --keystore secure.pqc \
    remove-key <KEY-ID>
```

#### info
Display detailed information about the keystore.

**Syntax:**
```bash
python -m openssl_encrypt.modules.keystore_cli --keystore PATH info
```

**Options:**
- `--keystore PATH` (before the command): Path to the keystore file
- `--keystore-password PASSWORD` (before the command): Keystore password (will prompt if not provided)

**Examples:**
```bash
# Show keystore information
python -m openssl_encrypt.modules.keystore_cli \
    --keystore secure.pqc \
    info
```

## Integration with Main CLI

The keystore integrates seamlessly with the main encryption/decryption CLI through additional command-line arguments.

### Keystore Arguments for Main CLI

| Argument | Description |
|----------|-------------|
| `--keystore PATH` (also `--keystore-path`) | Path to the PQC keystore file |
| `--keystore-password PASSWORD` | Password for the keystore |
| `--keystore-password-file FILE` | File containing the keystore password |
| `--key-id ID` | Specific key ID to use from the keystore (optional on decrypt: the file records its key) |
| `--dual-encrypt-key` | Seal the keystore key with the file password as well (see Dual Encryption) |
| `--auto-create-keystore` | Create the keystore if it doesn't exist (`encrypt` only) |
| `--auto-generate-key` | Explicitly request key generation (`encrypt` only; it happens automatically for ML-KEM algorithms) |

### Integration Examples

#### Encryption with Keystore

**Using existing key:**
```bash
python -m openssl_encrypt.crypt encrypt -i document.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore secure.pqc \
    --key-id <KEY-ID>
```

**Auto-generating key:**
```bash
python -m openssl_encrypt.crypt encrypt -i secret.txt \
    --algorithm ml-kem-1024-hybrid \
    --keystore secure.pqc \
    --auto-create-keystore \
    --auto-generate-key
# This will create the keystore and generate an appropriate key
```

#### Decryption with Keystore

```bash
python -m openssl_encrypt.crypt decrypt -i document.txt.enc \
    --keystore secure.pqc \
    --key-id <KEY-ID>
```

#### Password File Usage

```bash
# Store keystore password in a file
echo "my-keystore-password" > keystore.pass
chmod 600 keystore.pass

# Use password file for automation
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --keystore secure.pqc \
    --keystore-password-file keystore.pass \
    --algorithm ml-kem-768-hybrid
```

## Security Levels

The keystore supports three security levels with different performance and security trade-offs:

### Standard Security Level
- **Use Case**: General purpose encryption
- **Performance**: Good
- **Memory Usage**: Moderate
- **Configuration**:
  - Argon2id: 512MB memory, 2 iterations
  - AES-256-GCM for keystore encryption
  - PBKDF2: 100,000 iterations

```bash
python -m openssl_encrypt.modules.keystore_cli \
    --keystore standard.pqc \
    create --keystore-standard
```

### High Security Level
- **Use Case**: Sensitive data protection
- **Performance**: Moderate
- **Memory Usage**: High
- **Configuration**:
  - Argon2id: 1GB memory, 3 iterations
  - AES-256-GCM for keystore encryption
  - PBKDF2: 200,000 iterations
  - Additional entropy gathering

```bash
python -m openssl_encrypt.modules.keystore_cli \
    --keystore high.pqc \
    create --keystore-high-security
```

### Paranoid Security Level
- **Use Case**: Maximum security for critical data
- **Performance**: Slow
- **Memory Usage**: Very High
- **Configuration**:
  - Argon2id: 2GB memory, 4 iterations
  - AES-256-GCM for keystore encryption
  - PBKDF2: 500,000 iterations
  - Multiple layers of key derivation
  - Extended secure memory usage

```bash
python -m openssl_encrypt.modules.keystore_cli \
    --keystore paranoid.pqc \
    create --keystore-paranoid
```

## Key Management

### Key Lifecycle

#### 1. Key Generation
A keystore holds one key per algorithm. The key is created by the first
encryption with that algorithm:

```bash
# For general use (balanced security/performance)
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-768-hybrid \
    --keystore keys.pqc

# For maximum security
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --algorithm ml-kem-1024-hybrid \
    --keystore keys.pqc
```

#### 2. Key Organization
Key IDs are assigned by the keystore (UUIDs) and cannot be chosen. To keep
keys for different purposes apart, use one keystore per purpose (see
"Multiple Keystores") and look IDs up with `list-keys`.

#### 3. Key Rotation
To replace the key of an algorithm, decrypt the files that use it, remove
the key, and encrypt again; the next encryption creates a new key:

```bash
# Decrypt a file that uses the old key
python -m openssl_encrypt.crypt decrypt -i file.txt.enc -o file.txt \
    --keystore keys.pqc

# Remove the old key (files still encrypted to it become undecryptable)
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keys.pqc \
    remove-key <KEY-ID>

# Encrypt again: a new key is created
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --keystore keys.pqc \
    --algorithm ml-kem-768-hybrid
```

### Key Inspection

View detailed key information:

```bash
# List all keys with details
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keys.pqc \
    list-keys

# Show keystore metadata
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keys.pqc \
    info
```

## Dual Encryption

Combine password-based encryption with keystore keys for maximum security:

### Password + Keystore Protection

```bash
# Encrypt with both password and keystore key
python -m openssl_encrypt.crypt encrypt -i critical.txt \
    --algorithm ml-kem-1024-hybrid \
    --keystore secure.pqc \
    --dual-encrypt-key

# Decrypt requires both the keystore and the file password
python -m openssl_encrypt.crypt decrypt -i critical.txt.enc \
    --keystore secure.pqc
```

Both commands prompt for the file password and the keystore password. Prefer
the prompts or `--keystore-password-file` over passwords on the command line,
which are visible in the process list.

### Security Benefits

1. **Two-Factor Security**: Requires both keystore access and password knowledge
2. **Key Compromise Protection**: Even if keystore is compromised, password is still needed
3. **Password Compromise Protection**: Even if password is known, keystore access is required
4. **Organizational Security**: Different people can hold keystore and password

## Advanced Usage

### Automated Workflows

#### Script-Based Key Management
```bash
#!/bin/bash
# Key rotation script: decrypt everything, remove the old key, encrypt again.
# The file password is asked for by each command (or supply it the way your
# setup does); the keystore password comes from keystore.pass.

KEYSTORE="production.pqc"
OLD_KEY="<KEY-ID>"   # from: keystore_cli --keystore production.pqc list-keys

# Decrypt with the old key; the encrypted copy is removed once its
# plaintext exists
for file in *.enc; do
    python -m openssl_encrypt.crypt decrypt -i "$file" \
        --keystore "$KEYSTORE" \
        --keystore-password-file keystore.pass \
        -o "${file%.enc}" && rm "$file"
done

# Remove the old key
python -m openssl_encrypt.modules.keystore_cli \
    --keystore "$KEYSTORE" \
    --keystore-password-file keystore.pass \
    remove-key "$OLD_KEY"

# Encrypt again (the first run creates the new key)
for plain in *; do
    case "$plain" in "$KEYSTORE"|"$KEYSTORE.lock"|keystore.pass|*.sh) continue ;; esac
    python -m openssl_encrypt.crypt encrypt -i "$plain" -o "$plain.enc" \
        --keystore "$KEYSTORE" \
        --algorithm ml-kem-768-hybrid \
        --keystore-password-file keystore.pass && rm "$plain"
done
```

#### Backup and Recovery
```bash
# Create encrypted backup of keystore
# (--pqc-store-key keeps the backup's private key in the backup file,
# encrypted with the password; without it the command is refused)
python -m openssl_encrypt.crypt encrypt -i production.pqc \
    --algorithm ml-kem-1024-hybrid --pqc-store-key \
    --paranoid \
    -o production-backup.pqc.enc

# Store backup securely (e.g., different location, cloud storage)
# Verify backup integrity
python -m openssl_encrypt.crypt decrypt -i production-backup.pqc.enc \
    -o production-restored.pqc

# Verify keystore contents
python -m openssl_encrypt.modules.keystore_cli \
    --keystore production-restored.pqc \
    list-keys
```

### Multiple Keystores

Organize keys across multiple keystores for different purposes:

```bash
# Personal keystore
python -m openssl_encrypt.modules.keystore_cli \
    --keystore personal.pqc \
    create --keystore-standard

# Work keystore
python -m openssl_encrypt.modules.keystore_cli \
    --keystore work.pqc \
    create --keystore-high-security

# High-security keystore
python -m openssl_encrypt.modules.keystore_cli \
    --keystore classified.pqc \
    create --keystore-paranoid

# Use appropriate keystore for each file type
python -m openssl_encrypt.crypt encrypt -i family_photos.zip \
    --keystore personal.pqc \
    --algorithm ml-kem-768-hybrid

python -m openssl_encrypt.crypt encrypt -i project_plan.pdf \
    --keystore work.pqc \
    --algorithm ml-kem-768-hybrid

python -m openssl_encrypt.crypt encrypt -i confidential.doc \
    --keystore classified.pqc \
    --algorithm ml-kem-768-hybrid
```

## Best Practices

### Security Best Practices

1. **Strong Keystore Passwords**:
   - Use unique, complex passwords for each keystore
   - Consider using passphrases (e.g., "correct-horse-battery-staple-2024")
   - Store passwords securely in a password manager

2. **Key Management**:
   - Keep one keystore per purpose; key IDs are assigned by the keystore
   - Implement regular key rotation schedules
   - Document key purposes and lifecycles
   - Delete unused keys promptly

3. **Backup Strategy**:
   - Maintain encrypted backups of keystores
   - Store backups in geographically separate locations
   - Test backup restoration procedures regularly
   - Document recovery procedures

4. **Access Control**:
   - Limit keystore access to authorized personnel only
   - Use file system permissions to protect keystore files
   - Consider hardware security modules for critical keystores
   - Implement audit logging for keystore access

### Operational Best Practices

1. **Environment Management**:
   - Use different keystores for different environments (dev, test, prod)
   - Never share production keystores across environments
   - Implement proper key lifecycle management

2. **Automation**:
   - Use password files for automated scripts
   - Implement proper error handling in automation
   - Log operations for audit trails
   - Use configuration management for consistency

3. **Performance Optimization**:
   - Choose appropriate security levels for your use case
   - Consider memory requirements for high-security settings
   - Monitor keystore operation performance
   - Use caching where appropriate

## Troubleshooting

### Common Issues and Solutions

#### Keystore Creation Issues

**Problem**: "Permission denied" when creating keystore
**Solution**:
```bash
# Ensure directory exists and is writable
mkdir -p /path/to/keystore/directory
chmod 755 /path/to/keystore/directory

# Use absolute paths
python -m openssl_encrypt.modules.keystore_cli \
    --keystore /absolute/path/to/keystore.pqc \
    create
```

**Problem**: "Insufficient memory" during keystore creation
**Solution**:
```bash
# Use standard security level instead of high/paranoid
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keystore.pqc \
    create --keystore-standard

# Or increase system memory/swap space
```

#### Key Management Issues

**Problem**: "Key not found" when encrypting/decrypting
**Solution**:
```bash
# List available keys to verify the key ID
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keystore.pqc \
    list-keys

# Use the exact ID from that list
python -m openssl_encrypt.crypt encrypt -i file.txt \
    --keystore keystore.pqc \
    --key-id <KEY-ID> \
    --algorithm ml-kem-768-hybrid
```

**Problem**: "Invalid keystore password"
**Solution**:
```bash
# Verify password is correct
# Check for invisible characters if copying/pasting
# Try typing password manually instead of copy/paste

# If password is definitely correct, keystore may be corrupted
# Restore from backup if available
```

#### Algorithm Issues

**Problem**: "Algorithm not supported"
**Solution**:
```bash
# Check post-quantum support and the available algorithms
python -m openssl_encrypt.crypt check-pqc

# Install liboqs-python for extended algorithm support
pip install liboqs-python

# Use supported algorithm names for new files:
# ml-kem-512-hybrid, ml-kem-768-hybrid, ml-kem-1024-hybrid
```

#### Performance Issues

**Problem**: Keystore operations are very slow
**Solution**:
```bash
# Use lower security level
python -m openssl_encrypt.modules.keystore_cli \
    --keystore fast.pqc \
    create --keystore-standard

# Increase system RAM
# Close other memory-intensive applications
# Use SSD storage for better I/O performance
```

#### File Corruption Issues

**Problem**: "Corrupted keystore" error
**Solution**:
```bash
# Restore from backup
cp keystore-backup.pqc keystore.pqc

# If no backup, check file integrity
file keystore.pqc
ls -la keystore.pqc

# Check disk space and file system errors
df -h
fsck /dev/your-device  # (unmounted filesystem only)
```

### Diagnostic Commands

```bash
# Check keystore integrity
python -m openssl_encrypt.modules.keystore_cli \
    --keystore keystore.pqc \
    info

# Test encryption/decryption roundtrip (creates test.pqc and its key)
echo "test data" > test.txt
python -m openssl_encrypt.crypt encrypt -i test.txt -o test.txt.enc \
    --keystore test.pqc \
    --auto-create-keystore \
    --algorithm ml-kem-768-hybrid
python -m openssl_encrypt.crypt decrypt -i test.txt.enc -o test.out \
    --keystore test.pqc
```

### Getting Help

1. **Check error messages carefully** - they often contain specific guidance
2. **Use verbose mode** for detailed operation information
3. **Verify system requirements** (Python version, available memory)
4. **Check file permissions** for keystore files and directories
5. **Test with simple cases** before complex operations
6. **Consult the main documentation** for general troubleshooting

---

This keystore guide provides comprehensive information for managing post-quantum cryptographic keys effectively and securely. For general usage information, refer to the [User Guide](user-guide.md).

**Last updated**: December 21, 2026
