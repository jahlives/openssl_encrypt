#!/usr/bin/env python3
"""
Keyserver Plugin Configuration

This module handles configuration for the keyserver plugin.

Configuration is stored in: ~/.openssl_encrypt/plugins/keyserver/config.json
API token (if set) is stored separately in: ~/.openssl_encrypt/plugins/keyserver/token
with restrictive permissions (0600) for security.

SECURITY:
- OPT-IN by default (enabled=False)
- API token stored in separate file with restrictive permissions
- HTTPS-only server URLs enforced
- Configurable timeouts prevent hanging connections
"""

import json
import logging
import os
import re
import stat  # gitlab#377
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from ...modules.crypt_utils import eprint, sanitize_for_display
from ...modules.file_permissions import (
    PermissionLevel,
    check_permissions,
    create_secure_directory,
    get_posix_mode,
)
from ...modules.plugin_system.plugin_config import ensure_plugin_data_dir

logger = logging.getLogger(__name__)


class ConfigError(Exception):
    """Base exception for configuration errors"""

    pass


_PIN_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def normalise_cert_fingerprint(fingerprint) -> str:
    """Canonical SHA-256 certificate pin: 64 lowercase hex characters.

    Colons, spaces and upper case are tolerated on input (gitlab#323).

    Raises:
        ConfigError: If the value is not a SHA-256 fingerprint.
    """
    if not isinstance(fingerprint, str):
        raise ConfigError("cert_fingerprints entries must be strings")
    value = fingerprint.strip().lower().replace(":", "").replace(" ", "")
    if not _PIN_HEX_RE.match(value):
        raise ConfigError(
            "cert_fingerprints entries must be SHA-256 fingerprints (64 hex characters)"
        )
    return value


@dataclass
class KeyserverConfig:
    """
    Configuration for keyserver plugin.

    SECURITY:
    - enabled: OPT-IN by default (False)
    - API token stored separately from config file
    - HTTPS-only for all server URLs

    Attributes:
        enabled: Whether keyserver plugin is enabled (OPT-IN, default: False)
        servers: List of keyserver URLs (HTTPS only)
        cache_ttl_seconds: Cache TTL in seconds (default: 24 hours)
        cache_max_entries: Maximum cache entries (default: 1000)
        cache_path: Path to SQLite cache database
        connect_timeout_seconds: Connection timeout (default: 10s)
        read_timeout_seconds: Read timeout (default: 30s)
        upload_enabled: Allow uploading keys to keyserver (default: True)
        api_token: API token for uploads (Bearer token, optional)
        api_token_file: Path to API token file (default: ~/.openssl_encrypt/plugins/keyserver/token)
    """

    enabled: bool = False  # OPT-IN by default
    servers: List[str] = field(
        default_factory=lambda: ["https://keys.openssl-encrypt.org"]
    )  # HTTPS only
    cache_ttl_seconds: int = 86400  # 24 hours
    cache_max_entries: int = 1000
    cache_path: Path = field(default_factory=lambda: _get_default_cache_path())
    connect_timeout_seconds: int = 10
    read_timeout_seconds: int = 30
    upload_enabled: bool = True

    # Authentication for uploads (stored securely)
    api_token: Optional[str] = None  # Bearer token for uploads
    api_token_file: Path = field(default_factory=lambda: _get_default_token_path())
    refresh_token_file: Path = field(default_factory=lambda: _get_default_refresh_token_path())

    # Password storage for authenticated login
    password_file: Path = field(default_factory=lambda: _get_default_password_path())

    # Certificate pinning (SHA-256 fingerprints)
    cert_fingerprints: Optional[List[str]] = None  # Expected cert fingerprints for pinning
    enable_cert_pinning: bool = False  # Enable certificate pinning validation

    def __post_init__(self):
        """Normalise path fields and validate the configuration.

        A dataclass runs this once, at construction; attribute assignment
        afterwards is not re-checked. ``from_file`` and ``to_file`` therefore
        call :meth:`validate` explicitly (gitlab#354).
        """
        self.validate()

    def validate(self) -> None:
        """Validate the whole configuration; idempotent.

        gitlab#354: server URLs, timeouts and cache settings are checked
        BEFORE the credential-file paths. The credential defaults are None on
        a host where the plugin data directory cannot be secured, and with the
        former order every configuration error on such a host was reported as
        "api_token_file is not set".

        Raises:
            ConfigError: On the first problem found.
        """
        # Validate server URLs are HTTPS only
        if not isinstance(self.servers, list):
            raise ConfigError("servers must be a list of HTTPS URLs")
        for server in self.servers:
            if not isinstance(server, str) or not server.startswith("https://"):
                raise ConfigError(
                    f"Invalid server URL: {server}. Only HTTPS URLs are allowed for security."
                )
            # gitlab#354 review: a base URL is concatenated with the API path,
            # so a query, fragment or userinfo in it would land the validated
            # path segment inside a query string / send credentials
            try:
                parts = urlsplit(server)
            except ValueError as exc:
                raise ConfigError(f"Invalid server URL: {server} ({exc})") from exc
            if (
                parts.scheme != "https"
                or not parts.netloc
                or parts.username is not None
                or parts.password is not None
                or parts.query
                or parts.fragment
            ):
                raise ConfigError(
                    f"Invalid server URL: {server}. Use https://host[:port][/base] without "
                    "credentials, query or fragment."
                )

        # Validate timeouts and cache settings: real numbers, sane ranges
        # (gitlab#354 review: bool is an int subclass and must not pass)
        for name, upper in (
            ("connect_timeout_seconds", 3600),
            ("read_timeout_seconds", 3600),
            ("cache_ttl_seconds", 10 * 365 * 86400),
            ("cache_max_entries", 1_000_000),
        ):
            value = getattr(self, name)
            if value is True:
                # 1.4.9 compared it like the number 1 and loaded the file
                eprint(f"WARNING: keyserver setting {name} must be a number; using 1")
                value = 1
                setattr(self, name, value)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError(f"{name} must be a number")
            if name.startswith("cache_") and not isinstance(value, int):
                # gitlab#381: a TTL in whole seconds and an entry count are
                # integers. Earlier releases took a float here, so it is
                # rounded down (at least 1) with a warning, not refused.
                if value == float("-inf"):
                    raise ConfigError(f"{name} must be positive")
                if value != value or value == float("inf"):
                    # 1.4.9 loaded such a file (the cache then never hit, or
                    # never expired); it keeps loading, with the default.
                    coerced = type(self).__dataclass_fields__[name].default
                else:
                    coerced = max(1, int(value)) if value > 0 else int(value)
                eprint(
                    f"WARNING: keyserver setting {name} must be an integer; "
                    f"using {coerced} instead of {value!r}"
                )
                value = coerced
                setattr(self, name, value)
            if value <= 0:
                raise ConfigError(f"{name} must be positive")
            if value > upper:
                # 1.4.9 had no upper bound and loaded such a file: the value
                # is brought down to the bound with a warning, not refused.
                eprint(
                    f"WARNING: keyserver setting {name} is above the limit; "
                    f"using {upper} instead of {value!r}"
                )
                setattr(self, name, upper)
        # gitlab#323: "pinning on" without pins would silently run unpinned,
        # and a malformed pin must be a readable configuration error rather
        # than a traceback from the adapter.
        if self.cert_fingerprints is not None:
            if not isinstance(self.cert_fingerprints, list):
                raise ConfigError("cert_fingerprints must be a list of SHA-256 fingerprints")
            self.cert_fingerprints = [
                normalise_cert_fingerprint(fp) for fp in self.cert_fingerprints
            ]
        if self.enable_cert_pinning and not self.cert_fingerprints:
            raise ConfigError(
                "enable_cert_pinning is set but cert_fingerprints is empty; add the server's "
                "SHA-256 certificate fingerprint or disable pinning"
            )

        # Convert string paths to Path objects
        if isinstance(self.cache_path, str):
            self.cache_path = Path(self.cache_path).expanduser()
        if self.cache_path is None:
            raise ConfigError(
                "cache_path is not set (the keyserver data directory could not be secured)"
            )
        # gitlab#323: cache hits are returned without re-verifying the self-
        # signature, so a CWD-relative cache file would be trusted key material.
        if not isinstance(self.cache_path, Path) or not self.cache_path.is_absolute():
            raise ConfigError("cache_path must be an absolute path")
        # gitlab#323: the credential files (API token, refresh token, password)
        # must be real, absolute paths. The defaults are None when the plugin
        # data directory cannot be secured, and a persisted None would come
        # back as the CWD-relative path "None" and receive the cleartext
        # password; a relative path configured by hand has the same problem.
        for attr in ("api_token_file", "refresh_token_file", "password_file"):
            value = getattr(self, attr)
            if isinstance(value, str):
                value = Path(value).expanduser()
                setattr(self, attr, value)
            if value is None:
                raise ConfigError(
                    f"{attr} is not set (the keyserver data directory could not be secured)"
                )
            if not isinstance(value, Path) or not value.is_absolute():
                raise ConfigError(f"{attr} must be an absolute path")
            # gitlab#377: a credential path outside the plugin data directory
            # (or reached through a symlinked parent) is refused at load, so a
            # tampered config.json cannot turn save_password()/logout into a
            # write/delete primitive on arbitrary files.
            _require_inside_data_dir(value, attr)
            # ... and never one of the plugin's own files: `logout` shreds
            # whatever the credential paths name.
            reserved = {"config.json", os.path.basename(str(self.cache_path))}
            if value.name in reserved:
                raise ConfigError(f"{attr} must not name the plugin's {value.name}")
        names = [
            os.path.realpath(getattr(self, a))
            for a in ("api_token_file", "refresh_token_file", "password_file")
        ]
        if len(set(names)) != len(names):
            raise ConfigError("the credential files must be three different files")

    @classmethod
    def from_file(cls, config_path: Optional[Path] = None) -> "KeyserverConfig":
        """
        Load configuration from JSON file.

        Args:
            config_path: Path to config file (default: ~/.openssl_encrypt/plugins/keyserver/config.json)

        Returns:
            KeyserverConfig instance

        Note:
            If file doesn't exist, returns default configuration.
        """
        if config_path is None:
            config_path = _get_default_config_path()

        config_path = Path(config_path).expanduser()

        # Return default config if file doesn't exist
        if not config_path.exists():
            logger.debug(f"Config file not found at {config_path}, using defaults")
            return cls()

        # gitlab#377: a config.json writable by other users lets them redirect
        # the credential files; warn (validate() still bounds the damage).
        try:
            mode = stat.S_IMODE(os.stat(config_path).st_mode)
        except OSError:
            mode = 0
        if mode & 0o022:
            msg = (
                f"keyserver config.json is writable by other users (mode {oct(mode)}): "
                f"{config_path}"
            )
            logger.warning(msg)
            eprint(f"Warning: {msg}")

        try:
            with open(config_path, "r") as f:
                data = json.load(f)

            # Convert path strings to Path objects
            if "cache_path" in data:
                data["cache_path"] = Path(data["cache_path"]).expanduser()
            if "api_token_file" in data:
                data["api_token_file"] = Path(data["api_token_file"]).expanduser()
            if "refresh_token_file" in data:
                data["refresh_token_file"] = Path(data["refresh_token_file"]).expanduser()
            if "password_file" in data:
                data["password_file"] = Path(data["password_file"]).expanduser()

            config = cls(**data)
            config.validate()  # gitlab#354: explicit, same check as to_file()
            logger.info(f"Loaded keyserver config from {config_path}")
            return config

        except Exception as e:
            logger.error(f"Failed to load config from {config_path}: {e}")
            raise ConfigError(f"Failed to load configuration: {e}")

    def to_file(self, config_path: Optional[Path] = None) -> None:
        """
        Save configuration to JSON file.

        Args:
            config_path: Path to config file (default: ~/.openssl_encrypt/plugins/keyserver/config.json)

        Note:
            API token is NOT saved to config file. Use save_api_token() separately.
        """
        if config_path is None:
            config_path = _get_default_config_path()

        config_path = Path(config_path).expanduser()

        # gitlab#354: __post_init__ does not re-run on attribute assignment;
        # never persist a configuration that was mutated into an invalid state.
        self.validate()

        # Ensure parent directory exists -- 0700, it holds the credential files
        # (gitlab#354 review; the cache refuses a wider directory)
        create_secure_directory(config_path.parent, PermissionLevel.OWNER_FULL)

        # Convert to dictionary (exclude api_token for security)
        data = {
            "enabled": self.enabled,
            "servers": self.servers,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "cache_max_entries": self.cache_max_entries,
            "cache_path": str(self.cache_path),
            "connect_timeout_seconds": self.connect_timeout_seconds,
            "read_timeout_seconds": self.read_timeout_seconds,
            "upload_enabled": self.upload_enabled,
            "api_token_file": str(self.api_token_file),
            "refresh_token_file": str(self.refresh_token_file),
            "password_file": str(self.password_file),  # all three validated absolute
            # gitlab#323: `keyserver enable/disable` rewrite this file; dropping
            # the pin configuration here silently un-pinned the next run.
            "enable_cert_pinning": self.enable_cert_pinning,
            "cert_fingerprints": self.cert_fingerprints,
        }

        # gitlab#419: written like the credential files beside it - to a
        # sibling created exclusively, owner-only and without following a
        # link, then renamed into place. A plain open() followed a link at the
        # name and left the file at the umask's mode until the chmod.
        import secrets

        from openssl_encrypt.modules.file_permissions import create_secure_file

        sibling = config_path.with_name(f".{config_path.name}.{secrets.token_hex(8)}.tmp")
        created = False  # only a sibling this call created is ever removed
        try:
            try:
                fd = create_secure_file(sibling, PermissionLevel.OWNER_ONLY, exclusive=True)
                created = True
                with os.fdopen(fd, "w") as f:
                    json.dump(data, f, indent=2)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except OSError:
                        pass
                os.replace(sibling, config_path)
            except BaseException:
                if created:
                    try:
                        os.unlink(sibling)
                    except OSError:
                        pass
                raise

            logger.info(f"Saved keyserver config to {config_path}")

        except Exception as e:
            logger.error(f"Failed to save config to {config_path}: {e}")
            raise ConfigError(f"Failed to save configuration: {e}")

    def load_api_token(self) -> Optional[str]:
        """
        Load API token from secure file.

        Returns:
            API token string or None if not set

        Note:
            Token file must have restrictive permissions (0600).
        """
        token_file = self.api_token_file.expanduser()

        if not token_file.exists():
            return None

        try:
            # Check file permissions (should be 0600)
            stat_info = token_file.stat()
            mode = stat_info.st_mode & 0o777

            if mode != 0o600:
                logger.warning(
                    f"API token file has insecure permissions: {oct(mode)}. "
                    f"Should be 0600 (owner read/write only)"
                )

            # Read token
            with open(token_file, "r") as f:
                token = f.read().strip()

            if token:
                logger.debug("Loaded API token from file")
                return token
            else:
                logger.warning("API token file is empty")
                return None

        except Exception as e:
            logger.error(f"Failed to load API token: {e}")
            return None

    def save_api_token(self, token: str) -> None:
        """
        Save API token to secure file.

        Args:
            token: API token string

        Note:
            File is created with restrictive permissions (0600).
        """
        token_file = self.api_token_file.expanduser()

        try:
            token_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _warn_unchecked_data_dir(token_file.parent)
            # gitlab#374 review round 4: a credential file is never created at umask
            # permissions and never written through a symlink (create_secure_file =
            # O_NOFOLLOW + fchmod, like every other credential file)
            from openssl_encrypt.modules.file_permissions import create_secure_file

            fd = create_secure_file(token_file, PermissionLevel.OWNER_ONLY)
            with os.fdopen(fd, "wb") as f:  # full write, then fsync (review round 5)
                f.write(token.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())

            logger.info(f"Saved API token to {token_file} with secure permissions")

        except Exception as e:
            logger.error(f"Failed to save API token: {e}")
            raise ConfigError(f"Failed to save API token: {e}")

    def save_client_id(self, client_id: str) -> Path:
        """Write a newly issued client id to a private file of its own.

        gitlab#381 review: the client id alone is enough to log in, so it is
        not printed where output may be captured. The file is created
        exclusively (never through a link, never over an existing file) with
        mode 0600 next to the token file; an earlier account's file is kept
        and a numbered name is used instead.

        Args:
            client_id: The client id the server issued.

        Returns:
            The path of the file that was written.

        Raises:
            ConfigError: If no file could be created.
        """
        from openssl_encrypt.modules.file_permissions import (
            check_permissions,
            create_secure_directory,
            create_secure_file,
        )

        directory = self.api_token_file.expanduser().parent
        try:
            if not directory.exists():
                create_secure_directory(directory, level=PermissionLevel.OWNER_FULL)
            # A credential is only written into a directory that is ours and
            # that nobody else can write to or list (review): elsewhere the
            # names could be occupied to force the value onto the screen, or
            # the file replaced.
            if directory.is_symlink() or not directory.is_dir():
                raise ConfigError("the keyserver data directory is not a directory")
            if hasattr(os, "geteuid") and directory.stat().st_uid != os.geteuid():
                raise ConfigError("the keyserver data directory belongs to another user")
            # On Windows without pywin32 the permission helpers fall back to
            # os.chmod and a directory never reports mode 0700 there, so the
            # mode cannot be the test (the helpers warn about the degraded
            # protection themselves); everywhere else it is.
            from openssl_encrypt.modules import file_permissions as _permissions

            mode_is_meaningful = not (sys.platform == "win32" and not _permissions._HAS_WIN32)
            if mode_is_meaningful and not check_permissions(directory, PermissionLevel.OWNER_FULL):
                raise ConfigError("the keyserver data directory is accessible to other users")
            _warn_unchecked_data_dir(directory)
            for number in range(100):
                target = directory / ("client_id" if number == 0 else f"client_id.{number}")
                try:
                    fd = create_secure_file(target, PermissionLevel.OWNER_ONLY, exclusive=True)
                except FileExistsError:
                    continue
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(client_id.encode("utf-8") + b"\n")
                        f.flush()
                        os.fsync(f.fileno())
                except BaseException:
                    # never leave an empty or partial credential file behind
                    try:
                        target.unlink()
                    except OSError:
                        pass
                    raise
                return target
        except ConfigError as e:
            raise ConfigError(f"Failed to save the client id: {e}") from None
        except Exception as e:
            raise ConfigError(f"Failed to save the client id: {e}")
        raise ConfigError("Failed to save the client id: too many client id files exist")

    def clear_api_token(self) -> bool:
        """
        Shred and delete the API token file (gitlab#377: regular files inside the
        data directory only; a symbolic link is refused, never followed).

        Returns:
            True if token was deleted, False if it didn't exist

        Raises:
            ConfigError: If the path is refused or the deletion fails.
        """
        return _clear_credential_file(self.api_token_file, "API token", "api_token_file")

    def load_refresh_token(self) -> Optional[str]:
        """
        Load refresh token from secure file.

        Returns:
            Refresh token string or None if not set
        """
        token_file = self.refresh_token_file.expanduser()

        if not token_file.exists():
            return None

        try:
            if not check_permissions(token_file, PermissionLevel.OWNER_ONLY):
                logger.warning(
                    f"Refresh token file has insecure permissions: {oct(get_posix_mode(token_file))}. "
                    f"Should be 0600 (owner read/write only)"
                )

            with open(token_file, "r") as f:
                token = f.read().strip()

            if token:
                logger.debug("Loaded refresh token from file")
                return token
            else:
                logger.warning("Refresh token file is empty")
                return None

        except Exception as e:
            logger.error(f"Failed to load refresh token: {e}")
            return None

    def save_refresh_token(self, token: str) -> None:
        """
        Save refresh token to secure file.

        Args:
            token: Refresh token string
        """
        token_file = self.refresh_token_file.expanduser()

        try:
            token_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _warn_unchecked_data_dir(token_file.parent)
            # gitlab#374 review round 4: a credential file is never created at umask
            # permissions and never written through a symlink (create_secure_file =
            # O_NOFOLLOW + fchmod, like every other credential file)
            from openssl_encrypt.modules.file_permissions import create_secure_file

            fd = create_secure_file(token_file, PermissionLevel.OWNER_ONLY)
            with os.fdopen(fd, "wb") as f:  # full write, then fsync (review round 5)
                f.write(token.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())

            logger.info(f"Saved refresh token to {token_file} with secure permissions")

        except Exception as e:
            logger.error(f"Failed to save refresh token: {e}")
            raise ConfigError(f"Failed to save refresh token: {e}")

    def clear_refresh_token(self) -> bool:
        """
        Shred and delete the refresh token file (gitlab#377: regular files inside
        the data directory only; a symbolic link is refused, never followed).

        Returns:
            True if token was deleted, False if it didn't exist

        Raises:
            ConfigError: If the path is refused or the deletion fails.
        """
        return _clear_credential_file(
            self.refresh_token_file, "refresh token", "refresh_token_file"
        )

    def load_password(self) -> Optional[str]:
        """
        Load stored password from secure file.

        Returns:
            Password string or None if not set
        """
        pw_file = self.password_file.expanduser()

        if not pw_file.exists():
            return None

        try:
            if not check_permissions(pw_file, PermissionLevel.OWNER_ONLY):
                logger.warning(
                    f"Password file has insecure permissions: {oct(get_posix_mode(pw_file))}. "
                    f"Should be 0600 (owner read/write only)"
                )

            with open(pw_file, "r") as f:
                password = f.read().strip()

            if password:
                logger.debug("Loaded password from file")
                return password
            else:
                logger.warning("Password file is empty")
                return None

        except Exception as e:
            logger.error(f"Failed to load password: {e}")
            return None

    def save_password(self, password: str) -> None:
        """
        Save password to secure file.

        Args:
            password: Password string

        Note:
            File is created with restrictive permissions (0600).
        """
        pw_file = self.password_file.expanduser()

        try:
            pw_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _warn_unchecked_data_dir(pw_file.parent)

            # gitlab#374 review: never let the cleartext password exist at umask
            # permissions, not even between create and chmod; O_NOFOLLOW +
            # fchmod via the shared helper (like every other credential file)
            from openssl_encrypt.modules.file_permissions import create_secure_file

            fd = create_secure_file(pw_file, PermissionLevel.OWNER_ONLY)
            with os.fdopen(fd, "wb") as f:  # full write, then fsync (review round 5)
                f.write(password.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())

            logger.info(f"Saved password to {pw_file} with secure permissions")

        except Exception as e:
            logger.error(f"Failed to save password: {e}")
            raise ConfigError(f"Failed to save password: {e}")

    def clear_password(self) -> bool:
        """
        Shred and delete the password file (gitlab#377: regular files inside the
        data directory only; a symbolic link is refused, never followed).

        Returns:
            True if password was deleted, False if it didn't exist

        Raises:
            ConfigError: If the path is refused or the deletion fails.
        """
        return _clear_credential_file(self.password_file, "password", "password_file")


_UNCHECKED_DATA_DIR_WARNED = False


def _warn_unchecked_data_dir(directory: Path) -> None:
    """Say once that nobody checked who can reach the data directory.

    Does nothing where the directory can be checked (anywhere but Windows
    without pywin32). Called by every writer of a credential file.

    gitlab#405: on Windows without pywin32 neither the owner nor the access
    list of the directory can be examined before a credential is written
    into it.

    Args:
        directory: The keyserver data directory.
    """
    global _UNCHECKED_DATA_DIR_WARNED
    if _UNCHECKED_DATA_DIR_WARNED or sys.platform != "win32":
        return
    try:
        from openssl_encrypt.modules import file_permissions as _permissions

        if _permissions._HAS_WIN32:
            return
    except Exception:  # nosec B110 - the helpers are unavailable: nothing was checked
        pass
    _UNCHECKED_DATA_DIR_WARNED = True
    eprint(
        "WARNING: the access rights of the keyserver data directory "
        f"'{sanitize_for_display(str(directory))}' cannot be checked on this system "
        "(install pywin32 to enable the check); make sure no other user can read or "
        "write it."
    )


def keyserver_data_dir() -> Optional[Path]:
    """The keyserver plugin data directory (``~/.openssl_encrypt/plugins/keyserver``).

    gitlab#377: the single root every credential file must live under; the
    directory is created with owner-only permissions on first use.

    Returns:
        The directory, or None if it could not be created and secured.
    """
    return ensure_plugin_data_dir("keyserver", "")


_CREDENTIAL_PATH_ATTRS = ("api_token_file", "refresh_token_file", "password_file")
_MAX_LENIENT_CONFIG_BYTES = 1 << 20


def configured_credential_paths(config_path: Optional[Path] = None) -> Optional[Dict[str, Path]]:
    """Read only the credential paths from config.json, without validating it.

    For `keyserver logout` when the configuration is refused by
    :meth:`KeyserverConfig.from_file` (gitlab#377): the command then removes
    the files at the default locations, and uses this to tell the user about
    credential files the refused configuration points at, which it will not
    touch. Nothing returned from here is ever written to, shredded or deleted.

    Args:
        config_path: The configuration file (default: the plugin's config.json).

    Returns:
        ``{attribute: path}`` for the credential attributes that are present
        as strings; an empty dict when there is no configuration file; None
        when the file cannot be read or parsed.
    """
    try:
        path = Path(config_path).expanduser() if config_path else _get_default_config_path()
        if not path.exists():
            return {}
        if path.stat().st_size > _MAX_LENIENT_CONFIG_BYTES:
            return None
        with open(path, "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    found: Dict[str, Path] = {}
    for attr in _CREDENTIAL_PATH_ATTRS:
        value = data.get(attr)
        if isinstance(value, str) and value:
            found[attr] = Path(value).expanduser()
    return found


def _require_inside_data_dir(path: Path, attr: str) -> None:
    """Refuse a credential path whose parent does not resolve inside the data directory.

    gitlab#377: compared on real paths, so a symlinked parent directory cannot
    point the credential file somewhere else.

    Args:
        path: The credential file path (absolute).
        attr: The configuration attribute, for the error message.

    Raises:
        ConfigError: If the data directory is unavailable or ``path`` lies outside it.
    """
    data_dir = keyserver_data_dir()
    if data_dir is None:
        raise ConfigError(f"{attr}: the keyserver data directory could not be secured")
    root = os.path.realpath(data_dir)
    parent = os.path.realpath(Path(path).expanduser().parent)
    if os.path.commonpath([root, parent]) != root:
        raise ConfigError(f"{attr} must be inside the keyserver data directory ({root})")


def _clear_credential_file(path: Path, label: str, attr: str) -> bool:
    """Shred and delete one credential file.

    gitlab#377: the path must lie inside the data directory and be a regular
    file -- a symbolic link (dangling or not) or any special entry is refused
    with a distinct error and never followed. The content is overwritten once
    before the unlink (best effort) so a stale token or password does not
    survive on disk.

    Args:
        path: The credential file.
        label: Human-readable name for messages ("API token", ...).
        attr: The configuration attribute, for the containment error.

    Returns:
        True if a file was deleted, False if none existed.

    Raises:
        ConfigError: If the path is refused or the deletion fails.
    """
    from openssl_encrypt.modules.crypt_utils import secure_shred_file

    path = Path(path).expanduser()
    _require_inside_data_dir(path, attr)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as e:
        logger.error(f"Failed to inspect {label} file: {e}")
        raise ConfigError(f"Failed to delete {label}: {e}")
    if not stat.S_ISREG(st.st_mode):
        logger.error(f"{label} path is not a regular file: {path}")
        raise ConfigError(
            f"Refusing to delete {label}: {path} is not a regular file "
            "(symbolic link or special entry)"
        )
    try:
        # the shred opens O_NOFOLLOW and unlinks on success; a link swapped in
        # since the check above is refused by it and only unlinked here
        secure_shred_file(str(path), 1, quiet=True)
        if os.path.lexists(path):
            os.unlink(path)
        logger.info(f"Deleted {label} file: {path}")
        return True
    except OSError as e:
        logger.error(f"Failed to delete {label}: {e}")
        raise ConfigError(f"Failed to delete {label}: {e}")


def _get_default_config_path() -> Path:
    """Get default configuration file path."""
    # Use plugins/keyserver/ as base directory
    config_dir = Path.home() / ".openssl_encrypt" / "plugins" / "keyserver"
    create_secure_directory(config_dir, PermissionLevel.OWNER_FULL)  # gitlab#354 review
    return config_dir / "config.json"


def _get_default_cache_path() -> Optional[Path]:
    """Get default cache database path with secure permissions."""
    keyserver_dir = ensure_plugin_data_dir("keyserver", "")
    if keyserver_dir is None:
        logger.error("Failed to create secure keyserver directory")
        return None
    return keyserver_dir / "cache.db"


def _get_default_token_path() -> Optional[Path]:
    """Get default API token file path with secure permissions."""
    keyserver_dir = ensure_plugin_data_dir("keyserver", "")
    if keyserver_dir is None:
        logger.error("Failed to create secure keyserver directory")
        return None
    return keyserver_dir / "token"


def _get_default_refresh_token_path() -> Optional[Path]:
    """Get default refresh token file path with secure permissions."""
    keyserver_dir = ensure_plugin_data_dir("keyserver", "")
    if keyserver_dir is None:
        logger.error("Failed to create secure keyserver directory")
        return None
    return keyserver_dir / "refresh_token"


def _get_default_password_path() -> Optional[Path]:
    """Get default password file path with secure permissions."""
    keyserver_dir = ensure_plugin_data_dir("keyserver", "")
    if keyserver_dir is None:
        logger.error("Failed to create secure keyserver directory")
        return None
    return keyserver_dir / "password"


if __name__ == "__main__":
    # Simple test
    eprint("KeyserverConfig module loaded successfully")

    # Test default config
    config = KeyserverConfig()
    eprint(f"Default config: enabled={config.enabled}, servers={config.servers}")
    eprint(f"Cache path: {config.cache_path}")
    eprint(f"Token file: {config.api_token_file}")
