#!/usr/bin/env python3
"""
Key Resolver - Unified key resolution with local-first priority.

This module provides a unified interface for resolving identities from
multiple sources: local keyring, keyserver cache, and remote keyserver.

SECURITY GUARANTEES:
- Local keyring ALWAYS checked first (Priority 1)
- Keyserver only queried if local lookup fails (Priority 2)
- All keyserver bundles verified before use
- User ALWAYS prompted to trust keyserver keys
- Keys imported to local store after trust confirmation

Resolution order:
1. Local IdentityStore (own identities + contacts)
2. Keyserver (if enabled + user confirms trust)
"""

import io
import logging
import os
import sys
from typing import TYPE_CHECKING, Callable, Optional

from .crypt_utils import eprint, sanitize_for_display
from .identity import Identity, IdentityNamespaceCollisionError, IdentityStore
from .key_bundle import InvalidFingerprintError, InvalidSignatureError

if TYPE_CHECKING:
    from ..plugins.keyserver.keyserver_plugin import KeyserverPlugin
    from .key_bundle import PublicKeyBundle

logger = logging.getLogger(__name__)


class KeyNotFoundError(Exception):
    """Raised when key not found in any source"""

    pass


class TrustDeclinedError(Exception):
    """Raised when user declines to trust keyserver key"""

    pass


class KeyResolver:
    """
    Unified key resolution with local-first priority.

    This resolver checks multiple sources in order:
    1. Local IdentityStore (fast, trusted)
    2. Keyserver remote (slow, requires trust confirmation)

    SECURITY:
    - Local keyring always checked first
    - Keyserver only queried if explicitly enabled
    - All keyserver bundles cryptographically verified
    - User must explicitly confirm trust for new keys
    - Keys imported to local store after trust confirmation

    Example:
        # Create resolver
        store = IdentityStore()
        keyserver = KeyserverPlugin()
        resolver = KeyResolver(store, keyserver)  # asks at the terminal

        # Resolve identity
        try:
            identity = resolver.resolve("alice@example.com", load_private_keys=False)
            # Use identity for encryption
        except KeyNotFoundError:
            eprint("Key not found")
        except TrustDeclinedError:
            eprint("User declined to trust key")
    """

    def __init__(
        self,
        identity_store: IdentityStore,
        keyserver_plugin: Optional["KeyserverPlugin"] = None,
        trust_callback: Optional[Callable[["PublicKeyBundle"], bool]] = None,
    ):
        """
        Initialize key resolver.

        Args:
            identity_store: IdentityStore for local key lookups
            keyserver_plugin: Optional KeyserverPlugin for remote lookups
            trust_callback: Optional callback to confirm trust (takes bundle, returns bool)
        """
        self.identity_store = identity_store
        self.keyserver_plugin = keyserver_plugin
        self.trust_callback = trust_callback or default_trust_callback

        logger.debug(
            f"Initialized KeyResolver (keyserver={'enabled' if keyserver_plugin else 'disabled'})"
        )

    def resolve(self, identifier: str, load_private_keys: bool = False) -> Identity:
        """
        Resolve identifier to Identity.

        Resolution order:
        1. Local IdentityStore (own identities + contacts)
        2. Keyserver (if enabled + user confirms trust)

        Args:
            identifier: Fingerprint, name, or email to search for
            load_private_keys: Whether to load private keys (local only)

        Returns:
            Identity instance

        Raises:
            KeyNotFoundError: If key not found in any source
            TrustDeclinedError: If user declined to trust keyserver key
            InvalidSignatureError: If keyserver bundle signature invalid
            InvalidFingerprintError: If keyserver bundle fingerprint invalid

        Note:
            - Keyserver keys are imported to local store after trust confirmation
            - Private keys can only be loaded from local store
        """
        logger.debug(f"Resolving identifier: '{identifier}'")

        # Priority 1: Local identities (fast)
        logger.debug("Checking local identity store...")
        # gitlab#419: only a NAME is looked up by name. The name rule refuses
        # "@" and ":", so an e-mail address or a fingerprint used to end the
        # resolution with "Invalid identity name" before the keyserver was
        # asked. A full fingerprint is matched against the local store by
        # value; an address has no local index and goes to the keyserver,
        # whose binding, signature and confirmation checks below are unchanged.
        from .key_bundle import identifier_kind

        kind = identifier_kind(identifier)
        if kind == "name":
            local_identity = self.identity_store.get_by_name(
                identifier, passphrase=None, load_private_keys=load_private_keys
            )
        elif kind == "fingerprint":
            local_identity = self.identity_store.get_by_fingerprint(
                identifier.lower(), passphrase=None, load_private_keys=False
            )
            if local_identity is not None and load_private_keys:
                local_identity = self.identity_store.get_by_name(
                    local_identity.name, passphrase=None, load_private_keys=True
                )
                # the name was only the way back to the files: what is
                # returned has to be the identity with the fingerprint asked for
                if local_identity is None or local_identity.fingerprint != identifier.lower():
                    raise KeyNotFoundError(f"Key not found for identifier: '{identifier}'")
        else:
            local_identity = None

        if local_identity:
            logger.info(f"Found '{identifier}' in local store")
            return local_identity

        # Priority 2: Keyserver (slow, requires trust)
        if self.keyserver_plugin:
            logger.debug("Checking keyserver...")

            try:
                bundle = self.keyserver_plugin.fetch_key(identifier)

                if bundle and not bundle.matches_identifier(identifier):
                    # gitlab#323: never prompt the user to trust a bundle that
                    # names a different identity than the one they asked for.
                    logger.error(
                        f"Keyserver returned a bundle for '{sanitize_for_display(bundle.name)}' "
                        f"when '{sanitize_for_display(identifier)}' was requested; refused"
                    )
                    raise KeyNotFoundError(f"Key not found for identifier: '{identifier}'")

                if bundle:
                    logger.info(f"Found '{identifier}' on keyserver: '{bundle.name}'")

                    # CRITICAL: Verify signature (double-check, plugin should have verified)
                    try:
                        if not bundle.verify_signature():
                            raise InvalidSignatureError(
                                f"Bundle signature verification failed for '{identifier}'"
                            )
                    except (InvalidSignatureError, InvalidFingerprintError) as e:
                        logger.error(f"Bundle verification failed: {e}")
                        raise

                    # Prompt user for trust
                    logger.debug(f"Prompting user to trust '{bundle.name}'")
                    if not self.trust_callback(bundle):
                        logger.info(f"User declined to trust '{bundle.name}'")
                        raise TrustDeclinedError(f"User declined to trust '{identifier}'")

                    # Import to local store (as contact)
                    identity = bundle.to_identity()
                    self.identity_store.add_identity(identity, passphrase=None, overwrite=False)
                    logger.info(
                        f"Imported '{bundle.name}' to local store from keyserver (fp: {bundle.fingerprint[:20]}...)"
                    )

                    return identity

            except (
                KeyNotFoundError,
                TrustDeclinedError,
                InvalidSignatureError,
                InvalidFingerprintError,
                IdentityNamespaceCollisionError,
            ):
                # Re-raise these specific exceptions. The namespace collision
                # belongs here (gitlab#173): swallowing it would report "key
                # not found" for a store that actually refused a name
                # collision, and the operator could not tell the two apart.
                raise
            except Exception as e:
                logger.warning(f"Keyserver lookup failed: {e}")
                # Continue to KeyNotFoundError

        # Not found in any source
        logger.warning(f"Key not found for '{identifier}'")
        raise KeyNotFoundError(f"Key not found for identifier: '{identifier}'")


def _ask_on_the_terminal(prompt: str, shown_first: str = "") -> Optional[str]:
    """Put a question on the controlling terminal and read the answer there.

    The trust decision for a key from a keyserver is made by a person who has
    just been shown the fingerprint. Standard input is not that person: with
    ``yes | ...`` or a redirected file it answers without anyone reading
    anything (gitlab#403), so it is never consulted here. What the person has
    to read goes to the same terminal as the question, so redirecting stderr
    cannot separate the two.

    The terminal is opened the way ``getpass`` opens it: a terminal is not
    seekable, so the buffered read/write object that ``open(..., "r+")``
    builds cannot be created on one.

    Args:
        prompt: The question, including any trailing space.
        shown_first: Text written to the terminal before the question
            (already sanitised by the caller).

    Returns:
        The line typed at the terminal (without the newline, "" at end of
        input), or ``None`` when the process has no terminal to ask on.
    """
    if sys.platform == "win32":
        try:
            import msvcrt

            if not sys.stdin.isatty():
                return None
            for character in shown_first.replace("\n", "\r\n") + prompt:
                msvcrt.putwch(character)
            try:
                # Keys typed before the question was shown are not an answer
                # to it (same rule as the tcflush below).
                for _ in range(65536):
                    if not msvcrt.kbhit():
                        break
                    msvcrt.getwch()
            except Exception:  # nosec B110 - no console input to drop
                pass
            # Read from the console itself, key by key: a redirected or
            # replaced standard input is never the answer.
            typed: list = []
            for _ in range(4096):
                key = msvcrt.getwch()
                if key == "\uffff":
                    # no console to read from (returned at once, every time)
                    return None
                if key in ("\r", "\n"):
                    msvcrt.putwch("\r")
                    msvcrt.putwch("\n")
                    break
                if key == "\x03":
                    raise KeyboardInterrupt()
                if key == "\x1a" and not typed:
                    break  # end of input
                if key in ("\x00", "\xe0"):
                    msvcrt.getwch()  # second half of a function or arrow key
                    continue
                if key in ("\b", "\x7f"):
                    if typed:
                        typed.pop()
                        for character in "\b \b":
                            msvcrt.putwch(character)
                    continue
                if key.isprintable() and len(typed) < 1024:
                    typed.append(key)
                    msvcrt.putwch(key)
            else:
                return None  # that many keys without Enter are not an answer
            return "".join(typed)
        except Exception:
            return None
    try:
        descriptor = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None
    try:
        raw = io.FileIO(descriptor, "r+")
    except (OSError, ValueError):
        os.close(descriptor)
        return None
    try:
        # Imported before the question is written: the time an import takes
        # must not lie between showing the question and dropping type-ahead,
        # or a quick answer would be dropped with it.
        import termios
    except Exception:  # no termios on this platform
        termios = None  # type: ignore[assignment]
    try:
        with io.TextIOWrapper(raw, encoding="utf-8", errors="replace") as terminal:
            terminal.write(shown_first + prompt)
            terminal.flush()
            try:
                # Keys typed before the question was shown (type-ahead, or a
                # paste meant for another prompt) are not an answer to it.
                if termios is not None:
                    termios.tcflush(descriptor, termios.TCIFLUSH)
            except Exception:  # nosec B110 - not a terminal
                pass
            return terminal.readline().rstrip("\r\n")
    except (OSError, ValueError):
        return None


def default_trust_callback(
    bundle: "PublicKeyBundle",
    ask: Optional[Callable[[str], Optional[str]]] = None,
) -> bool:
    """
    Default trust callback that prompts user interactively.

    This displays the bundle information and asks the user to confirm trust.
    The answer is read from the controlling terminal, never from standard
    input; without a terminal the key is not trusted.

    Args:
        bundle: PublicKeyBundle to verify
        ask: Replaces the terminal question (takes the prompt, returns the
            answer or ``None`` for "nobody to ask"). For callers with their
            own way of reaching the user, and for tests.

    Returns:
        True if user trusts the key, False otherwise

    Note:
        - Displays fingerprint, algorithms, and creation date
        - User must explicitly type 'y' or 'yes' to trust
        - Default is to NOT trust (safe default)
    """
    # Import here to avoid circular import
    from .key_bundle import PublicKeyBundle

    if not isinstance(bundle, PublicKeyBundle):
        logger.error("Invalid bundle type in trust callback")
        return False

    # Sanitized even though __post_init__ now validates these fields
    # (gitlab#172): bundles already sitting in a keyserver cache predate that
    # validation, and this prompt is the TOFU decision point — the one
    # display where a smuggled escape sequence could repaint the fingerprint
    # the user is being told to verify out of band.
    lines = [
        "",
        "=" * 60,
        "KEYSERVER KEY VERIFICATION",
        "=" * 60,
        f"Identity:    {sanitize_for_display(bundle.name)}",
        f"Email:       {sanitize_for_display(bundle.email) if bundle.email else 'N/A'}",
        f"Fingerprint: {sanitize_for_display(bundle.fingerprint)}",
        (
            f"Algorithms:  {sanitize_for_display(bundle.encryption_algorithm)} / "
            f"{sanitize_for_display(bundle.signing_algorithm)}"
        ),
        f"Created:     {sanitize_for_display(bundle.created_at)}",
        "=" * 60,
        "",
        "IMPORTANT: Verify the fingerprint through a trusted channel",
        "(e.g., in-person, phone call, secure messaging)",
        "",
    ]
    question = "Trust and import this key? [y/N]: "

    try:
        if ask is not None:
            # the caller reaches the user its own way; it reads our stderr
            for line in lines:
                eprint(line)
            response = ask(question)
        else:
            # The details go to the terminal the answer comes from: with
            # stderr redirected the person would otherwise confirm a
            # fingerprint that was never shown.
            response = _ask_on_the_terminal(question, "\n".join(lines) + "\n")
            if response is None:
                for line in lines:
                    eprint(line)
    except (KeyboardInterrupt, EOFError):
        eprint("\nAborted")
        return False
    if response is None:
        eprint(
            "Not trusted: a key from a keyserver is only accepted after the fingerprint "
            "above was confirmed at a terminal, and this run has none. Run the command "
            "in a terminal; standard input is not asked."
        )
        return False
    return response.strip().lower() in ("y", "yes")
