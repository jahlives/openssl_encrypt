"""
Module to handle the compatibility of Whirlpool hash library across Python versions.

gitlab#419: importing the package never installs, downloads or links anything.
:func:`setup_whirlpool` only imports (and aliases) what is installed. A link
to a build made for another interpreter is created by the explicit
``whirlpool-setup`` command (:func:`main`) alone, and nothing here starts an
installer or contacts a server: :func:`install_whirlpool` names the pinned
requirement to install.
"""

import glob
import importlib.util
import logging
import os
import platform
import site
import sys
import sysconfig
from pathlib import Path

# Set up logging - let the parent module configure the level
logger = logging.getLogger("setup_whirlpool")


def find_whirlpool_modules():
    """Find all Whirlpool modules installed in the system."""
    whirlpool_modules = []

    # Get all site-packages directories
    site_packages = set()
    site_packages.add(sysconfig.get_path("purelib"))
    site_packages.add(sysconfig.get_path("platlib"))

    # Add user site-packages
    user_site = site.getusersitepackages()
    if isinstance(user_site, str):
        site_packages.add(user_site)
    elif isinstance(user_site, list):
        site_packages.update(user_site)

    # In Flatpak, also check the app-specific site-packages
    if is_flatpak_environment():
        site_packages.add("/app/lib/python3.11/site-packages")
        site_packages.add("/app/lib/python3.12/site-packages")
        site_packages.add("/app/lib/python3.13/site-packages")

    # Check for modules in all site-packages
    for site_pkg in site_packages:
        if not site_pkg or not os.path.exists(site_pkg):
            continue

        # Look for any whirlpool-related files
        whirlpool_files = []
        pattern = os.path.join(site_pkg, "whirlpool*.so")
        whirlpool_files.extend(glob.glob(pattern))

        pattern = os.path.join(site_pkg, "pywhirlpool*.so")
        whirlpool_files.extend(glob.glob(pattern))

        # For Python 3.11+, look for the py311 variant
        pattern = os.path.join(site_pkg, "whirlpool-py311*.so")
        whirlpool_files.extend(glob.glob(pattern))

        # For Windows
        pattern = os.path.join(site_pkg, "whirlpool*.pyd")
        whirlpool_files.extend(glob.glob(pattern))

        pattern = os.path.join(site_pkg, "pywhirlpool*.pyd")
        whirlpool_files.extend(glob.glob(pattern))

        # Validate found files: resolve symlinks and verify they're within
        # expected site-packages paths
        for fpath in whirlpool_files:
            real_path = os.path.realpath(fpath)
            # Verify the resolved path is within a known site-packages directory
            in_known_path = any(
                os.path.dirname(real_path) == os.path.realpath(sp)
                or real_path.startswith(os.path.realpath(sp) + os.sep)
                for sp in site_packages
                if sp and os.path.exists(sp)
            )
            if in_known_path:
                whirlpool_modules.append(real_path)
                logger.info(f"Found whirlpool module: {real_path}")
            else:
                logger.warning(
                    f"Skipping whirlpool module outside site-packages: " f"{fpath} -> {real_path}"
                )

    return whirlpool_modules


def create_whirlpool_symlink():
    """Create a symbolic link to the appropriate Whirlpool module."""
    # In Flatpak or read-only environments, skip symlink creation
    if is_flatpak_environment():
        logger.debug("Flatpak environment detected, skipping symlink creation")
        return False

    whirlpool_modules = find_whirlpool_modules()
    logger.debug(f"Found Whirlpool modules: {whirlpool_modules}")

    if not whirlpool_modules:
        # gitlab#419: nothing is installed from here; say what to install
        install_whirlpool()
        return False

    # Get Python version
    python_version = sys.version_info

    # Check if we already have a working module
    try:
        # Try to import whirlpool directly
        import whirlpool

        logger.debug("Whirlpool module already working, no action needed")
        return True
    except ImportError:
        pass

    # Choose the most appropriate module based on version
    chosen_module = None
    target_name = None

    # Try to find the best match for the current Python version
    version_suffix = f"cpython-{python_version.major}{python_version.minor}"

    # First preference: direct match for this Python version
    for module in whirlpool_modules:
        if version_suffix in module and "whirlpool" in module.lower():
            chosen_module = module
            break

    # If no direct match, try the py311 or py313 version for Python 3.11+
    if not chosen_module and (
        python_version.major > 3 or (python_version.major == 3 and python_version.minor >= 11)
    ):
        # First check for Python 3.13 specific module
        if python_version.major == 3 and python_version.minor >= 13:
            for module in whirlpool_modules:
                if "whirlpool-py313" in module.lower() or "whirlpool_py313" in module.lower():
                    chosen_module = module
                    break

        # If no Python 3.13 specific module, fall back to Python 3.11 module
        if not chosen_module:
            for module in whirlpool_modules:
                if "whirlpool-py311" in module.lower() or "whirlpool_py311" in module.lower():
                    chosen_module = module
                    break

    # Fall back to any whirlpool module
    if not chosen_module:
        for module in whirlpool_modules:
            if "whirlpool" in module.lower():
                chosen_module = module
                break

    if not chosen_module:
        logger.warning("Could not find a suitable Whirlpool module")
        return False

    # Determine the target name for the link
    module_dir = os.path.dirname(chosen_module)
    if os.name == "nt":  # Windows
        target_name = os.path.join(module_dir, f"whirlpool.{version_suffix}.pyd")
    else:  # Unix/Linux/Mac
        target_name = os.path.join(
            module_dir, f"whirlpool.{version_suffix}-{platform.machine()}-linux-gnu.so"
        )

    logger.debug(f"Creating symbolic link from {chosen_module} to {target_name}")

    try:
        # Remove existing file if it exists
        if os.path.exists(target_name):
            os.remove(target_name)

        # Create the symlink (or copy on Windows)
        if os.name == "nt":
            # Windows doesn't handle symlinks well, so copy the file
            import shutil

            shutil.copy2(chosen_module, target_name)
        else:
            os.symlink(chosen_module, target_name)

        logger.debug("Successfully created Whirlpool module link")

        # Verify the link works
        try:
            # Clear any previous import attempts
            if "whirlpool" in sys.modules:
                del sys.modules["whirlpool"]

            # Try importing again
            import whirlpool

            logger.debug("Verified Whirlpool module can now be imported")
            return True
        except ImportError as e:
            logger.error(f"Created link but import still fails: {e}")
            return False

    except Exception as e:
        logger.error(f"Error creating Whirlpool link: {e}")
        return False


def is_flatpak_environment():
    """Check if we're running in a Flatpak environment."""
    # Check for Flatpak environment variables
    return (
        os.environ.get("FLATPAK_ID") is not None
        or os.environ.get("FLATPAK_DEST") is not None
        or "/app/" in sys.executable
        or "/var/lib/flatpak/" in sys.executable
    )


#: What to install when no Whirlpool build is present (gitlab#419).
WHIRLPOOL_INSTALL_HINT = (
    "No Whirlpool module is installed. Files that use the Whirlpool hash cannot be "
    "read or written until it is. Install the pinned requirement of this release: "
    "pip install --require-hashes -r requirements-prod.txt (from the source tree; it "
    "lists whirlpool-py311 with its hash). Nothing is installed automatically."
)


def install_whirlpool():
    """Say what to install; never install anything (gitlab#419).

    This function used to run ``pip install whirlpool-py313`` /
    ``whirlpool-py311`` / ``Whirlpool`` - without a version, a hash or a
    question, and for Python 3.13 after asking the package index without a timeout -
    and it was reached by merely importing the package. Whoever controls the
    newest release of one of these names would have run code as the user.

    Returns:
        bool: Always False: nothing was installed.
    """
    logger.warning(WHIRLPOOL_INSTALL_HINT)
    return False


def setup_whirlpool(make_link: bool = False):
    """Make an installed Whirlpool module importable as ``whirlpool``.

    Args:
        make_link: Whether a build made for another interpreter may be linked
            (or copied) under the name this interpreter imports. That changes
            site-packages, so only the explicit ``whirlpool-setup`` command
            and the post-install step ask for it; importing the package does
            not (gitlab#419).

    Returns:
        bool: True when ``whirlpool`` can be imported now.
    """
    try:
        # First try to import normally
        import whirlpool

        logger.debug("Whirlpool module already working, no action needed")
        return True
    except ImportError:
        pass

    # Try to import whirlpool_py311 directly (common in Flatpak/pre-installed)
    try:
        import whirlpool_py311 as whirlpool

        # Add it to sys.modules so future imports work
        sys.modules["whirlpool"] = whirlpool
        logger.debug("whirlpool_py311 module found and aliased as whirlpool")
        return True
    except ImportError:
        pass

    # The pinned requirement installs its extension under a file name this
    # interpreter does not import by itself (whirlpool-py311.<abi>.so). A
    # build made for THIS interpreter is loaded from that file, in memory:
    # nothing is installed, downloaded or written (gitlab#419).
    if _load_installed_build():
        return True
    if not make_link:
        return False
    # Need to create the symlink
    return create_whirlpool_symlink()


def _import_directories() -> dict:
    """Site-packages directories this interpreter itself imports from.

    A file is only loaded from a directory an ``import`` would also have
    searched: the interpreter's purelib / platlib (in a Flatpak also the
    application's own site-packages), and the user's
    site-packages only where the interpreter enabled it (not under ``-s`` /
    ``-I`` / ``PYTHONNOUSERSITE``, not in a virtual environment without it).
    Each has to be on ``sys.path``.

    Returns:
        dict: Resolved directory -> rank (0 interpreter, 1 user site).
    """
    on_path = {os.path.realpath(entry) for entry in sys.path if entry}
    ranked = {}
    for name in ("purelib", "platlib"):
        directory = sysconfig.get_path(name)
        if directory:
            ranked.setdefault(os.path.realpath(directory), 0)
    if is_flatpak_environment():
        for minor in (11, 12, 13, 14):
            ranked.setdefault(os.path.realpath(f"/app/lib/python3.{minor}/site-packages"), 0)
    if site.ENABLE_USER_SITE is True:
        user_site = site.getusersitepackages()
        for directory in [user_site] if isinstance(user_site, str) else list(user_site or []):
            ranked.setdefault(os.path.realpath(directory), 1)
    return {directory: rank for directory, rank in ranked.items() if directory in on_path}


def _owner_only_writable(path: str) -> bool:
    """Whether only this user or the administrator can change ``path`` and its directory.

    Args:
        path: Resolved path of a regular file.

    Returns:
        bool: False when the file or its directory belongs to somebody else
        or is writable by group or others. Where the platform has no numeric
        owner the answer is True.
    """
    if not hasattr(os, "geteuid"):
        return True
    import stat as _stat

    owners = {0, os.geteuid()}
    try:
        for entry in (path, os.path.dirname(path)):
            status = os.stat(entry)
            if status.st_uid not in owners or status.st_mode & (_stat.S_IWGRP | _stat.S_IWOTH):
                return False
        return _stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def _load_installed_build() -> bool:
    """Load an installed Whirlpool build for this interpreter as ``whirlpool``.

    Only a file directly inside a site-packages directory this interpreter
    imports from (see :func:`_import_directories`), changeable by nobody but
    this user or the administrator, whose name carries one of this
    interpreter's own extension suffixes is loaded; a build for another
    interpreter is left alone. The file system is not changed.

    Returns:
        bool: True when a build was loaded and registered as ``whirlpool``.
    """
    from importlib.machinery import EXTENSION_SUFFIXES, ExtensionFileLoader

    # ".so" alone would accept a build for any interpreter
    own_suffixes = {suffix for suffix in EXTENSION_SUFFIXES if suffix.count(".") > 1}
    try:
        trusted = _import_directories()
        candidates = sorted(
            set(find_whirlpool_modules()),
            # the interpreter's own directories before the user's
            key=lambda found: (trusted.get(os.path.dirname(found), 2), found),
        )
    except Exception as e:  # a broken site configuration must not stop the import
        logger.debug(f"Looking for an installed Whirlpool build failed: {e}")
        return False
    for path in candidates:
        base = os.path.basename(path)
        dot = base.find(".")
        if dot < 0 or base[dot:] not in own_suffixes:
            continue
        if os.path.dirname(path) not in trusted or not _owner_only_writable(path):
            logger.debug(f"Whirlpool build {base} is not in a directory this interpreter imports")
            continue
        try:
            loader = ExtensionFileLoader("whirlpool", path)
            spec = importlib.util.spec_from_file_location("whirlpool", path, loader=loader)
            if spec is None:
                continue
            module = importlib.util.module_from_spec(spec)
            loader.exec_module(module)
        except Exception as e:  # ImportError, or a build that does not load
            logger.debug(f"Installed Whirlpool build {base} could not be loaded: {e}")
            continue
        sys.modules["whirlpool"] = module
        logger.debug(f"Loaded the installed Whirlpool build {base} as whirlpool")
        return True
    return False


def main() -> int:
    """The ``whirlpool-setup`` command: link an installed build if that is needed.

    Returns:
        int: 0 when ``whirlpool`` can be imported afterwards, 1 otherwise.
    """
    if setup_whirlpool(make_link=True):
        print("Whirlpool module is available.", file=sys.stderr)
        return 0
    print(WHIRLPOOL_INSTALL_HINT, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
