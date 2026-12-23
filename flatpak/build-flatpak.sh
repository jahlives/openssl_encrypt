#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# gitlab#388: everything below (manifest, build-dir, repo, the cleanup of --force) is
# relative to this directory - never to wherever the script was called from.
cd "$SCRIPT_DIR"

echo "🚀 Building OpenSSL Encrypt Flatpak package..."

usage() {
    echo "Usage: $0 [-f|--force] [--local-install|--dev-install] [--branch NAME] [--version X.Y.Z]"
    echo "  -f, --force         Force clean build cache"
    echo "  --local-install     Install locally (default branch: stable)"
    echo "  --dev-install       Install locally as versioned dev branch (X.Y.Z-dev, parallel to production and to other dev versions)"
    echo "  --branch NAME       Use an explicit flatpak branch name (overrides everything else)"
    echo "  --version X.Y.Z     Expected package version; must match setup.py of the checkout."
    echo "                      With --local-install the branch becomes X.Y.Z-stable,"
    echo "                      with --dev-install X.Y.Z-dev."
    echo ""
    echo "  The FLATPAK_BRANCH environment variable is still honoured (lowest priority)."
    echo ""
    echo "Examples:"
    echo "  $0                                   # Build only (for build-remote.sh)"
    echo "  $0 --local-install                   # Build and install as stable"
    echo "  $0 --local-install --version 1.4.10  # Build and install as 1.4.10-stable"
    echo "  $0 --local-install --branch my-test  # Build and install as branch my-test"
    echo "  $0 --dev-install                     # Build and install as development (recommended for testing)"
}

# Parse command line arguments
BUILD_FLUTTER=false
FORCE_CLEAN=false
LOCAL_INSTALL=false
DEV_INSTALL=false
CLI_BRANCH=""
CLI_VERSION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-flutter)
            BUILD_FLUTTER=true
            echo "🦋 Flutter build requested"
            ;;
        -f|--force)
            FORCE_CLEAN=true
            echo "🧹 Force clean requested"
            ;;
        --local-install)
            LOCAL_INSTALL=true
            ;;
        --dev-install)
            DEV_INSTALL=true
            LOCAL_INSTALL=true
            ;;
        --branch=*)
            CLI_BRANCH="${1#*=}"
            ;;
        --branch)
            if [[ -z "${2:-}" ]]; then
                echo "❌ --branch requires a value"
                usage
                exit 1
            fi
            CLI_BRANCH="$2"
            shift
            ;;
        --version=*)
            CLI_VERSION="${1#*=}"
            ;;
        --version)
            if [[ -z "${2:-}" ]]; then
                echo "❌ --version requires a value"
                usage
                exit 1
            fi
            CLI_VERSION="$2"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1"
            usage
            exit 1
            ;;
    esac
    shift
done

# Determine package version from the checkout
PKG_VERSION="$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$SCRIPT_DIR/../setup.py")"

# If a version was requested, make sure the checkout actually is that version
if [[ -n "$CLI_VERSION" ]]; then
    if [[ -z "$PKG_VERSION" ]]; then
        echo "❌ Could not determine package version from setup.py"
        exit 1
    fi
    if [[ "$CLI_VERSION" != "$PKG_VERSION" ]]; then
        echo "❌ Requested version $CLI_VERSION, but the checkout is version $PKG_VERSION (setup.py)."
        MATCHING_TAG="$(git -C "$SCRIPT_DIR" tag -l "*${CLI_VERSION}" 2>/dev/null | head -n1)"
        if [[ -n "$MATCHING_TAG" ]]; then
            echo "   Check out the matching tag first:"
            echo "   git checkout $MATCHING_TAG"
        else
            echo "   No git tag for $CLI_VERSION exists yet. Either:"
            echo "   - bump VERSION in setup.py to $CLI_VERSION, or"
            echo "   - omit --version and just use --branch NAME to build the current checkout"
        fi
        exit 1
    fi
    echo "🏷  Version check OK: $PKG_VERSION"
fi

# Resolve the flatpak branch. Priority:
#   1. --branch
#   2. --dev-install            -> <version>-dev
#   3. --version (+ install)    -> <version>-stable
#   4. FLATPAK_BRANCH env var
#   5. "stable"
if [[ -n "$CLI_BRANCH" ]]; then
    FLATPAK_BRANCH="$CLI_BRANCH"
elif [[ "$DEV_INSTALL" == "true" ]]; then
    if [[ -z "$PKG_VERSION" ]]; then
        echo "❌ Could not determine package version from setup.py"
        exit 1
    fi
    # Version-specific dev branch (e.g. 1.4.5-dev) so multiple dev
    # versions can stay installed in parallel
    FLATPAK_BRANCH="${PKG_VERSION}-dev"
elif [[ -n "$CLI_VERSION" ]]; then
    FLATPAK_BRANCH="${CLI_VERSION}-stable"
else
    FLATPAK_BRANCH="${FLATPAK_BRANCH:-stable}"
fi

# Flatpak branch names: letters, digits, '_', '-', '.'; must not start with '.' or '-'
if [[ ! "$FLATPAK_BRANCH" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
    echo "❌ Invalid flatpak branch name: '$FLATPAK_BRANCH'"
    echo "   Allowed: letters, digits, '_', '-', '.' (must not start with '.' or '-')"
    exit 1
fi

echo "📦 Using flatpak branch: $FLATPAK_BRANCH"
if [[ "$DEV_INSTALL" == "true" ]]; then
    echo "🧪 Development installation requested (${FLATPAK_BRANCH} branch)"
elif [[ "$LOCAL_INSTALL" == "true" ]]; then
    echo "🏠 Local installation requested (${FLATPAK_BRANCH} branch)"
fi

# Check if flatpak-builder is installed
if ! command -v flatpak-builder &> /dev/null; then
    echo "❌ flatpak-builder not found."
    echo "📋 This script needs to install flatpak-builder to continue."

    # Ask for user consent before using sudo
    read -p "🔐 Do you want to install flatpak-builder with sudo? (y/N): " consent
    if [[ "$consent" != "y" && "$consent" != "Y" ]]; then
        echo "❌ User declined installation. Please install flatpak-builder manually:"
        if command -v dnf &> /dev/null; then
            echo "   sudo dnf install -y flatpak-builder"
        elif command -v apt &> /dev/null; then
            echo "   sudo apt update && sudo apt install -y flatpak-builder"
        elif command -v pacman &> /dev/null; then
            echo "   sudo pacman -S flatpak-builder"
        fi
        exit 1
    fi

    echo "📦 Installing flatpak-builder..."
    # Try different package managers
    if command -v dnf &> /dev/null; then
        sudo dnf install -y flatpak-builder
    elif command -v apt &> /dev/null; then
        sudo apt update && sudo apt install -y flatpak-builder
    elif command -v pacman &> /dev/null; then
        sudo pacman -S flatpak-builder
    else
        echo "❌ Please install flatpak-builder manually for your distribution"
        exit 1
    fi
fi

# Add Flathub repository if not already added
echo "📦 Ensuring Flathub repository is available..."
# gitlab#388: per-user, like the app install further down (no system-wide change, no
# privilege prompt). flatpak-builder finds a runtime in the user installation as well.
flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo

# Install required runtime and SDK -- the SAME version the manifest builds against
# (gitlab#378: this used to hardcode 26.08 while the manifest said 24.08; the Python
# lockfiles in flatpak/ are resolved for that runtime's interpreter, so the two must agree.
# test_flatpak_pin_consistency.py checks that this line stays derived from the manifest.)
RUNTIME_VERSION="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["runtime-version"])' "$SCRIPT_DIR/com.opensslencrypt.OpenSSLEncrypt.json")"
if [[ ! "$RUNTIME_VERSION" =~ ^[0-9]{2}\.[0-9]{2}$ ]]; then
    echo "❌ Unexpected runtime-version in the manifest: '$RUNTIME_VERSION'" >&2
    exit 1
fi
echo "📥 Installing required runtime and SDK (${RUNTIME_VERSION})..."
flatpak install --user -y flathub "org.freedesktop.Platform//${RUNTIME_VERSION}" "org.freedesktop.Sdk//${RUNTIME_VERSION}" "org.freedesktop.Sdk.Extension.rust-stable//${RUNTIME_VERSION}"

# Build Flutter desktop GUI if requested
if [[ "$BUILD_FLUTTER" == "true" ]]; then
    echo "❌ --build-flutter is no longer supported."
    echo "   The desktop GUI is its own Flatpak app (com.opensslencrypt.OpenSSLEncryptGui),"
    echo "   built from the openssl_encrypt_gui repository. This manifest builds the"
    echo "   CLI-only app."
    exit 1
fi

# Clean up build directory and optionally cache
echo "📦 Building for branch: $FLATPAK_BRANCH"
if [[ "$FORCE_CLEAN" == "true" ]]; then
    echo "🧹 Force cleaning build directory and cache..."
    rm -rf build-dir repo .flatpak-builder
    echo "🔨 Building Flatpak package (clean build)..."
    flatpak-builder --disable-rofiles-fuse --repo=repo --default-branch="$FLATPAK_BRANCH" build-dir com.opensslencrypt.OpenSSLEncrypt.json
else
    echo "🧹 Cleaning up build directories (preserving download cache)..."
    rm -rf build-dir repo
    echo "🔨 Building Flatpak package with incremental build..."
    echo "ℹ  Using download cache from .flatpak-builder/ (liboqs, cmake, rust, etc.)"
    flatpak-builder --disable-rofiles-fuse --repo=repo --default-branch="$FLATPAK_BRANCH" build-dir com.opensslencrypt.OpenSSLEncrypt.json
fi

# Update the repository summary (required for remote access)
echo "📋 Updating repository summary..."
flatpak build-update-repo repo

# Only install locally if requested
if [[ "$LOCAL_INSTALL" == "true" ]]; then
    echo ""
    echo "🏠 Setting up local installation for testing..."

    # Use branch-specific remote name
    REMOTE_NAME="openssl-encrypt-$FLATPAK_BRANCH"
    BRANCH_DISPLAY="($FLATPAK_BRANCH branch)"

    # Clean up any existing local installation and remote for this branch
    echo "🧹 Removing existing $FLATPAK_BRANCH branch installation and remote..."
    # First uninstall the specific app branch
    flatpak --user uninstall -y "com.opensslencrypt.OpenSSLEncrypt//$FLATPAK_BRANCH" 2>/dev/null || true
    # Then remove the branch-specific remote
    flatpak --user remote-delete "$REMOTE_NAME" 2>/dev/null || true

    # Add local repository with branch-specific remote name
    echo "📁 Adding local repository for $FLATPAK_BRANCH branch..."
    REPO_PATH="$(pwd)/repo"
    echo "Repository path: $REPO_PATH"
    flatpak --user remote-add --no-gpg-verify "$REMOTE_NAME" "$REPO_PATH"

    # Install the built package with specific branch
    echo "💾 Installing the package locally as $FLATPAK_BRANCH branch..."
    flatpak --user install -y "$REMOTE_NAME" "com.opensslencrypt.OpenSSLEncrypt//$FLATPAK_BRANCH"

    echo "✅ Local installation complete $BRANCH_DISPLAY!"
    echo ""
    echo "🎯 To test the locally installed application:"
    echo "   CLI: flatpak run com.opensslencrypt.OpenSSLEncrypt//$FLATPAK_BRANCH --help"
    echo "   (the desktop GUI is the separate com.opensslencrypt.OpenSSLEncryptGui app)"
    echo ""
    if [[ "$DEV_INSTALL" == "true" ]]; then
        echo "ℹ  This is a development branch - it runs parallel to production"
        echo "   and to dev builds of other versions!"
        echo "   Production (if installed): flatpak run com.opensslencrypt.OpenSSLEncrypt//stable"
        echo "   Development (this build):  flatpak run com.opensslencrypt.OpenSSLEncrypt//$FLATPAK_BRANCH"
        echo "   List all installed versions: flatpak list --app | grep OpenSSLEncrypt"
        echo "   (a legacy 'development' branch install can be removed with:"
        echo "    flatpak --user uninstall com.opensslencrypt.OpenSSLEncrypt//development)"
    fi
    echo ""
    echo "🗑  To uninstall this $FLATPAK_BRANCH version:"
    echo "   flatpak --user uninstall com.opensslencrypt.OpenSSLEncrypt//$FLATPAK_BRANCH"
    echo "   flatpak --user remote-delete $REMOTE_NAME"
else
    echo "✅ Build complete! Repository ready for build-remote.sh"
    echo ""
    echo "📦 Built repository: $(pwd)/repo"
    echo "🚀 To deploy to server: ./build-remote.sh [options]"
    echo "🏠 To test locally (stable):  $0 --local-install"
    echo "🧪 To test locally (dev):     $0 --dev-install"
fi

echo ""
echo "🛠  Build options:"
echo "   Build only:              $0"
echo "   Force clean:             $0 --force (or -f)"
echo "   Stable branch install:   $0 --local-install"
echo "   Versioned stable:        $0 --local-install --version X.Y.Z   (-> X.Y.Z-stable)"
echo "   Custom branch:           $0 --local-install --branch NAME"
echo "   Dev branch install:      $0 --dev-install (recommended for testing)"
