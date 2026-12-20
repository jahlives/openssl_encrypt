#!/usr/bin/env python3
"""
OpenSSL Encrypt Plugin System

This module provides a secure, capability-based plugin architecture for
extending OpenSSL Encrypt functionality without compromising security.

Key Security Features:
- Plugins are not handed passwords, keys or plaintext by the plugin interfaces
- Signature gate: by default only plugins signed by an enrolled key are loaded
- Capability model; for pre-/post-processor plugins the capabilities are
  enforced on the worker process by the kernel on Linux (Landlock and a
  seccomp filter, ``os_sandbox``)
- Resource limits for the worker process
- Configuration isolation and validation

What this is NOT (gitlab#303): a sandbox for untrusted code. Plugin code
that is loaded runs as the user. Every plugin type other than pre- and
post-processors, every plugin's ``initialize()`` and a plugin's
module-level code at load time execute inside the host process; the in-interpreter guards (patched ``open``, import
guard, AST scan) can be bypassed by plugin code and only stop accidents.
Whether a plugin is trusted is decided by the signature gate.

Plugin Types:
- PreProcessorPlugin: Process files before encryption
- PostProcessorPlugin: Process encrypted files after encryption
- MetadataHandlerPlugin: Work with non-sensitive metadata
- FormatConverterPlugin: Handle format conversions
- AnalyzerPlugin: Analyze encrypted files without decrypting
- UtilityPlugin: Provide helper functions
- HSMPlugin: Hardware Security Module integration for hardware-bound key derivation

Example Usage:
    # Initialize plugin system
    from openssl_encrypt.modules.plugin_system import PluginManager, PluginConfigManager

    config_manager = PluginConfigManager()
    plugin_manager = PluginManager(config_manager)

    # Add plugin directory and discover plugins
    plugin_manager.add_plugin_directory("./plugins")
    plugin_files = plugin_manager.discover_plugins()

    # Load plugins
    for plugin_file in plugin_files:
        result = plugin_manager.load_plugin(plugin_file)
        if result.success:
            eprint(f"Loaded plugin: {result.data['plugin_id']}")

    # Execute plugin
    from openssl_encrypt.modules.plugin_system import PluginSecurityContext, PluginCapability

    context = PluginSecurityContext("example_plugin", {PluginCapability.READ_FILES})
    context.file_paths = ["/path/to/file.txt"]

    result = plugin_manager.execute_plugin("example_plugin", context)
    if result.success:
        eprint("Plugin executed successfully")

Security Architecture:
    The trust boundary is the signature gate (which code is loaded at all);
    the rest limits what a loaded plugin does by accident or is handed:

    1. Sensitive Data Isolation:
       - The plugin interfaces do not pass passwords, encryption keys or
         plaintext to plugins (code running in the host process could
         still reach them - see "What this is NOT" above)
       - Plugin operations work with encrypted files or safe metadata

    2. Capability-based Security:
       - Plugins must declare required capabilities
       - Capabilities are validated before execution
       - For pre-/post-processor plugins (run in a worker process) the
         file, network and process capabilities the plugin declared are
         enforced by the kernel on Linux (``os_sandbox``); elsewhere by
         in-interpreter guards only

    3. Resource limits (worker process):
       - Memory and execution time limits

    4. Configuration Security:
       - Plugin configs isolated from system config
       - Input validation and sanitization
       - No sensitive data in plugin configurations
"""

__version__ = "1.3.0"
__author__ = "OpenSSL Encrypt Team"

# Standard library imports
import logging

# Core plugin system components
from .plugin_base import (
    AnalyzerPlugin,
    BasePlugin,
    FormatConverterPlugin,
    HSMPlugin,
    MetadataHandlerPlugin,
    PluginCapability,
    PluginResult,
    PluginSecurityContext,
    PluginType,
    PostProcessorPlugin,
    PreProcessorPlugin,
    UtilityPlugin,
)
from .plugin_config import (
    ConfigValidationError,
    PluginConfigManager,
    PluginConfigSchema,
    create_boolean_field,
    create_choice_field,
    create_integer_field,
    create_string_field,
)
from .plugin_manager import PluginManager, PluginRegistration
from .plugin_sandbox import (
    PluginSandbox,
    ResourceMonitor,
    SandboxViolationError,
)

# Plugin system availability and status
PLUGIN_SYSTEM_AVAILABLE = True

# Export all public classes and functions
__all__ = [
    # Core base classes
    "BasePlugin",
    "PreProcessorPlugin",
    "PostProcessorPlugin",
    "MetadataHandlerPlugin",
    "FormatConverterPlugin",
    "AnalyzerPlugin",
    "UtilityPlugin",
    "HSMPlugin",
    # Enums and data structures
    "PluginCapability",
    "PluginType",
    "PluginResult",
    "PluginSecurityContext",
    "PluginRegistration",
    # Management components
    "PluginManager",
    "PluginConfigManager",
    "PluginConfigSchema",
    # Security components
    "PluginSandbox",
    "ResourceMonitor",
    # Exceptions
    "SandboxViolationError",
    "ConfigValidationError",
    # Configuration helpers
    "create_string_field",
    "create_integer_field",
    "create_boolean_field",
    "create_choice_field",
    # Status flags
    "PLUGIN_SYSTEM_AVAILABLE",
]

# Plugin system metadata and configuration
PLUGIN_SYSTEM_METADATA = {
    "version": __version__,
    "supported_capabilities": [cap.value for cap in PluginCapability],
    "supported_plugin_types": [pt.value for pt in PluginType],
    "security_features": [
        "capability_based_security",
        "resource_sandboxing",
        "configuration_isolation",
        "audit_logging",
        "zero_trust_architecture",
    ],
    "max_execution_time_default": 30.0,  # seconds
    "max_memory_default": 100,  # MB
    "supported_config_types": ["str", "int", "float", "bool", "list", "dict"],
}

# Default plugin directories (relative to OpenSSL Encrypt installation)
DEFAULT_PLUGIN_DIRECTORIES = [
    "plugins",  # Main plugins directory
    "plugins/hsm",  # HSM (Hardware Security Module) plugins
    "plugins/steganography",  # Steganography plugin
    "plugins/official",  # Official plugins
    "plugins/community",  # Community plugins
    "plugins/user",  # User-specific plugins
]

# Security configuration
SECURITY_DEFAULTS = {
    "allowed_capabilities": set(PluginCapability),
    "max_plugins": 100,  # Maximum number of loaded plugins
    "audit_log_max_entries": 1000,
    "config_file_max_size": 1024 * 10,  # 10KB
    "plugin_file_max_size": 1024 * 1024,  # 1MB
}


def _resolve_signature_policy(explicit=None):
    """Resolve the plugin signature policy (#66; gitlab#130).

    Precedence: explicit argument > OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY
    env var > ENFORCE (default). ENFORCE is the default so an unsigned/
    unverifiable non-built-in plugin is refused rather than exec'd in the host
    process behind the bypassable AST denylist (gitlab#130); built-in bundled
    plugins keep their trust shortcut and are unaffected. Users who load
    unsigned third-party plugins can opt into 'warn' (or 'off') explicitly. An
    unrecognized env value fails closed to ENFORCE with a warning rather than
    silently weakening the policy.
    """
    import os

    from .plugin_signature import PluginSignaturePolicy

    if explicit is not None:
        return explicit
    raw = os.environ.get("OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY")
    if not raw:
        return PluginSignaturePolicy.ENFORCE
    try:
        return PluginSignaturePolicy(raw.strip().lower())
    except ValueError:
        import logging

        logging.getLogger(__name__).warning(
            "Ignoring invalid OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY=%r "
            "(expected off/warn/enforce); using enforce",
            raw,
        )
        return PluginSignaturePolicy.ENFORCE


def create_default_plugin_manager(
    config_dir: str = None,
    signature_policy=None,
    trusted_keys_dir: str = None,
    include_project_anchor: bool = True,
) -> PluginManager:
    """
    Create plugin manager with default configuration.

    Args:
        config_dir: Optional custom configuration directory
        signature_policy: Plugin signature policy (off/warn/enforce). If None,
            resolved from OPENSSL_ENCRYPT_PLUGIN_SIGNATURE_POLICY, else ENFORCE
            (gitlab#130 — unsigned non-built-in plugins are refused by default).
        trusted_keys_dir: Optional trust-anchor store override.
        include_project_anchor: Trust the bundled project source-integrity key
            as a default plugin-signing anchor (D2; default True).

    Returns:
        Configured PluginManager instance
    """
    config_manager = PluginConfigManager(config_dir)
    plugin_manager = PluginManager(
        config_manager,
        signature_policy=_resolve_signature_policy(signature_policy),
        trusted_keys_dir=trusted_keys_dir,
        include_project_anchor=include_project_anchor,
    )

    # Add default plugin directories (if they exist)
    import os

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))

    # Built-in plugins are automatically trusted (no AST security scan needed).
    # They ship with the package and are code-reviewed as part of the codebase.
    builtin_plugins_dir = os.path.join(base_dir, "plugins")
    if os.path.isdir(builtin_plugins_dir):
        plugin_manager.builtin_plugin_root = os.path.abspath(builtin_plugins_dir)

    for plugin_dir in DEFAULT_PLUGIN_DIRECTORIES:
        full_path = os.path.join(base_dir, plugin_dir)
        if os.path.exists(full_path):
            plugin_manager.add_plugin_directory(full_path)

    return plugin_manager


def is_plugin_system_available() -> bool:
    """
    Check if plugin system is available and functional.

    Returns:
        True if plugin system is available
    """
    return PLUGIN_SYSTEM_AVAILABLE


def get_plugin_system_info() -> dict:
    """
    Get information about plugin system capabilities.

    Returns:
        Dictionary with plugin system information
    """
    return PLUGIN_SYSTEM_METADATA.copy()


def validate_plugin_compatibility(plugin_file: str) -> dict:
    """
    Validate plugin file for basic compatibility.

    Args:
        plugin_file: Path to plugin file

    Returns:
        Dictionary with validation results
    """
    import ast
    import os

    result = {
        "compatible": False,
        "issues": [],
        "plugin_class_found": False,
        "required_methods": [],
        "capabilities": [],
    }

    if not os.path.exists(plugin_file):
        result["issues"].append("Plugin file does not exist")
        return result

    if os.path.getsize(plugin_file) > SECURITY_DEFAULTS["plugin_file_max_size"]:
        result["issues"].append("Plugin file too large")
        return result

    try:
        # Parse plugin file
        with open(plugin_file, "r", encoding="utf-8") as f:
            content = f.read()

        # Check for basic structure
        tree = ast.parse(content)

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                # Check if class inherits from BasePlugin
                for base in node.bases:
                    if isinstance(base, ast.Name) and base.id in [
                        "BasePlugin",
                        "PreProcessorPlugin",
                        "PostProcessorPlugin",
                        "MetadataHandlerPlugin",
                        "FormatConverterPlugin",
                        "AnalyzerPlugin",
                        "UtilityPlugin",
                        "HSMPlugin",
                    ]:
                        result["plugin_class_found"] = True
                        break

        if result["plugin_class_found"]:
            result["compatible"] = True
        else:
            result["issues"].append("No BasePlugin subclass found")

    except Exception as e:
        result["issues"].append(f"Error parsing plugin file: {str(e)}")

    return result


# Initialize logging for plugin system
logging.getLogger(__name__).addHandler(logging.NullHandler())
