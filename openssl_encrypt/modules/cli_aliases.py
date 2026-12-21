#!/usr/bin/env python3
"""
CLI Syntax Aliases for OpenSSL Encrypt

This module provides simplified CLI aliases that map user-friendly options
to the full set of cryptographic parameters. This enables users to choose
security levels without needing to understand the underlying cryptographic
details while maintaining backward compatibility with existing CLI parameters.

Design Philosophy:
- Aliases map to full parameter sets for consistency
- All aliases produce identical metadata to their full parameter equivalents
- Progressive complexity: simple aliases for beginners, detailed control for experts
- Clear naming that indicates security/performance trade-offs
"""

import argparse
from typing import Any, Dict, List, Optional, Tuple


class CLIAliasConfig:
    """Configuration class for CLI aliases with security levels and performance characteristics."""

    # Security level aliases - progressive security/performance trade-offs
    SECURITY_ALIASES = {
        "fast": {
            "description": "Fast encryption with adequate security for everyday use",
            "template": "quick",
            "algorithm": "aes-gcm",
            "security_level": "moderate",
            "performance": "high",
        },
        "secure": {
            "description": "Balanced security and performance for important files",
            "template": "standard",
            "algorithm": "aes-gcm",
            "security_level": "good",
            "performance": "moderate",
        },
        "max-security": {
            "description": "Maximum security for highly sensitive data",
            "template": "paranoid",
            "algorithm": "xchacha20-poly1305",
            "security_level": "very_high",
            "performance": "low",
        },
    }

    # Algorithm family aliases - easier algorithm selection
    ALGORITHM_ALIASES = {
        "aes": "aes-gcm",
        "chacha": "chacha20-poly1305",
        "xchacha": "xchacha20-poly1305",
        "fernet": "fernet",
    }

    # Post-quantum aliases - simplified PQC selection
    PQC_ALIASES = {
        "pq-standard": "ml-kem-768-hybrid",
        "pq-high": "ml-kem-1024-hybrid",
        "pq-alternative": "hqc-192-hybrid",
    }

    # Use case aliases - context-aware configurations
    USE_CASE_ALIASES = {
        "personal": {
            "description": "Personal files and documents",
            "template": "standard",
            "algorithm": "aes-gcm",
        },
        "business": {
            "description": "Business documents and sensitive data",
            "template": "standard",
            "algorithm": "xchacha20-poly1305",
        },
        "archival": {
            "description": "Long-term storage with future-proofing",
            "template": "paranoid",
            "algorithm": "xchacha20-poly1305",
            "pqc": "ml-kem-1024-hybrid",
        },
        "compliance": {
            "description": "Regulatory compliance requirements",
            "template": "paranoid",
            "algorithm": "aes-gcm",
            "require_keystore": True,
        },
    }


class CLIAliasProcessor:
    """Processes CLI aliases and converts them to full parameter sets."""

    def __init__(self):
        self.config = CLIAliasConfig()

    def add_alias_arguments(self, parser: argparse.ArgumentParser) -> None:
        """Add alias arguments to the argument parser."""

        # Security level aliases group
        security_group = parser.add_argument_group(
            "Security Level Aliases (simplified security selection)"
        )

        security_alias_group = security_group.add_mutually_exclusive_group()

        # Add security level aliases
        for alias, config in self.config.SECURITY_ALIASES.items():
            security_alias_group.add_argument(
                f"--{alias}",
                action="store_true",
                help=f"{config['description']} (security: {config['security_level']}, "
                f"performance: {config['performance']}; algorithm: {config.get('algorithm')}, "
                f"template: {config.get('template')})",
            )

        # Algorithm family aliases group
        algorithm_group = parser.add_argument_group(
            "Algorithm Aliases (simplified algorithm selection)"
        )

        algorithm_group.add_argument(
            "--crypto-family",
            choices=list(self.config.ALGORITHM_ALIASES.keys()),
            help="Choose encryption algorithm family: "
            + ", ".join(
                [f"{alias}={full}" for alias, full in self.config.ALGORITHM_ALIASES.items()]
            )
            + ". Selects the algorithm like --algorithm does (an --algorithm you give "
            "wins); 'fernet' needs an explicit key-derivation option.",
        )

        # Post-quantum aliases
        pqc_group = parser.add_argument_group(
            "Post-Quantum Aliases (simplified post-quantum selection)"
        )

        pqc_group.add_argument(
            "--quantum-safe",
            choices=list(self.config.PQC_ALIASES.keys()),
            help="Enable post-quantum encryption: "
            + ", ".join([f"{alias}={full}" for alias, full in self.config.PQC_ALIASES.items()])
            + ". Selects that hybrid as the algorithm; it needs a place for the private "
            "key (--pqc-store-key, --pqc-keyfile with --pqc-gen-key, or --keystore) and "
            "is refused without one. The hqc family is read-only: pq-alternative is "
            "refused for new files.",
        )

        # Use case aliases group
        usecase_group = parser.add_argument_group("Use Case Aliases (context-aware configurations)")

        usecase_alias_group = usecase_group.add_mutually_exclusive_group()

        for alias, config in self.config.USE_CASE_ALIASES.items():
            usecase_alias_group.add_argument(
                f"--for-{alias}",
                action="store_true",
                help=config["description"]
                + " (algorithm: "
                + (
                    f"{config['pqc']} with {config.get('algorithm')} as data cipher - needs "
                    "a place for the private key"
                    if "pqc" in config
                    else str(config.get("algorithm"))
                )
                + f", template: {config.get('template')}"
                + (", requires --keystore" if config.get("require_keystore") else "")
                + ")",
            )

    def process_aliases(self, args: argparse.Namespace) -> Dict[str, Any]:
        """
        Process alias arguments and return equivalent full parameters.

        Args:
            args: Parsed command line arguments

        Returns:
            Dictionary of parameter overrides to apply
        """
        overrides = {}

        # Process security level aliases
        for alias in self.config.SECURITY_ALIASES:
            if getattr(args, alias.replace("-", "_"), False):
                config = self.config.SECURITY_ALIASES[alias]
                if "template" in config:
                    overrides["template"] = config["template"]
                if "algorithm" in config:
                    overrides["algorithm"] = config["algorithm"]
                if "pqc" in config:
                    overrides["pqc_algorithm"] = config["pqc"]
                break

        # Process algorithm family aliases
        if hasattr(args, "crypto_family") and args.crypto_family:
            overrides["algorithm"] = self.config.ALGORITHM_ALIASES[args.crypto_family]

        # Process post-quantum aliases
        if hasattr(args, "quantum_safe") and args.quantum_safe:
            overrides["pqc_algorithm"] = self.config.PQC_ALIASES[args.quantum_safe]

        # Process use case aliases
        for alias in self.config.USE_CASE_ALIASES:
            attr_name = f"for_{alias}"
            if getattr(args, attr_name, False):
                config = self.config.USE_CASE_ALIASES[alias]
                if "template" in config:
                    overrides["template"] = config["template"]
                if "algorithm" in config:
                    overrides["algorithm"] = config["algorithm"]
                if "pqc" in config:
                    overrides["pqc_algorithm"] = config["pqc"]
                if "require_keystore" in config:
                    overrides["require_keystore"] = config["require_keystore"]
                break

        return overrides

    def get_alias_help_text(self) -> str:
        """Generate comprehensive help text for all aliases."""

        help_lines = [
            "CLI ALIASES - Simplified Security Configuration",
            "=" * 50,
            "",
            "SECURITY LEVEL ALIASES:",
            "These provide balanced security/performance configurations:",
            "",
        ]

        for alias, config in self.config.SECURITY_ALIASES.items():
            help_lines.append(f"  --{alias:<15} {config['description']}")
            help_lines.append(
                f"  {' ' * 15} Security: {config['security_level']}, Performance: {config['performance']}"
            )
            help_lines.append("")

        help_lines.extend(["ALGORITHM FAMILY ALIASES:", "Simplified algorithm selection:", ""])

        for alias, full in self.config.ALGORITHM_ALIASES.items():
            help_lines.append(f"  --crypto-family {alias:<10} → {full}")

        help_lines.extend(["", "POST-QUANTUM ALIASES:", "Future-proof encryption options:", ""])

        for alias, full in self.config.PQC_ALIASES.items():
            help_lines.append(f"  --quantum-safe {alias:<12} → {full}")

        help_lines.extend(
            [
                "",
                "USE CASE ALIASES:",
                "Context-aware configurations for different scenarios:",
                "",
            ]
        )

        for alias, config in self.config.USE_CASE_ALIASES.items():
            help_lines.append(f"  --for-{alias:<12} {config['description']}")

        help_lines.extend(
            [
                "",
                "EXAMPLES:",
                "  crypt_cli encrypt --input file.txt --fast",
                "  crypt_cli encrypt --input file.txt --secure --crypto-family xchacha",
                "  crypt_cli encrypt --input file.txt --for-archival --quantum-safe pq-high",
                "  crypt_cli encrypt --input file.txt --max-security --for-compliance",
                "",
            ]
        )

        return "\n".join(help_lines)

    def validate_alias_combinations(
        self, args: argparse.Namespace, writing: bool = True
    ) -> List[str]:
        """
        Validate that alias combinations make sense and don't conflict.

        Args:
            args: Parsed command line arguments
            writing: Whether the run writes a file with these settings
                (``encrypt``). Only then the checks of gitlab#411 for sources
                that select different things apply; for every other action
                the result is what it was before.

        Returns:
            List of validation error messages (empty if valid)
        """
        errors = []

        # Check for conflicting security levels
        active_security_aliases = [
            alias
            for alias in self.config.SECURITY_ALIASES
            if getattr(args, alias.replace("-", "_"), False)
        ]

        if len(active_security_aliases) > 1:
            errors.append(f"Conflicting security aliases: {', '.join(active_security_aliases)}")

        # Check for conflicting use cases
        active_usecase_aliases = [
            alias for alias in self.config.USE_CASE_ALIASES if getattr(args, f"for_{alias}", False)
        ]

        if len(active_usecase_aliases) > 1:
            errors.append(f"Conflicting use case aliases: {', '.join(active_usecase_aliases)}")

        # gitlab#411: two aliases (or an alias and --algorithm) that select
        # different things. The overrides used to be applied one after the
        # other, the last one silently winning: --crypto-family chacha
        # --for-personal wrote aes-gcm, --max-security --for-personal the
        # weaker template, --quantum-safe pq-high --algorithm aes-gcm no
        # post-quantum part at all.
        chosen: Dict[str, Dict[str, str]] = {"algorithm": {}, "pqc_algorithm": {}, "template": {}}
        # the template options themselves are sources too: --max-security
        # --quick wrote the quick key derivation under a help text that
        # promises the paranoid one
        for flag in ("quick", "standard", "paranoid"):
            if getattr(args, flag, False) is True:
                chosen["template"][f"--{flag}"] = flag
        if isinstance(getattr(args, "template", None), str) and args.template:
            chosen["template"][f"--template {args.template}"] = args.template
        if active_security_aliases:
            # A security level brings a template and only a DEFAULT algorithm:
            # --crypto-family (the symmetric cipher), --quantum-safe (the KEM)
            # or a use case may replace that default without a conflict. Its
            # template is specific.
            config = self.config.SECURITY_ALIASES[active_security_aliases[0]]
            name = f"--{active_security_aliases[0]}"
            if "template" in config:
                chosen["template"][name] = config["template"]
        if getattr(args, "crypto_family", None):
            chosen["algorithm"][f"--crypto-family {args.crypto_family}"] = (
                self.config.ALGORITHM_ALIASES[args.crypto_family]
            )
        if getattr(args, "quantum_safe", None):
            chosen["pqc_algorithm"][f"--quantum-safe {args.quantum_safe}"] = (
                self.config.PQC_ALIASES[args.quantum_safe]
            )
        if active_usecase_aliases:
            config = self.config.USE_CASE_ALIASES[active_usecase_aliases[0]]
            name = f"--for-{active_usecase_aliases[0]}"
            for key, source in (("algorithm", "algorithm"), ("template", "template")):
                if source in config:
                    chosen[key][name] = config[source]
            if "pqc" in config:
                chosen["pqc_algorithm"][name] = config["pqc"]
        labels = {
            "algorithm": "algorithms",
            "pqc_algorithm": "post-quantum algorithms",
            "template": "templates",
        }
        if not writing:
            chosen = {key: {} for key in chosen}
        for key, sources in chosen.items():
            if len(set(sources.values())) > 1:
                if key == "template" and all(
                    flag.startswith(("--quick", "--standard", "--paranoid", "--template"))
                    for flag in sources
                ):
                    continue  # no alias involved: the template options decide as before
                detail = ", ".join(f"{flag} ({value})" for flag, value in sources.items())
                errors.append(
                    f"Aliases select different {labels[key]}: {detail}. Give one of them."
                )
        if writing and getattr(args, "algorithm_explicit", False) and chosen["pqc_algorithm"]:
            typed = getattr(args, "algorithm", None)
            for flag, value in chosen["pqc_algorithm"].items():
                if typed != value:
                    errors.append(
                        f"{flag} selects {value}, but --algorithm names something else: "
                        "the file would have no such post-quantum part. Give one of them."
                    )

        # Validate post-quantum + algorithm combinations
        if (
            hasattr(args, "quantum_safe")
            and args.quantum_safe
            and hasattr(args, "crypto_family")
            and args.crypto_family == "fernet"
        ):
            errors.append("Post-quantum encryption is not compatible with Fernet algorithm")

        return errors


def create_alias_processor() -> CLIAliasProcessor:
    """Factory function to create a CLI alias processor."""
    return CLIAliasProcessor()


def apply_alias_overrides(
    args: argparse.Namespace, overrides: Dict[str, Any], writing: bool = True
) -> argparse.Namespace:
    """
    Apply alias overrides to parsed arguments.

    Args:
        args: Original parsed arguments
        overrides: Dictionary of parameter overrides

    Returns:
        Modified argument namespace with overrides applied
    """
    # Create a copy of args to avoid modifying the original
    modified_args = argparse.Namespace(**vars(args))

    if not writing:
        # not an encryption: exactly what this function did before gitlab#411
        for key, value in overrides.items():
            if not hasattr(modified_args, key) or getattr(modified_args, key) is None:
                setattr(modified_args, key, value)
        return modified_args

    # gitlab#411: the algorithm an alias stands for. "pqc_algorithm" was set
    # on the namespace and read by nothing, and "algorithm" was only applied
    # when the attribute was None - it never is (the parser default is
    # "fernet") - so no alias ever selected its algorithm: --quantum-safe
    # pq-high wrote a file without any post-quantum part. An alias now selects
    # the algorithm like --algorithm does (so a profile's cascade does not
    # replace it); an --algorithm the user typed still wins.
    wanted = overrides.get("pqc_algorithm") or overrides.get("algorithm")
    # "given by the user": the parser's record, or - for a namespace built by
    # a caller, which has none - any value other than the parser default (the
    # rule main_with_args applies as well)
    typed = getattr(modified_args, "algorithm_explicit", None)
    if typed is None:
        typed = getattr(modified_args, "algorithm", None) not in (None, "", "fernet")
    if (
        wanted
        and typed
        and overrides.get("pqc_algorithm")
        and overrides.get("algorithm")
        and getattr(modified_args, "algorithm", None) == overrides["pqc_algorithm"]
        and not getattr(modified_args, "encryption_data_explicit", False)
    ):
        # the user typed the very hybrid the alias stands for: the alias still
        # brings its data cipher
        try:
            from .pqc import PQC_CLI_DATA_CIPHERS

            if overrides["algorithm"] in PQC_CLI_DATA_CIPHERS:
                modified_args.encryption_data = overrides["algorithm"]
        except ImportError:
            pass
    if wanted and not typed:
        if (
            overrides.get("pqc_algorithm")
            and overrides.get("algorithm")
            and not getattr(modified_args, "encryption_data_explicit", False)
        ):
            # the symmetric part of the alias becomes the hybrid's data cipher
            try:
                from .pqc import PQC_CLI_DATA_CIPHERS

                if overrides["algorithm"] in PQC_CLI_DATA_CIPHERS:
                    modified_args.encryption_data = overrides["algorithm"]
            except ImportError:
                pass
        modified_args.algorithm = wanted
        modified_args.algorithm_explicit = True
        modified_args.algorithm_from_alias = True

    # Apply the other overrides, but only if the original argument wasn't explicitly set
    for key, value in overrides.items():
        if key in ("algorithm", "pqc_algorithm"):
            continue
        # Don't override explicit user settings
        if not hasattr(modified_args, key) or getattr(modified_args, key) is None:
            setattr(modified_args, key, value)

    return modified_args


# Convenience functions for integration
def add_cli_aliases(parser: argparse.ArgumentParser) -> CLIAliasProcessor:
    """Add CLI alias support to an argument parser."""
    processor = create_alias_processor()
    processor.add_alias_arguments(parser)
    return processor


def process_cli_aliases(
    args: argparse.Namespace, processor: CLIAliasProcessor
) -> Tuple[argparse.Namespace, List[str]]:
    """Process CLI aliases and return modified args plus any validation errors.

    The aliases describe how a file is WRITTEN. For ``encrypt`` they select
    their algorithm and template, and combinations that contradict each other
    are refused (gitlab#411); ``rekey`` likewise. For every other action (decrypt, info, ...)
    they are what they were before that: only the two original combination
    checks run, and an alias fills attributes that are missing or None - it
    never selects an algorithm and never refuses a file from being read.
    """
    # rekey writes a file as well: there an alias used to apply its template
    # and drop its algorithm (--for-business rekeyed to aes-gcm-siv,
    # --quantum-safe to a file without any post-quantum part)
    writing = getattr(args, "action", None) in ("encrypt", "rekey")
    errors = processor.validate_alias_combinations(args, writing=writing)
    if errors:
        return args, errors

    overrides = processor.process_aliases(args)
    modified_args = apply_alias_overrides(args, overrides, writing=writing)
    return modified_args, []
