#!/usr/bin/env python3
"""
Secure JSON Validation Module - MED-8 Security Fix

This module provides comprehensive JSON schema validation to prevent
malformed JSON injection attacks and enforce secure data structure limits.

Security Features:
- JSON schema validation with strict type checking
- Size limits to prevent DoS attacks
- Depth limits to prevent stack overflow
- Content sanitization and validation
- Support for multiple metadata format versions (3, 4, 5)
"""

import json
import logging
import os
import sys
from typing import Any, Dict, Optional, Union

from .crypt_utils import eprint

_logger = logging.getLogger(__name__)

try:
    import jsonschema
    from jsonschema import Draft202012Validator, ValidationError, validate

    JSONSCHEMA_AVAILABLE = True
except ImportError:
    JSONSCHEMA_AVAILABLE = False
    _logger.warning("jsonschema library not available. Schema validation will raise errors.")


class JSONSecurityError(Exception):
    """Raised when JSON content violates security constraints."""

    pass


class JSONValidationError(Exception):
    """Raised when JSON content fails schema validation."""

    pass


class SecureJSONValidator:
    """
    Secure JSON validator with comprehensive security constraints.

    This validator prevents common JSON-based attacks including:
    - DoS through excessive memory usage
    - Stack overflow through deep nesting
    - Schema violations and type confusion
    - Injection through malformed structures
    """

    # Security limits to prevent DoS attacks
    MAX_JSON_SIZE = 1024 * 1024  # 1MB maximum JSON size
    MAX_NESTING_DEPTH = 20  # Maximum nesting depth
    MAX_STRING_LENGTH = 65536  # Maximum string length (64KB for PQC keys)
    MAX_ARRAY_LENGTH = 1000  # Maximum array length
    MAX_OBJECT_PROPERTIES = 1000  # Maximum object properties
    MAX_TOTAL_NODES = 200000  # gitlab#372: bound the whole walk, not only depth/width

    def __init__(self):
        """Initialize the JSON validator with schema loading."""
        self.schemas = {}
        self._load_schemas()

    def _load_schemas(self):
        """Load all JSON schemas from the schemas directory."""
        try:
            # Get the directory containing this module
            current_dir = os.path.dirname(os.path.abspath(__file__))
            schemas_dir = os.path.join(os.path.dirname(current_dir), "schemas")
            # gitlab#372 review: the schema carries the template bounds; a
            # group/other-writable schema dir would let a local user replace it
            try:
                from .file_permissions import harden_directory_permissions

                harden_directory_permissions(schemas_dir)
            except Exception:  # pragma: no cover - best effort, same as the template dir
                pass

            # Schema file mappings
            schema_files = {
                "config_template": "config_template_schema.json",
                "keystore": "keystore_schema.json",
            }

            # M11: dynamically register every metadata_v{N}_schema.json present
            # on disk so a newly added schema version is picked up automatically.
            # Previously this was a hand-maintained list that had drifted - the
            # v9 and v12 schema files existed but were never registered, which
            # silently disabled their schema validation.
            import glob
            import re

            for schema_path in glob.glob(os.path.join(schemas_dir, "metadata_v*_schema.json")):
                match = re.match(r"metadata_v(\d+)_schema\.json$", os.path.basename(schema_path))
                if match:
                    schema_files[f"metadata_v{match.group(1)}"] = os.path.basename(schema_path)

            for schema_name, filename in schema_files.items():
                schema_path = os.path.join(schemas_dir, filename)
                if os.path.exists(schema_path):
                    try:
                        with open(schema_path, "r", encoding="utf-8") as f:
                            schema_content = f.read()
                            # Validate schema size
                            if len(schema_content) > self.MAX_JSON_SIZE:
                                eprint(f"Warning: Schema file {filename} is too large, skipping")
                                continue

                            schema_data = json.loads(schema_content)
                            self.schemas[schema_name] = schema_data
                    except (json.JSONDecodeError, OSError) as e:
                        eprint(f"Warning: Could not load schema {filename}: {e}")
                else:
                    eprint(f"Warning: Schema file {schema_path} not found")

        except Exception as e:
            eprint(f"Warning: Error loading schemas: {e}")

    def validate_json_security(self, json_string: str) -> None:
        """
        Validate JSON string against security constraints.

        Args:
            json_string (str): JSON string to validate

        Raises:
            JSONSecurityError: If JSON violates security constraints
        """
        # Size limit check
        if len(json_string) > self.MAX_JSON_SIZE:
            raise JSONSecurityError(
                f"JSON size ({len(json_string)} bytes) exceeds maximum allowed size "
                f"({self.MAX_JSON_SIZE} bytes)"
            )

        # Basic syntax check
        if not json_string.strip():
            raise JSONSecurityError("Empty JSON string")

        # Character validation - prevent control characters that could cause issues
        for i, char in enumerate(json_string):
            if ord(char) < 32 and char not in ["\t", "\n", "\r"]:
                raise JSONSecurityError(
                    f"Invalid control character found at position {i}: {repr(char)}"
                )

        # Depth limit check on the raw document (#94): must run BEFORE
        # json.loads, which parses recursively and could exhaust the
        # interpreter stack on a hostile deeply-nested document long before
        # the post-parse structure check runs.
        self._check_nesting_depth(json_string)

    def _check_nesting_depth(self, json_string: str) -> None:
        """
        Enforce MAX_NESTING_DEPTH on a raw JSON document without parsing it.

        Performs a single linear scan tracking bracket depth; brackets inside
        string literals (including after escaped quotes) are ignored. Fails
        closed as soon as the limit is exceeded, so the recursive parser
        never sees the hostile document.

        Args:
            json_string (str): Raw JSON document

        Raises:
            JSONSecurityError: If the bracket nesting exceeds MAX_NESTING_DEPTH
        """
        depth = 0
        in_string = False
        escaped = False
        for char in json_string:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
                if depth > self.MAX_NESTING_DEPTH:
                    raise JSONSecurityError(
                        f"JSON nesting depth ({depth}) exceeds maximum allowed "
                        f"depth ({self.MAX_NESTING_DEPTH})"
                    )
            elif char in "}]" and depth > 0:
                depth -= 1

    def validate_json_structure(
        self, data: Any, path: str = "root", depth: int = 0, _budget: Optional[list] = None
    ) -> None:
        """
        Recursively validate JSON structure against security limits.

        Args:
            data: JSON data to validate
            path: Current path in the structure (for error messages)
            depth: Current nesting depth
            _budget: Internal node counter shared by the recursion; a parsed
                object that is a DAG (YAML aliases) is walked as a tree, so the
                total number of visits is bounded too (gitlab#372 review).

        Raises:
            JSONSecurityError: If structure violates security constraints
        """
        if _budget is None:
            _budget = [0]
        _budget[0] += 1
        if _budget[0] > self.MAX_TOTAL_NODES:
            raise JSONSecurityError(
                f"JSON structure exceeds the maximum of {self.MAX_TOTAL_NODES} nodes"
            )
        # Depth limit check
        if depth > self.MAX_NESTING_DEPTH:
            raise JSONSecurityError(
                f"JSON nesting depth ({depth}) exceeds maximum allowed depth "
                f"({self.MAX_NESTING_DEPTH}) at {path}"
            )

        if isinstance(data, dict):
            # Object property limit check
            if len(data) > self.MAX_OBJECT_PROPERTIES:
                raise JSONSecurityError(
                    f"Object at {path} has {len(data)} properties, exceeding maximum "
                    f"allowed ({self.MAX_OBJECT_PROPERTIES})"
                )

            # Validate keys and recursively validate values
            for key, value in data.items():
                # Key validation
                if not isinstance(key, str):
                    raise JSONSecurityError(f"Non-string key found at {path}: {type(key)}")

                if len(key) > 256:
                    raise JSONSecurityError(f"Key too long at {path}: {len(key)} characters")

                # Recursively validate value
                self.validate_json_structure(value, f"{path}.{key}", depth + 1, _budget)

        elif isinstance(data, list):
            # Array length limit check
            if len(data) > self.MAX_ARRAY_LENGTH:
                raise JSONSecurityError(
                    f"Array at {path} has {len(data)} items, exceeding maximum "
                    f"allowed ({self.MAX_ARRAY_LENGTH})"
                )

            # Recursively validate array items
            for i, item in enumerate(data):
                self.validate_json_structure(item, f"{path}[{i}]", depth + 1, _budget)

        elif isinstance(data, str):
            # String length limit check
            if len(data) > self.MAX_STRING_LENGTH:
                raise JSONSecurityError(
                    f"String at {path} is {len(data)} characters long, exceeding maximum "
                    f"allowed ({self.MAX_STRING_LENGTH})"
                )

    def parse_and_validate_json(self, json_string: str) -> Dict[str, Any]:
        """
        Securely parse and validate JSON string.

        Args:
            json_string (str): JSON string to parse

        Returns:
            Dict[str, Any]: Parsed JSON data

        Raises:
            JSONSecurityError: If JSON violates security constraints
            JSONValidationError: If JSON is malformed
        """
        # Security validation first
        self.validate_json_security(json_string)

        try:
            # Parse JSON
            data = json.loads(json_string)
        except json.JSONDecodeError as e:
            raise JSONValidationError(f"Invalid JSON syntax: {e}")
        except RecursionError:
            # Defense in depth (#94): the pre-parse depth scan should make
            # this unreachable, but never let a parser stack blowout escape
            # as a bare RecursionError.
            raise JSONSecurityError(
                f"JSON nesting exceeds maximum allowed depth ({self.MAX_NESTING_DEPTH})"
            )

        # Validate structure constraints
        try:
            self.validate_json_structure(data)
        except RecursionError:
            raise JSONSecurityError(
                f"JSON nesting exceeds maximum allowed depth ({self.MAX_NESTING_DEPTH})"
            )

        return data

    def validate_against_schema(self, data: Dict[str, Any], schema_name: str) -> None:
        """
        Validate JSON data against a specific schema.

        Args:
            data (Dict[str, Any]): JSON data to validate
            schema_name (str): Name of schema to validate against

        Raises:
            JSONValidationError: If data doesn't match schema
        """
        if not JSONSCHEMA_AVAILABLE:
            raise JSONValidationError(
                f"Schema validation unavailable: jsonschema library not installed. "
                f"Cannot validate against schema '{schema_name}'"
            )

        if schema_name not in self.schemas:
            raise JSONValidationError(f"Schema '{schema_name}' not found")

        schema = self.schemas[schema_name]

        try:
            validate(instance=data, schema=schema, cls=Draft202012Validator)
        except ValidationError as e:
            # Create user-friendly error message
            error_path = ".".join(str(x) for x in e.path) if e.path else "root"
            raise JSONValidationError(f"Schema validation failed at {error_path}: {e.message}")

    def validate_metadata(self, json_string: str) -> Dict[str, Any]:
        """
        Validate file metadata JSON with version-specific schema validation.

        Args:
            json_string (str): Metadata JSON string

        Returns:
            Dict[str, Any]: Validated metadata

        Raises:
            JSONSecurityError: If JSON violates security constraints
            JSONValidationError: If JSON is malformed or doesn't match schema
        """
        # Parse and perform basic security validation
        data = self.parse_and_validate_json(json_string)
        if not isinstance(data, dict):
            raise JSONValidationError("Metadata must be a JSON object")

        # Determine format version and validate against the version-specific
        # schema. The schema name is derived from the version so any registered
        # schema (see _load_schemas) is used automatically.
        format_version = data.get("format_version")

        schema_name = None
        # bool is an int subclass - exclude True/False from being treated as a
        # version number.
        if isinstance(format_version, int) and not isinstance(format_version, bool):
            if format_version >= 3:
                schema_name = f"metadata_v{format_version}"

        if schema_name is not None and schema_name in self.schemas:
            # Validate against version-specific schema
            self.validate_against_schema(data, schema_name)
            return data

        # No version-specific schema is available for this version.
        # M11: legacy pre-schema formats (missing version, or v1/v2 which
        # predate JSON-schema validation and are treated as v1 by the decrypt
        # path) are still accepted under the generic security limits already
        # enforced by parse_and_validate_json - this preserves backward
        # compatibility for old files.
        # Structural check (gitlab#304 review): only a real int 1/2 (or an absent
        # field) is a pre-schema document. `in (1, 2)` alone is ==-based, so a
        # bool (True == 1) or a float (1.0) would otherwise bypass validation.
        if format_version is None or (
            isinstance(format_version, int)
            and not isinstance(format_version, bool)
            and format_version in (1, 2)
        ):
            eprint(
                f"Warning: metadata format version {format_version} predates schema "
                f"validation; applying generic security limits only"
            )
            return data

        # Fail closed: an unknown, future, or non-integer version must not be
        # able to bypass schema validation simply by declaring a version we do
        # not recognise (M11). A genuine new version must ship its schema.
        raise JSONValidationError(
            f"Unknown or unsupported metadata format version {format_version!r}: "
            f"refusing to skip schema validation (fail closed)"
        )

    def validate_config_template(self, json_string: str) -> Dict[str, Any]:
        """
        Validate configuration template JSON.

        Args:
            json_string (str): Configuration template JSON string

        Returns:
            Dict[str, Any]: Validated configuration template

        Raises:
            JSONSecurityError: If JSON violates security constraints
            JSONValidationError: If JSON is malformed or doesn't match schema
        """
        # Parse and perform basic security validation
        data = self.parse_and_validate_json(json_string)

        # Validate against configuration template schema
        self.validate_against_schema(data, "config_template")

        return data

    def validate_config_template_data(self, data: Any) -> Dict[str, Any]:
        """Validate an already-parsed configuration template (gitlab#372).

        YAML templates are parsed by ``yaml.safe_load`` and used to be applied
        with none of the checks the JSON branch performs. This applies the same
        structure limits and the same schema to a parsed object, so both
        template formats are held to one rule.

        Args:
            data: The parsed template (must be a mapping).

        Returns:
            Dict[str, Any]: The validated template.

        Raises:
            JSONSecurityError: If the structure violates the security limits.
            JSONValidationError: If the template does not match the schema.
        """
        if not isinstance(data, dict):
            raise JSONValidationError("Configuration template must be a mapping at the top level")
        self.validate_json_structure(data)
        self.validate_against_schema(data, "config_template")
        return data

    def validate_keystore(self, json_string: str) -> Dict[str, Any]:
        """
        Validate keystore JSON.

        Args:
            json_string (str): Keystore JSON string

        Returns:
            Dict[str, Any]: Validated keystore data

        Raises:
            JSONSecurityError: If JSON violates security constraints
            JSONValidationError: If JSON is malformed or doesn't match schema
        """
        # Parse and perform basic security validation
        data = self.parse_and_validate_json(json_string)

        # Validate against keystore schema
        self.validate_against_schema(data, "keystore")

        return data


# Global validator instance
_validator_instance = None


def get_json_validator() -> SecureJSONValidator:
    """Get the global JSON validator instance (singleton pattern)."""
    global _validator_instance
    if _validator_instance is None:
        _validator_instance = SecureJSONValidator()
    return _validator_instance


def secure_json_loads(json_string: str, schema_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Securely load and validate JSON string.

    This is a drop-in replacement for json.loads() with security validation.

    Args:
        json_string (str): JSON string to parse
        schema_name (str, optional): Schema name for validation

    Returns:
        Dict[str, Any]: Parsed and validated JSON data

    Raises:
        JSONSecurityError: If JSON violates security constraints
        JSONValidationError: If JSON is malformed or doesn't match schema
    """
    validator = get_json_validator()
    data = validator.parse_and_validate_json(json_string)

    if schema_name:
        validator.validate_against_schema(data, schema_name)

    return data


def secure_metadata_loads(json_string: str) -> Dict[str, Any]:
    """
    Securely load and validate metadata JSON with version-specific validation.

    Args:
        json_string (str): Metadata JSON string

    Returns:
        Dict[str, Any]: Validated metadata

    Raises:
        JSONSecurityError: If JSON violates security constraints
        JSONValidationError: If JSON is malformed or doesn't match schema
    """
    validator = get_json_validator()
    return validator.validate_metadata(json_string)


def secure_template_loads(json_string: str) -> Dict[str, Any]:
    """
    Securely load and validate configuration template JSON.

    Args:
        json_string (str): Configuration template JSON string

    Returns:
        Dict[str, Any]: Validated configuration template

    Raises:
        JSONSecurityError: If JSON violates security constraints
        JSONValidationError: If JSON is malformed or doesn't match schema
    """
    validator = get_json_validator()
    return validator.validate_config_template(json_string)


def secure_template_validate(data: Any) -> Dict[str, Any]:
    """
    Validate an already-parsed configuration template (YAML path, gitlab#372).

    Args:
        data: Parsed template object

    Returns:
        Dict[str, Any]: Validated configuration template

    Raises:
        JSONSecurityError: If the structure violates security constraints
        JSONValidationError: If the template doesn't match the schema
    """
    validator = get_json_validator()
    return validator.validate_config_template_data(data)


def secure_keystore_loads(json_string: str) -> Dict[str, Any]:
    """
    Securely load and validate keystore JSON.

    Args:
        json_string (str): Keystore JSON string

    Returns:
        Dict[str, Any]: Validated keystore data

    Raises:
        JSONSecurityError: If JSON violates security constraints
        JSONValidationError: If JSON is malformed or doesn't match schema
    """
    validator = get_json_validator()
    return validator.validate_keystore(json_string)
