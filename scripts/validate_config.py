"""CLI script to validate MCP-Microsoft-Security environment configuration."""

from __future__ import annotations

import json
import sys

from mcp_microsoft_security.config import load_settings, validate_settings
from mcp_microsoft_security.exceptions import ConfigurationError


def main() -> int:
    """Validate configuration and print a secret-free status report."""
    try:
        settings = load_settings(strict_auth=False)
    except ConfigurationError as exc:
        print(json.dumps(exc.to_safe_dict(), indent=2))
        return 1

    report = validate_settings(settings, require_auth=False)
    output = {
        "configuration_valid": report.valid,
        "summary": settings.safe_summary(),
        "services_ready": report.services_ready,
        "errors": report.errors,
        "warnings": report.warnings,
    }
    print(json.dumps(output, indent=2))
    return 0 if report.valid else 1


if __name__ == "__main__":
    sys.exit(main())
