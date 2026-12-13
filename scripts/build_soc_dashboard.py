"""CLI script to generate SOC Executive Dashboard Workbook artifacts and validate queries."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from mcp_microsoft_security.config import load_settings
from mcp_microsoft_security.server import build_app_context
from mcp_microsoft_security.utils.logger import configure_logging


async def _run(args: argparse.Namespace) -> int:
    settings = load_settings(strict_auth=False)
    configure_logging(level=settings.log_level)
    ctx = build_app_context(settings)
    output_dir = Path(args.output_dir)

    try:
        build_res = await ctx.dashboard_engine.generate_workbook_artifacts(
            output_dir=output_dir,
            location=args.location,
            include_payloads=False,
            validate_live_schema=args.validate_live,
        )
        summary: dict[str, Any] = {"build": build_res}

        if args.validate_live:
            readiness = await ctx.dashboard_engine.check_publish_readiness()
            metrics = await ctx.dashboard_engine.collect_executive_metrics(
                timespan=args.timespan,
                include_xdr=True,
                limit=10,
            )
            summary["publish_readiness"] = readiness
            summary["live_metrics_summary"] = {
                "timespan": metrics["timespan"],
                "sources_consulted": metrics["sources_consulted"],
                "information_gaps": metrics["information_gaps"],
                "sections": {
                    sec_name: {
                        "queries_ok": len(sec_data["queries_executed"]),
                        "errors": sec_data["errors"],
                        "sample_counts": {
                            q["id"]: q["row_count"] for q in sec_data["queries_executed"]
                        },
                    }
                    for sec_name, sec_data in metrics["sections"].items()
                },
            }

        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    finally:
        await ctx.http_client.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build SOC Executive Dashboard Workbook artifacts and optionally validate live."
    )
    parser.add_argument(
        "--output-dir",
        default="deploy/workbooks",
        help="Target directory for .workbook.json and .arm.json files.",
    )
    parser.add_argument(
        "--location",
        default="brazilsouth",
        help="Default Azure region in generated ARM template.",
    )
    parser.add_argument(
        "--timespan",
        default="P7D",
        help="Timespan for live metric validation.",
    )
    parser.add_argument(
        "--validate-live",
        action="store_true",
        help="Run read-only live schema check, metrics execution, and ARM readiness check.",
    )
    args = parser.parse_args()
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
