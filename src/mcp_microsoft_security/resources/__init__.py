"""MCP resources and SOC prompt templates."""

from mcp.server.fastmcp import FastMCP

from mcp_microsoft_security.resources.schemas import register_schemas
from mcp_microsoft_security.resources.security_context import register_security_context


def register_all_resources_and_prompts(mcp: FastMCP, ctx: object) -> None:
    """Register all static schemas, runtime security context resources, and SOC prompts."""
    register_schemas(mcp)
    register_security_context(mcp, ctx)  # type: ignore[arg-type]


__all__ = ["register_all_resources_and_prompts"]
