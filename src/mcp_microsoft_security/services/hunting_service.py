"""Service layer for Defender XDR Advanced Hunting and Sentinel KQL queries."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.sentinel import SentinelConnector


class HuntingService:
    """Coordinates read-only KQL hunting across Defender XDR and Sentinel Log Analytics."""

    def __init__(self, defender_xdr: DefenderXDRConnector, sentinel: SentinelConnector) -> None:
        self._xdr = defender_xdr
        self._sentinel = sentinel

    async def run_xdr_hunting(
        self,
        query: str,
        *,
        timespan: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._xdr.run_advanced_hunting(
            query,
            timespan=timespan,
            limit=limit,
            correlation_id=correlation_id,
        )

    async def run_sentinel_kql(
        self,
        query: str,
        *,
        timespan: str | None = "P1D",
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._sentinel.run_kql(
            query,
            timespan=timespan,
            limit=limit,
            correlation_id=correlation_id,
        )

    async def get_sentinel_tables(self, *, correlation_id: str | None = None) -> dict[str, Any]:
        return await self._sentinel.get_tables(correlation_id=correlation_id)
