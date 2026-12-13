"""Service layer for Defender XDR and Sentinel incident/alert retrieval."""

from __future__ import annotations

from typing import Any

from mcp_microsoft_security.connectors.defender_xdr import DefenderXDRConnector
from mcp_microsoft_security.connectors.sentinel import SentinelConnector


class IncidentService:
    """Normalizes and retrieves incidents, alerts, and entities across Defender XDR and Sentinel."""

    def __init__(self, defender_xdr: DefenderXDRConnector, sentinel: SentinelConnector) -> None:
        self._xdr = defender_xdr
        self._sentinel = sentinel

    async def get_xdr_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._xdr.list_alerts(
            severity=severity,
            status=status,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
            correlation_id=correlation_id,
        )

    async def get_xdr_alert_details(
        self, alert_id: str, *, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._xdr.get_alert(alert_id, correlation_id=correlation_id)

    async def get_xdr_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._xdr.list_incidents(
            status=status,
            severity=severity,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
            correlation_id=correlation_id,
        )

    async def get_xdr_incident_details(
        self, incident_id: str, *, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._xdr.get_incident(incident_id, correlation_id=correlation_id)

    async def get_xdr_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._xdr.get_incident_alerts(
            incident_id, limit=limit, correlation_id=correlation_id
        )

    async def get_xdr_incident_entities(
        self, incident_id: str, *, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._xdr.get_incident_entities(incident_id, correlation_id=correlation_id)

    async def get_sentinel_incidents(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._sentinel.list_incidents(
            severity=severity,
            status=status,
            start_date=start_date,
            end_date=end_date,
            limit=limit,
            correlation_id=correlation_id,
        )

    async def get_sentinel_incident_details(
        self, incident_id: str, *, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._sentinel.get_incident(incident_id, correlation_id=correlation_id)

    async def get_sentinel_entities(
        self, incident_id: str, *, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._sentinel.get_incident_entities(
            incident_id, correlation_id=correlation_id
        )

    async def get_sentinel_analytics_rules(
        self, *, limit: int | None = None, correlation_id: str | None = None
    ) -> dict[str, Any]:
        return await self._sentinel.list_analytics_rules(limit=limit, correlation_id=correlation_id)
