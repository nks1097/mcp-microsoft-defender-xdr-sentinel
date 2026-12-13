"""Official Notebook/1.0 Workbook and ARM Template builder for SOC Executive Dashboard."""

from __future__ import annotations

import json
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

from mcp_microsoft_security.dashboard.kql_catalog import (
    DEFENDER_XDR_HUNTING_QUERIES,
    SENTINEL_DASHBOARD_QUERIES,
)
from mcp_microsoft_security.dashboard.models import DashboardSectionId, KQLQuerySpec

SOC_DASHBOARD_DISPLAY_NAME = "SOC Executive Dashboard"
SOC_DASHBOARD_WORKBOOK_ID = str(
    uuid5(NAMESPACE_DNS, "mcp-microsoft-security.soc-executive-dashboard")
)

_SECTION_TABS: tuple[tuple[DashboardSectionId, str, str], ...] = (
    ("soc_overview", "1. SOC Overview", "Visão executiva de incidentes, alertas e tendência"),
    (
        "defender_xdr",
        "2. Defender XDR",
        "Detecções, alertas, incidentes e referências de Advanced Hunting",
    ),
    (
        "endpoint_security",
        "3. Endpoint Security",
        "Dispositivos ativos, expostos, saúde do sensor e alertas em endpoints",
    ),
    (
        "identity_security",
        "4. Identity Security",
        "Usuários sob risco, atividades suspeitas e detecções ligadas a identidades",
    ),
    (
        "vulnerability_management",
        "5. Vulnerability Management",
        "CVEs críticos, vulnerabilidades por dispositivo e exposição por severidade",
    ),
    (
        "threat_intelligence",
        "6. Threat Intelligence",
        "Indicadores ativos (IPs, domínios e hashes) em ThreatIntelIndicators",
    ),
    (
        "mitre_attack",
        "7. MITRE ATT&CK",
        "Táticas identificadas, técnicas detectadas e distribuição de detecções",
    ),
)


def _markdown_item(name: str, text: str) -> dict[str, Any]:
    return {
        "type": 1,
        "content": {"json": text},
        "name": name,
    }


def _kql_item(spec: KQLQuerySpec) -> dict[str, Any]:
    query_text = spec.workbook_kql or spec.kql_template
    size = 4 if spec.visualization == "tiles" else (0 if spec.visualization == "table" else 1)
    content: dict[str, Any] = {
        "version": "KqlItem/1.0",
        "query": query_text,
        "size": size,
        "title": spec.title,
        "timeContextFromParameter": "TimeRange",
        "queryType": 0,
        "resourceType": "microsoft.operationalinsights/workspaces",
        "visualization": spec.visualization,
    }
    if spec.visualization == "tiles":
        content["tileSettings"] = {
            "showBorder": True,
            "titleContent": {"columnMatch": "Key", "formatter": 1},
            "leftContent": {
                "columnMatch": "Value",
                "formatter": 12,
                "formatOptions": {"palette": "auto"},
            },
        }
    elif spec.visualization == "table":
        content["gridSettings"] = {
            "formatters": [],
            "filter": True,
        }
    return {
        "type": 3,
        "content": content,
        "name": f"query-{spec.id}",
    }


def _build_global_parameters() -> dict[str, Any]:
    return {
        "type": 9,
        "content": {
            "version": "KqlParameterItem/1.0",
            "parameters": [
                {
                    "id": "soc-exec-timerange",
                    "version": "KqlParameterItem/1.0",
                    "name": "TimeRange",
                    "label": "Período",
                    "type": 4,
                    "isRequired": True,
                    "value": {"durationMs": 604800000},
                    "typeSettings": {
                        "selectableValues": [
                            {"durationMs": 86400000},
                            {"durationMs": 604800000},
                            {"durationMs": 1209600000},
                            {"durationMs": 2592000000},
                            {"durationMs": 7776000000},
                        ],
                        "allowCustom": True,
                    },
                },
                {
                    "id": "soc-exec-severity",
                    "version": "KqlParameterItem/1.0",
                    "name": "Severity",
                    "label": "Severidade",
                    "type": 2,
                    "multiSelect": True,
                    "quote": "'",
                    "delimiter": ",",
                    "isRequired": True,
                    "value": ["Critical", "High", "Medium", "Low", "Informational"],
                    "jsonData": json.dumps(
                        [
                            {"value": "Critical", "label": "Critical", "selected": True},
                            {"value": "High", "label": "High", "selected": True},
                            {"value": "Medium", "label": "Medium", "selected": True},
                            {"value": "Low", "label": "Low", "selected": True},
                            {"value": "Informational", "label": "Informational", "selected": True},
                        ]
                    ),
                },
            ],
            "style": "pills",
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
        },
        "name": "global-parameters",
    }


def _build_tab_selector() -> dict[str, Any]:
    links = [
        {
            "id": f"tab-{section_id}",
            "cellValue": "SelectedTab",
            "linkTarget": "parameter",
            "linkLabel": label,
            "subTarget": section_id,
            "style": "link",
        }
        for section_id, label, _ in _SECTION_TABS
    ]
    return {
        "type": 11,
        "content": {
            "version": "LinkItem/1.0",
            "style": "tabs",
            "links": links,
        },
        "name": "section-tabs",
    }


def _build_xdr_reference_block(section_id: DashboardSectionId) -> list[dict[str, Any]]:
    xdr_specs = [q for q in DEFENDER_XDR_HUNTING_QUERIES if q.section == section_id]
    if not xdr_specs:
        return []
    blocks = [
        "### Consultas Complementares — Microsoft Defender XDR Advanced Hunting",
        "> Execute no menu **Investigation & response → Hunting → Advanced hunting** "
        "ou via ferramenta MCP `run_advanced_hunting` / `get_soc_executive_metrics`:",
    ]
    for spec in xdr_specs:
        clean_kql = spec.kql_template.replace("{severity_filter}", "")
        blocks.append(f"**{spec.title}** — {spec.description}\n```kusto\n{clean_kql}\n```")
    return [_markdown_item(f"xdr-ref-{section_id}", "\n\n".join(blocks))]


def build_workbook_definition(
    *,
    workspace_name: str | None = None,
    include_hunting_reference: bool = True,
) -> dict[str, Any]:
    """Build the official Notebook/1.0 JSON for the SOC Executive Dashboard Workbook."""
    ws_note = f"Workspace alvo: `{workspace_name}` | " if workspace_name else ""
    items: list[dict[str, Any]] = [
        _markdown_item(
            "header-banner",
            f"# {SOC_DASHBOARD_DISPLAY_NAME}\n"
            f"{ws_note}Painel executivo modular para **Microsoft Defender → Dashboards & reports → "
            "Workbooks** (independente do Workbook *Threat Intelligence*).\n\n"
            "---",
        ),
        _build_global_parameters(),
        _build_tab_selector(),
    ]

    for section_id, label, subtitle in _SECTION_TABS:
        section_items: list[dict[str, Any]] = [
            _markdown_item(f"title-{section_id}", f"## {label}\n{subtitle}")
        ]
        sentinel_specs = [q for q in SENTINEL_DASHBOARD_QUERIES if q.section == section_id]
        for spec in sentinel_specs:
            section_items.append(_kql_item(spec))

        if include_hunting_reference:
            section_items.extend(_build_xdr_reference_block(section_id))

        items.append(
            {
                "type": 12,
                "content": {
                    "version": "NotebookGroup/1.0",
                    "groupType": "editable",
                    "items": section_items,
                },
                "conditionalVisibility": {
                    "parameterName": "SelectedTab",
                    "comparison": "isEqualTo",
                    "value": section_id,
                },
                "name": f"group-{section_id}",
            }
        )

    return {
        "version": "Notebook/1.0",
        "items": items,
        "fallbackResourceIds": ["Azure Monitor"],
        "fromTemplateId": "sentinel-soc-executive-dashboard",
        "$schema": (
            "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json"
        ),
    }


def build_arm_template(
    workbook_definition: dict[str, Any],
    *,
    display_name: str = SOC_DASHBOARD_DISPLAY_NAME,
    workbook_id: str = SOC_DASHBOARD_WORKBOOK_ID,
    default_location: str = "brazilsouth",
    default_workspace_name: str = "",
) -> dict[str, Any]:
    """Build an ARM template deploying Microsoft.Insights/workbooks with category='sentinel'."""
    serialized = json.dumps(workbook_definition, ensure_ascii=False, separators=(",", ":"))
    return {
        "$schema": (
            "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
        ),
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workbookDisplayName": {
                "type": "string",
                "defaultValue": display_name,
                "metadata": {"description": "Display name shown in Defender / Sentinel Workbooks"},
            },
            "workbookId": {
                "type": "string",
                "defaultValue": workbook_id,
                "metadata": {"description": "Dedicated deterministic GUID for this Workbook"},
            },
            "workspaceName": {
                "type": "string",
                "defaultValue": default_workspace_name,
                "metadata": {"description": "Target Log Analytics / Microsoft Sentinel workspace"},
            },
            "location": {
                "type": "string",
                "defaultValue": default_location,
                "metadata": {"description": "Azure region matching the Log Analytics workspace"},
            },
        },
        "resources": [
            {
                "type": "Microsoft.Insights/workbooks",
                "apiVersion": "2022-04-01",
                "name": "[parameters('workbookId')]",
                "location": "[parameters('location')]",
                "kind": "shared",
                "properties": {
                    "displayName": "[parameters('workbookDisplayName')]",
                    "category": "sentinel",
                    "description": (
                        "SOC Executive Dashboard covering Overview, Defender XDR, Endpoints, "
                        "Identity, TVM, Threat Intelligence, and MITRE ATT&CK."
                    ),
                    "sourceId": (
                        "[resourceId('Microsoft.OperationalInsights/workspaces', "
                        "parameters('workspaceName'))]"
                    ),
                    "version": "Notebook/1.0",
                    "serializedData": serialized,
                },
                "tags": {
                    "ManagedBy": "MCP-Microsoft-Security",
                    "WorkbookPurpose": "SOC-Executive-Dashboard",
                },
            }
        ],
        "outputs": {
            "workbookResourceId": {
                "type": "string",
                "value": (
                    "[resourceId('Microsoft.Insights/workbooks', parameters('workbookId'))]"
                ),
            }
        },
    }
