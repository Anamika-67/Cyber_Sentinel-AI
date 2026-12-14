"""
Database-driven Knowledge Graph generator for CyberSentinel AI.

Builds nodes and edges strictly from real SQLite scan records belonging to the
authenticated user. Never generates synthetic nodes, random connections, or
unverified threat intelligence claims.

Node types:
1. scan        - Scan record (e.g., Scan #12)
2. module      - Detection module (Blue)
3. input_type  - Submitted input type (Gray)
4. risk_level  - Risk classification (Green / Orange / Red / Neutral gray)
5. indicator   - Normalized detected indicator (Purple)
6. report      - Stored analysis report reference (Teal)

Relationships:
- Scan record -> analyzed by -> Detection module
- Scan record -> contains -> Input type
- Scan record -> classified as -> Risk level
- Scan record -> identified -> Detected indicator
- Scan record -> generated -> Analysis report
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Optional

from backend import database

MODULE_LABELS = {
    "phishing": "Phishing Detection",
    "deepfake": "Deepfake Detection",
    "url": "URL Scanner",
    "email": "Email Analyzer",
}


def _normalize_indicator_key(indicator: str) -> str:
    """
    Normalize an indicator string into a stable key so genuinely identical
    indicators across scans link to the same indicator node.
    """
    cleaned = re.sub(r"\s+", " ", indicator.strip().lower())
    # Strip trailing scan-specific values in parentheses only if needed? No — keep exact normalized indicator text
    # so only genuinely matching indicators connect scans.
    digest = hashlib.sha1(cleaned.encode("utf-8")).hexdigest()[:12]
    return f"ind_{digest}"


def _derive_input_type(module_type: str, file_type: Optional[str], original_filename: Optional[str]) -> str:
    """Return a clean, privacy-preserving input type label (never exposes private content)."""
    if module_type == "deepfake":
        if file_type == "image/png" or (original_filename and original_filename.lower().endswith(".png")):
            return "PNG Image"
        if file_type == "image/jpeg" or (
            original_filename and original_filename.lower().endswith((".jpg", ".jpeg"))
        ):
            return "JPEG Image"
        return "Image File"
    if module_type == "url":
        return "Website URL"
    if module_type == "email":
        if original_filename and original_filename.lower().endswith(".eml"):
            return "Email File (.eml)"
        return "Email Content / Headers"
    if module_type == "phishing":
        return "Text Message"
    return "Submitted Input"


def _risk_color_key(risk_level: str) -> str:
    low = (risk_level or "").strip().lower()
    if low == "low detected risk":
        return "low"
    if low == "suspicious":
        return "suspicious"
    if low == "high risk":
        return "high"
    return "uncertain"


def build_user_knowledge_graph(
    user_id: int,
    *,
    module_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    scan_id: Optional[int] = None,
    limit: int = 12,
) -> dict[str, Any]:
    """
    Query SQLite for the authenticated user's scan records and construct
    Cytoscape.js-compatible nodes and edges with hierarchical tier annotations.
    """
    query = [
        """
        SELECT
            h.scan_id, h.module_type, h.verdict, h.risk_score,
            h.model_score, h.risk_level, h.analysis_status, h.scan_date,
            i.original_filename, i.file_type, i.file_size, i.file_hash,
            r.detected_indicators, r.model_name, r.model_version, r.analysis_duration
        FROM scan_history h
        LEFT JOIN scan_inputs i ON i.scan_id = h.scan_id
        LEFT JOIN scan_results r ON r.scan_id = h.scan_id
        WHERE h.user_id = ? AND h.analysis_status = 'completed'
        """
    ]
    params: list[Any] = [user_id]

    if scan_id is not None:
        query.append("AND h.scan_id = ?")
        params.append(scan_id)
    if module_type:
        query.append("AND h.module_type = ?")
        params.append(module_type.strip().lower())
    if risk_level:
        query.append("AND LOWER(h.risk_level) = LOWER(?)")
        params.append(risk_level.strip())

    query.append("ORDER BY h.scan_date DESC, h.scan_id DESC LIMIT ?")
    params.append(max(1, min(limit, 30)))

    with database.db_session() as conn:
        rows = conn.execute("\n".join(query), params).fetchall()

    # Also return list of available completed scans for the UI scan selector
    available_scans = database.list_user_scans(
        user_id, include_failed=False, limit=50
    )

    if not rows:
        return {
            "empty": True,
            "message": "No scan data available. Complete a detection scan to generate the Knowledge Graph.",
            "nodes": [],
            "edges": [],
            "stats": {"scan_count": 0, "node_count": 0, "edge_count": 0},
            "available_scans": [
                {
                    "scan_id": s["scan_id"],
                    "module_type": s["module_type"],
                    "risk_level": s["risk_level"],
                    "scan_date": s["scan_date"],
                    "input_preview": s["input_preview"],
                }
                for s in available_scans
            ],
        }

    nodes_map: dict[str, dict[str, Any]] = {}
    edges_map: dict[str, dict[str, Any]] = {}

    def add_node(node_id: str, data: dict[str, Any]) -> None:
        if node_id not in nodes_map:
            nodes_map[node_id] = {"data": {"id": node_id, **data}}

    def add_edge(source: str, target: str, label: str) -> None:
        edge_id = f"e_{source}__{target}__{label.replace(' ', '_')}"
        if edge_id not in edges_map:
            edges_map[edge_id] = {
                "data": {
                    "id": edge_id,
                    "source": source,
                    "target": target,
                    "label": label,
                }
            }

    for row in rows:
        sid = int(row["scan_id"])
        mod_key = row["module_type"]
        mod_label = MODULE_LABELS.get(mod_key, mod_key.title())
        input_type_label = _derive_input_type(
            mod_key, row["file_type"], row["original_filename"]
        )
        risk_lbl = row["risk_level"] or "Uncertain"
        risk_key = _risk_color_key(risk_lbl)

        try:
            indicators = json.loads(row["detected_indicators"]) if row["detected_indicators"] else []
            if not isinstance(indicators, list):
                indicators = []
        except (ValueError, TypeError):
            indicators = []

        # Tier 0 (Top): Scan record node
        scan_node_id = f"scan_{sid}"
        add_node(
            scan_node_id,
            {
                "label": f"Scan #{sid}",
                "node_type": "scan",
                "tier": 0,
                "scan_id": sid,
                "module_type": mod_key,
                "module_label": mod_label,
                "verdict": row["verdict"],
                "risk_score": row["risk_score"],
                "model_score": row["model_score"],
                "risk_level": risk_lbl,
                "scan_date": row["scan_date"],
                "details": (
                    f"Scan #{sid} ({mod_label}) — Verdict: {row['verdict']}, "
                    f"Risk Score: {row['risk_score']}/100, Date: {row['scan_date']}"
                ),
            },
        )

        # Tier 1: Detection module node (Blue)
        mod_node_id = f"module_{mod_key}"
        add_node(
            mod_node_id,
            {
                "label": mod_label,
                "node_type": "module",
                "tier": 1,
                "module_type": mod_key,
                "details": f"CyberSentinel AI detection module: {mod_label}",
            },
        )
        add_edge(scan_node_id, mod_node_id, "analyzed by")

        # Tier 2: Input type node (Gray)
        input_slug = re.sub(r"[^a-z0-9]+", "_", input_type_label.lower()).strip("_")
        input_node_id = f"input_{input_slug}"
        add_node(
            input_node_id,
            {
                "label": input_type_label,
                "node_type": "input_type",
                "tier": 2,
                "details": f"Submitted input category: {input_type_label}",
            },
        )
        add_edge(scan_node_id, input_node_id, "contains")

        # Tier 2: Risk classification node (Green / Orange / Red / Neutral gray)
        risk_node_id = f"risk_{risk_key}"
        add_node(
            risk_node_id,
            {
                "label": risk_lbl,
                "node_type": "risk_level",
                "risk_category": risk_key,
                "tier": 2,
                "details": f"Application-level risk classification: {risk_lbl}",
            },
        )
        add_edge(scan_node_id, risk_node_id, "classified as")

        # Tier 3: Detected indicators (Purple) — cap per scan at 5 to keep graph clean
        for ind_text in indicators[:5]:
            if not isinstance(ind_text, str) or not ind_text.strip():
                continue
            clean_ind = ind_text.strip()
            ind_node_id = _normalize_indicator_key(clean_ind)
            short_label = clean_ind if len(clean_ind) <= 38 else clean_ind[:35] + "..."
            add_node(
                ind_node_id,
                {
                    "label": short_label,
                    "full_label": clean_ind,
                    "node_type": "indicator",
                    "tier": 3,
                    "details": f"Detected indicator: {clean_ind}",
                },
            )
            add_edge(scan_node_id, ind_node_id, "identified")

        # Tier 4 (Bottom): Analysis report node
        report_node_id = f"report_{sid}"
        add_node(
            report_node_id,
            {
                "label": f"Report #{sid}",
                "node_type": "report",
                "tier": 4,
                "scan_id": sid,
                "verdict": row["verdict"],
                "risk_level": risk_lbl,
                "model_name": row["model_name"] or "Unavailable",
                "model_version": row["model_version"] or "Unavailable",
                "scan_date": row["scan_date"],
                "details": (
                    f"Stored analysis report for Scan #{sid}. "
                    f"Model: {row['model_name'] or 'Unavailable'} ({row['model_version'] or 'N/A'}). "
                    f"Click 'Open Analysis Report' to view full stored details."
                ),
            },
        )
        add_edge(scan_node_id, report_node_id, "generated")

    nodes = list(nodes_map.values())
    edges = list(edges_map.values())

    return {
        "empty": False,
        "message": "",
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "scan_count": len(rows),
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
        "available_scans": [
            {
                "scan_id": s["scan_id"],
                "module_type": s["module_type"],
                "risk_level": s["risk_level"],
                "scan_date": s["scan_date"],
                "input_preview": s["input_preview"],
            }
            for s in available_scans
        ],
    }
