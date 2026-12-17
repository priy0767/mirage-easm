"""Phase 1 — NetworkX-ready property-graph persistence (`graph_nodes`, `graph_edges`)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from core.evidence_store import canonical_json, require_evidence


def bank_node_id(scan_id: str, asset_id: str) -> str:
    return f"p1:{scan_id}:asset:{asset_id}"


def _edge_id(scan_id: str, src: str, dst: str, kind: str) -> str:
    h = hashlib.sha256(f"{scan_id}:{src}:{dst}:{kind}".encode("utf-8")).hexdigest()[:20]
    return f"ge_{h}"


def upsert_bank_asset_node(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    asset_id: str,
    hostname: str,
    metadata: dict[str, Any],
) -> str:
    nid = bank_node_id(scan_id, asset_id)
    meta = dict(metadata)
    meta["asset_id"] = asset_id
    conn.execute(
        "INSERT OR REPLACE INTO graph_nodes (id, scan_id, node_type, label, journey_weight, metadata_json) "
        "VALUES (?, ?, 'BankAsset', ?, 0.0, ?)",
        (nid, scan_id, hostname, canonical_json(meta)),
    )
    return nid


def upsert_phase1_edge(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    src_node_id: str,
    dst_node_id: str,
    edge_kind: str,
    evidence_ids: list[str],
    propagation_mode: str = "both",
    probability: float = 0.85,
) -> str:
    cited = require_evidence(conn, evidence_ids)
    eid = _edge_id(scan_id, src_node_id, dst_node_id, edge_kind)
    conn.execute(
        "INSERT OR REPLACE INTO graph_edges "
        "(id, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, evidence_ids) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, scan_id, src_node_id, dst_node_id, edge_kind, propagation_mode, probability, canonical_json(cited)),
    )
    return eid


def load_phase1_graph(conn: sqlite3.Connection, scan_id: str):
    import networkx as nx

    g = nx.DiGraph()
    for row in conn.execute("SELECT * FROM graph_nodes WHERE scan_id = ?", (scan_id,)).fetchall():
        meta = json.loads(row["metadata_json"] or "{}")
        g.add_node(row["id"], node_type=row["node_type"], label=row["label"], **meta)
    for row in conn.execute("SELECT * FROM graph_edges WHERE scan_id = ?", (scan_id,)).fetchall():
        g.add_edge(
            row["src_node_id"],
            row["dst_node_id"],
            edge_kind=row["edge_kind"],
            propagation_mode=row["propagation_mode"],
            probability=row["probability"],
            evidence_ids=json.loads(row["evidence_ids"]),
        )
    return g
