"""Versioned durable SQLite store for xgpu-artex Red/Blue Security Swarm runs & audit history."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

_MIGRATION_V1 = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_swarms (
    swarm_id TEXT PRIMARY KEY,
    project_id INTEGER NOT NULL,
    engagement_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    team TEXT NOT NULL,
    model TEXT NOT NULL,
    kb_id TEXT,
    status TEXT NOT NULL,
    tasks_total INTEGER NOT NULL DEFAULT 0,
    tasks_completed INTEGER NOT NULL DEFAULT 0,
    hypotheses_recorded INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    total_cost_usd REAL NOT NULL DEFAULT 0.0,
    summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_swarms_project ON security_swarms(project_id, engagement_id);

CREATE TABLE IF NOT EXISTS swarm_agent_tasks (
    task_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    project_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    agent_role TEXT NOT NULL,
    team TEXT NOT NULL,
    target_url TEXT NOT NULL,
    action_name TEXT NOT NULL,
    status TEXT NOT NULL,
    output_text TEXT NOT NULL DEFAULT '',
    rag_sources_json TEXT NOT NULL DEFAULT '[]',
    finding_id TEXT,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (swarm_id) REFERENCES security_swarms(swarm_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_swarm_tasks ON swarm_agent_tasks(swarm_id, seq);

CREATE TABLE IF NOT EXISTS blue_remediations (
    remediation_id TEXT PRIMARY KEY,
    project_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    asset_ref TEXT NOT NULL,
    file_path TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    verified_fixed INTEGER NOT NULL DEFAULT 0,
    syntax_ok INTEGER NOT NULL DEFAULT 1,
    syntax_error TEXT NOT NULL DEFAULT '',
    reproducer_blocked INTEGER NOT NULL DEFAULT 1,
    unified_diff TEXT NOT NULL DEFAULT '',
    regression_test TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remediations_project ON blue_remediations(project_id, finding_id);

CREATE TABLE IF NOT EXISTS defense_incidents (
    incident_id TEXT PRIMARY KEY,
    project_id INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'otel',
    emitter_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    source_ip TEXT NOT NULL DEFAULT '',
    proposed_action TEXT NOT NULL,
    defense_mode TEXT NOT NULL DEFAULT 'SHADOW',
    uncertainty REAL NOT NULL DEFAULT 0.0,
    evidence_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'SHADOW_TRIAGED',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_project ON defense_incidents(project_id);
"""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


class ArtexStore:
    """Thread-safe durable SQLite persistence for Artex security swarms (':memory:' or file path)."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if self.db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(_MIGRATION_V1)
            row = self._conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif int(row["value"]) > SCHEMA_VERSION:
                raise RuntimeError(f"Artex store schema v{row['value']} is newer than supported v{SCHEMA_VERSION}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_swarm(self, swarm: dict[str, Any], tasks: list[dict[str, Any]]) -> None:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO security_swarms (
                    swarm_id, project_id, engagement_id, run_id, team, model, kb_id, status,
                    tasks_total, tasks_completed, hypotheses_recorded, total_tokens, total_cost_usd,
                    summary, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(swarm_id) DO UPDATE SET
                    status = excluded.status,
                    tasks_completed = excluded.tasks_completed,
                    hypotheses_recorded = excluded.hypotheses_recorded,
                    total_tokens = excluded.total_tokens,
                    total_cost_usd = excluded.total_cost_usd,
                    summary = excluded.summary,
                    updated_at = excluded.updated_at
                """,
                (
                    swarm["swarm_id"],
                    swarm["project_id"],
                    swarm["engagement_id"],
                    swarm["run_id"],
                    swarm["team"],
                    swarm["model"],
                    swarm.get("kb_id"),
                    swarm["status"],
                    len(tasks),
                    sum(1 for t in tasks if t["status"] == "COMPLETED"),
                    int(swarm.get("hypotheses_recorded") or 0),
                    int(swarm.get("total_tokens") or 0),
                    float(swarm.get("total_cost_usd") or 0.0),
                    swarm.get("summary", ""),
                    swarm.get("created_at") or now,
                    now,
                ),
            )
            for t in tasks:
                self._conn.execute(
                    """
                    INSERT INTO swarm_agent_tasks (
                        task_id, swarm_id, project_id, seq, agent_role, team, target_url, action_name,
                        status, output_text, rag_sources_json, finding_id, tokens_used, cost_usd, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(task_id) DO UPDATE SET
                        status = excluded.status,
                        output_text = excluded.output_text,
                        rag_sources_json = excluded.rag_sources_json,
                        finding_id = excluded.finding_id,
                        tokens_used = excluded.tokens_used,
                        cost_usd = excluded.cost_usd,
                        updated_at = excluded.updated_at
                    """,
                    (
                        t["task_id"],
                        swarm["swarm_id"],
                        swarm["project_id"],
                        t["seq"],
                        t["agent_role"],
                        t["team"],
                        t["target_url"],
                        t["action_name"],
                        t["status"],
                        t.get("output_text", ""),
                        json.dumps(t.get("rag_sources") or []),
                        t.get("finding_id"),
                        int(t.get("tokens_used") or 0),
                        float(t.get("cost_usd") or 0.0),
                        now,
                    ),
                )
            self._conn.commit()

    def get_swarm(self, *, swarm_id: str, project_id: int) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM security_swarms WHERE swarm_id = ? AND project_id = ?",
                (swarm_id, project_id),
            ).fetchone()
            if row is None:
                raise KeyError(f"Security swarm {swarm_id!r} not found in project {project_id}")
            task_rows = self._conn.execute(
                "SELECT * FROM swarm_agent_tasks WHERE swarm_id = ? ORDER BY seq ASC",
                (swarm_id,),
            ).fetchall()
        out = dict(row)
        out["tasks"] = [
            {
                **{k: v for k, v in dict(tr).items() if k != "rag_sources_json"},
                "rag_sources": json.loads(tr["rag_sources_json"] or "[]"),
            }
            for tr in task_rows
        ]
        return out

    def list_swarms(self, *, project_id: int, engagement_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if engagement_id:
                rows = self._conn.execute(
                    "SELECT * FROM security_swarms WHERE project_id = ? AND engagement_id = ? ORDER BY created_at DESC",
                    (project_id, engagement_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM security_swarms WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def save_remediation(self, rec: dict[str, Any]) -> None:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blue_remediations (
                    remediation_id, project_id, finding_id, engagement_id, asset_ref, file_path,
                    model, status, verified_fixed, syntax_ok, syntax_error, reproducer_blocked,
                    unified_diff, regression_test, summary, tokens_used, cost_usd, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(remediation_id) DO UPDATE SET
                    status = excluded.status,
                    verified_fixed = excluded.verified_fixed,
                    unified_diff = excluded.unified_diff
                """,
                (
                    rec["remediation_id"],
                    rec["project_id"],
                    rec["finding_id"],
                    rec["engagement_id"],
                    rec["asset_ref"],
                    rec["file_path"],
                    rec["model"],
                    rec["status"],
                    1 if rec.get("verified_fixed") else 0,
                    1 if rec.get("syntax_ok", True) else 0,
                    rec.get("syntax_error", ""),
                    1 if rec.get("reproducer_blocked", True) else 0,
                    rec.get("unified_diff", ""),
                    rec.get("regression_test", ""),
                    rec.get("summary", ""),
                    int(rec.get("tokens_used") or 0),
                    float(rec.get("cost_usd") or 0.0),
                    rec.get("created_at") or now,
                ),
            )
            self._conn.commit()

    def list_remediations(self, *, project_id: int, finding_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if finding_id:
                rows = self._conn.execute(
                    "SELECT * FROM blue_remediations WHERE project_id = ? AND finding_id = ? ORDER BY created_at DESC",
                    (project_id, finding_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM blue_remediations WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["verified_fixed"] = bool(d["verified_fixed"])
            d["syntax_ok"] = bool(d["syntax_ok"])
            d["reproducer_blocked"] = bool(d["reproducer_blocked"])
            out.append(d)
        return out

    def save_incident(self, inc: dict[str, Any]) -> None:
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO defense_incidents (
                    incident_id, project_id, source, emitter_id, severity, target_resource,
                    source_ip, proposed_action, defense_mode, uncertainty, evidence_count,
                    status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    evidence_count = excluded.evidence_count,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (
                    inc["incident_id"],
                    inc["project_id"],
                    inc.get("source", "otel"),
                    inc.get("emitter_id", ""),
                    inc["severity"],
                    inc["target_resource"],
                    inc.get("source_ip", ""),
                    inc["proposed_action"],
                    inc.get("defense_mode", "SHADOW"),
                    float(inc.get("uncertainty") or 0.0),
                    int(inc.get("evidence_count") or 1),
                    inc.get("status", "SHADOW_TRIAGED"),
                    now,
                ),
            )
            self._conn.commit()

    def list_incidents(self, *, project_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM defense_incidents WHERE project_id = ? ORDER BY updated_at DESC",
                (project_id,),
            ).fetchall()
        return [dict(r) for r in rows]
