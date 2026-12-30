"""Tests for Blue-Team Auto-Remediation, Swarm Inspection, and Signed OTel/Loki Alert Triage."""

from __future__ import annotations

from fastapi.testclient import TestClient

from xgpu_artex.app import create_app
from xgpu_artex.pod_defense import PodArtexDefenseController, sign_event


class _StubFixBridge:
    def query_rag(self, *, project_id: int, query: str, kb_id: str | None = None, top_k: int = 3):
        return [{"kb_id": kb_id or "sec-kb", "title": "SQLi Playbook", "text": "Always use parameterized queries", "score": 9.5}]

    def route_llm(self, *, project_id: int, model: str, messages: list[dict[str, str]], ref_id: str = ""):
        return {
            "model": model,
            "provider": "xgpu-core",
            "content": "```python\ndef run_query(cursor, user_id):\n    return cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n```",
            "total_tokens": 96,
            "cost_usd": 0.0008,
            "cache_hit": False,
        }


def test_blue_remediate_requires_confirmed_finding_and_produces_verified_patch():
    app = create_app(harness_bridge=_StubFixBridge(), _defer_startup_check=True)
    client = TestClient(app)

    # Plan -> Authorize -> Launch Swarm -> Record Hypothesis
    client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.plan",
            "input": {"project_id": 7, "engagement_id": "eng-blue", "allowed_targets": ["api.lab.internal"]},
        },
    )
    client.post(
        "/operations/execute",
        json={"operation_name": "artex.authorize", "input": {"project_id": 7, "engagement_id": "eng-blue"}},
    )
    swarm_res = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.launch_swarm",
            "input": {"project_id": 7, "engagement_id": "eng-blue", "idempotency_key": "swm-1", "team": "purple"},
        },
    )
    assert swarm_res.status_code == 200
    swarm_id = swarm_res.json()["output"]["swarm_id"]

    inspected = client.post(
        "/operations/execute",
        json={"operation_name": "artex.inspect_swarm", "input": {"project_id": 7, "swarm_id": swarm_id}},
    )
    assert inspected.status_code == 200
    assert len(inspected.json()["output"]["tasks"]) == 3

    hyp = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.record_hypothesis",
            "input": {
                "project_id": 7,
                "engagement_id": "eng-blue",
                "asset_ref": "api.lab.internal",
                "title": "SQL injection in user lookup",
                "declared_severity": "HIGH",
            },
        },
    ).json()["output"]
    fid = hyp["finding_id"]

    # Attempting Blue-Team remediation on unconfirmed hypothesis MUST fail (422)
    blocked = client.post(
        "/operations/execute",
        json={"operation_name": "artex.blue_remediate", "input": {"project_id": 7, "finding_id": fid}},
    )
    assert blocked.status_code == 422

    # Independently confirm the finding first
    val = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.validate_finding",
            "input": {
                "project_id": 7,
                "finding_id": fid,
                "reproduced": True,
                "raw_excerpt": "SQL error near 'OR 1=1' with token=secret123",
                "secrets_to_redact": ["secret123"],
            },
        },
    )
    assert val.status_code == 200
    assert val.json()["output"]["status"] == "confirmed"

    # Now Blue-Team auto-remediation succeeds, verifies syntax & reproducer elimination, and marks FIXED
    rem = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.blue_remediate",
            "input": {
                "project_id": 7,
                "finding_id": fid,
                "file_path": "app/users.py",
                "vulnerable_snippet": "def run_query(cursor, user_id):\n    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
                "reproducer_pattern": "f'SELECT * FROM users WHERE id = {user_id}'",
            },
        },
    )
    assert rem.status_code == 200
    out = rem.json()["output"]
    assert out["verified_fixed"] is True
    assert out["syntax_ok"] is True
    assert out["reproducer_blocked"] is True
    assert out["status"] == "FIXED"
    assert "-    return cursor.execute(f'SELECT" in out["unified_diff"]
    assert "+    return cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))" in out["unified_diff"]

    listed = client.post(
        "/operations/execute",
        json={"operation_name": "artex.list_remediations", "input": {"project_id": 7, "finding_id": fid}},
    ).json()["output"]["items"]
    assert len(listed) == 1
    assert listed[0]["remediation_id"] == out["remediation_id"]


def test_blue_remediate_standalone_fallback_without_harness():
    app = create_app(_defer_startup_check=True)
    client = TestClient(app)
    client.post(
        "/operations/execute",
        json={"operation_name": "artex.plan", "input": {"project_id": 8, "engagement_id": "eng-sa", "allowed_targets": ["svc.local"]}},
    )
    fid = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.record_hypothesis",
            "input": {"project_id": 8, "engagement_id": "eng-sa", "asset_ref": "svc.local", "title": "Eval injection"},
        },
    ).json()["output"]["finding_id"]
    client.post(
        "/operations/execute",
        json={"operation_name": "artex.validate_finding", "input": {"project_id": 8, "finding_id": fid, "reproduced": True, "raw_excerpt": "eval() triggered"}},
    )
    rem = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.blue_remediate",
            "input": {
                "project_id": 8,
                "finding_id": fid,
                "file_path": "app/calc.py",
                "vulnerable_snippet": "def calc(expr):\n    return eval(expr)\n",
                "reproducer_pattern": "return eval(expr)",
            },
        },
    )
    assert rem.status_code == 200
    assert rem.json()["output"]["verified_fixed"] is True


def test_signed_otel_alert_triage_rejects_bad_signature_and_persists_valid_incident():
    secret = "test-otel-emitter-secret"
    defense = PodArtexDefenseController(emitter_signing_secret=secret, owned_resources={"worker-gpu-1"})
    app = create_app(defense_controller=defense, _defer_startup_check=True)
    client = TestClient(app)

    # Forged signature MUST be rejected (403)
    bad = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.ingest_otel_alert",
            "input": {
                "project_id": 9,
                "source": "loki",
                "event_type": "anomalous_egress",
                "target_resource": "worker-gpu-1",
                "source_ip": "198.51.100.77",
                "event_id": "evt-001",
                "emitter_id": "otel:loki",
                "signature": "deadbeef",
            },
        },
    )
    assert bad.status_code == 403

    # Properly signed alert succeeds in SHADOW mode and persists
    sig = sign_event(secret, event_id="evt-001", project_id=9, emitter_id="otel:loki", target_resource="worker-gpu-1")
    ok = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.ingest_otel_alert",
            "input": {
                "project_id": 9,
                "source": "loki",
                "event_type": "anomalous_egress",
                "target_resource": "worker-gpu-1",
                "source_ip": "198.51.100.77",
                "event_id": "evt-001",
                "emitter_id": "otel:loki",
                "signature": sig,
                "detail": "Unexpected outbound connection to C2 port 4444",
            },
        },
    )
    assert ok.status_code == 200
    inc = ok.json()["output"]
    assert inc["status"] == "SHADOW_TRIAGED"
    assert inc["proposed_action"] == "block_source_ip"

    incidents = client.post(
        "/operations/execute",
        json={"operation_name": "artex.list_incidents", "input": {"project_id": 9}},
    ).json()["output"]["items"]
    assert len(incidents) == 1
    assert incidents[0]["incident_id"] == inc["incident_id"]
