"""Tests for real deterministic HTTP/SAST scanners, signed Alertmanager webhook & SARIF 2.1.0 export."""

from __future__ import annotations

from fastapi.testclient import TestClient

from xgpu_artex.app import create_app
from xgpu_artex.pod_defense import PodArtexDefenseController, sign_event


def test_scoped_http_header_and_sast_scanners_enforce_scope_and_record_hypotheses():
    app = create_app(_defer_startup_check=True)
    app.state.scanner.http_probe = lambda url, timeout: (
        200,
        {
            "Server": "nginx/1.25.4",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    client = TestClient(app)

    client.post(
        "/operations/execute",
        json={"operation_name": "artex.plan", "input": {"project_id": 20, "engagement_id": "eng-scan", "allowed_targets": ["app.lab.local"]}},
    )
    client.post(
        "/operations/execute",
        json={"operation_name": "artex.authorize", "input": {"project_id": 20, "engagement_id": "eng-scan"}},
    )

    # Out-of-scope target MUST be rejected (403) before scanner executes!
    oos = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.run_scan",
            "input": {
                "project_id": 20,
                "engagement_id": "eng-scan",
                "idempotency_key": "scan-oos",
                "scan_kind": "http_headers",
                "target_url": "https://evil.outside.example",
            },
        },
    )
    assert oos.status_code == 403

    # In-scope HTTP header scan detects missing HSTS/CSP/XCTO/XFO + wildcard CORS + server version leak
    http_res = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.run_scan",
            "input": {
                "project_id": 20,
                "engagement_id": "eng-scan",
                "idempotency_key": "scan-http-1",
                "scan_kind": "http_headers",
            },
        },
    )
    assert http_res.status_code == 200, http_res.text
    http_out = http_res.json()["output"]
    rule_ids = {i["rule_id"] for i in http_out["issues"]}
    assert {"HDR-HSTS", "HDR-CSP", "HDR-CORS", "HDR-SERVER"}.issubset(rule_ids)
    assert http_out["hypotheses_recorded"] == len(http_out["issues"])

    # In-scope static Python AST SAST & secret scanner detects hardcoded PAT, eval(), shell=True & SQL interp
    sast_res = client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.run_scan",
            "input": {
                "project_id": 20,
                "engagement_id": "eng-scan",
                "idempotency_key": "scan-sast-1",
                "scan_kind": "static_sast",
                "files": {
                    "app/bad.py": (
                        "import subprocess\n"
                        "TOKEN = 'xgpu_pat_1234567890abcdef'\n"
                        "def run(x):\n"
                        "    q = f'SELECT * FROM t WHERE id = {x}'\n"
                        "    subprocess.run(x, shell=True)\n"
                        "    return eval(x)\n"
                    )
                },
            },
        },
    )
    assert sast_res.status_code == 200, sast_res.text
    sast_rules = {i["rule_id"] for i in sast_res.json()["output"]["issues"]}
    assert {"SEC-001", "SAST-SQLI", "SAST-SHELL", "SAST-EXEC"}.issubset(sast_rules)

    # ART04 invariant: SARIF export MUST exclude unconfirmed HYPOTHESIS records!
    sarif_before = client.post(
        "/operations/execute",
        json={"operation_name": "artex.export_sarif", "input": {"project_id": 20}},
    ).json()["output"]
    assert sarif_before["version"] == "2.1.0"
    assert sarif_before["runs"][0]["results"] == []

    # Validate one finding -> SARIF export now contains strictly that confirmed finding!
    fid = sast_res.json()["output"]["finding_ids"][0]
    client.post(
        "/operations/execute",
        json={
            "operation_name": "artex.validate_finding",
            "input": {"project_id": 20, "finding_id": fid, "reproduced": True, "raw_excerpt": "Confirmed RCE"},
        },
    )
    sarif_after = client.post(
        "/operations/execute",
        json={"operation_name": "artex.export_sarif", "input": {"project_id": 20}},
    ).json()["output"]
    assert len(sarif_after["runs"][0]["results"]) == 1
    assert sarif_after["runs"][0]["results"][0]["properties"]["finding_id"] == fid


def test_signed_alertmanager_webhook_rejects_forged_and_persists_valid_batch():
    secret = "webhook-hmac-secret-test"
    defense = PodArtexDefenseController(emitter_signing_secret=secret, owned_resources={"gpu-worker-2"})
    app = create_app(defense_controller=defense, _defer_startup_check=True)
    client = TestClient(app)

    # Missing / forged signature rejected with 403
    forged = client.post(
        "/webhooks/alerts",
        headers={"X-Artex-Signature": "forged-sig"},
        json={
            "project_id": 21,
            "source": "alertmanager",
            "alerts": [{"event_id": "am-1", "labels": {"alertname": "credential_leak", "instance": "gpu-worker-2"}}],
        },
    )
    assert forged.status_code == 403

    # Valid HMAC-signed Alertmanager batch succeeds in SHADOW mode
    sig = sign_event(secret, event_id="am-1", project_id=21, emitter_id="webhook:alertmanager", target_resource="gpu-worker-2")
    ok = client.post(
        "/webhooks/alerts",
        headers={"X-Artex-Signature": sig},
        json={
            "project_id": 21,
            "source": "alertmanager",
            "alerts": [
                {
                    "event_id": "am-1",
                    "labels": {"alertname": "credential_leak", "instance": "gpu-worker-2"},
                    "annotations": {"summary": "PAT leaked in container logs"},
                }
            ],
        },
    )
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["accepted"] == 1
    assert body["mode"] == "SHADOW"
    assert body["incidents"][0]["proposed_action"] == "revoke_credential"
