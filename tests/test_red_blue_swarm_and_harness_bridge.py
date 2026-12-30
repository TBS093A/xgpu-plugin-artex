"""Tests for Artex Red/Blue Security Swarm, optional Harness PLG03 DRY bridge & ADR-0001 isolation."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from xgpu_artex.app import create_app
from xgpu_artex.engagement import ArtexEngagementService
from xgpu_artex.harness_bridge import HttpHarnessCapabilityBridge
from xgpu_artex.store import ArtexStore


def _make_mock_harness_server() -> tuple[ThreadingHTTPServer, str, list[str]]:
    called: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            called.append(self.path)
            if self.path == "/capabilities/harness.rag.query":
                payload = {
                    "hits": [
                        {
                            "kb_id": "kb-sec",
                            "title": "OWASP SSRF Playbook",
                            "score": 4.2,
                            "text": "Verify metadata endpoint 169.254.169.254 is egress-blocked on lab hosts.",
                        }
                    ]
                }
            elif self.path == "/capabilities/harness.llm.route":
                assert body["consumer"] == "artex"
                payload = {
                    "model": body["model"],
                    "provider": "xgpu-core-serving",
                    "content": f"[Harness Core LLM {body['model']}] Analyzed target with OWASP playbook.",
                    "total_tokens": 150,
                    "cost_usd": 0.002,
                    "cache_hit": False,
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", called


def test_purple_swarm_reuses_harness_rag_and_llm_while_enforcing_scope_and_hypothesis_rule(tmp_path: Path):
    srv, harness_url, called = _make_mock_harness_server()
    db_file = tmp_path / "artex.sqlite"
    try:
        eng = ArtexEngagementService()
        digest = "sha256:" + "a" * 64
        eng.approve_artifact(project_id=5, artifact_digest=digest)
        store = ArtexStore(db_file)
        bridge = HttpHarnessCapabilityBridge(harness_url=harness_url)
        client = TestClient(create_app(engagement_service=eng, store=store, harness_bridge=bridge, _defer_startup_check=True))

        # 1. Plan & authorize engagement pinned to lab-target.internal
        r = client.post(
            "/operations/execute",
            json={
                "operation_name": "artex.plan",
                "input": {
                    "engagement_id": "eng-purple-1",
                    "project_id": 5,
                    "allowed_targets": ["lab-target.internal"],
                    "artifact_digest": digest,
                },
            },
        )
        assert r.status_code == 200, r.text
        auth = client.post(
            "/operations/execute",
            json={"operation_name": "artex.authorize", "input": {"engagement_id": "eng-purple-1", "project_id": 5, "approver": "ciso"}},
        )
        assert auth.status_code == 200, auth.text

        # 2. Out-of-scope swarm task MUST be blocked BEFORE calling Harness or starting a run
        blocked = client.post(
            "/operations/execute",
            json={
                "operation_name": "artex.launch_swarm",
                "input": {
                    "engagement_id": "eng-purple-1",
                    "project_id": 5,
                    "idempotency_key": "bad-scope",
                    "team": "red",
                    "tasks": [{"target_url": "https://prod.unauthorized.example", "action_name": "scan"}],
                },
            },
        )
        assert blocked.status_code == 403
        assert called == []

        # 3. Authorized Purple-Team swarm calls Harness RAG + Core LLM and records Red findings ONLY as HYPOTHESIS
        sw = client.post(
            "/operations/execute",
            json={
                "operation_name": "artex.launch_swarm",
                "input": {
                    "engagement_id": "eng-purple-1",
                    "project_id": 5,
                    "idempotency_key": "run-purple-1",
                    "team": "purple",
                    "model": "qwen2.5-1.5b-gguf",
                    "kb_id": "kb-sec",
                },
            },
        )
        assert sw.status_code == 200, sw.text
        out = sw.json()["output"]
        assert out["status"] == "COMPLETED"
        assert out["tasks_completed"] == 3  # 2 red + 1 blue
        assert out["hypotheses_recorded"] == 2
        assert "/capabilities/harness.rag.query" in called
        assert "/capabilities/harness.llm.route" in called

        # 4. Findings are HYPOTHESIS until independently validated with secret redaction
        flist = client.post("/operations/execute", json={"operation_name": "artex.list_findings", "input": {"project_id": 5}}).json()["output"]["items"]
        assert len(flist) == 2
        assert all(f["status"] == "hypothesis" for f in flist)

        val = client.post(
            "/operations/execute",
            json={
                "operation_name": "artex.validate_finding",
                "input": {
                    "project_id": 5,
                    "finding_id": flist[0]["finding_id"],
                    "reproduced": True,
                    "raw_excerpt": "HTTP 200 token=supersecret123",
                    "secrets_to_redact": ["supersecret123"],
                },
            },
        )
        assert val.status_code == 200
        assert val.json()["output"]["status"] == "confirmed"

        # 5. List engagements, swarms & pod incidents + verify SQLite durability across reopen
        assert client.post("/operations/execute", json={"operation_name": "artex.list_engagements", "input": {"project_id": 5}}).status_code == 200
        assert client.post("/operations/execute", json={"operation_name": "artex.list_swarms", "input": {"project_id": 5}}).status_code == 200
        assert client.post("/operations/execute", json={"operation_name": "artex.list_incidents", "input": {"project_id": 5}}).status_code == 200

        store.close()
        reopened = ArtexStore(db_file)
        assert len(reopened.list_swarms(project_id=5)) == 1
        reopened.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_artex_runs_standalone_without_harness_adr0001():
    client = TestClient(create_app(_defer_startup_check=True))
    digest = "sha256:" + "b" * 64

    client.post(
        "/operations/execute",
        json={"operation_name": "artex.plan", "input": {"engagement_id": "eng-solo", "project_id": 2, "allowed_targets": ["box.lab"], "artifact_digest": digest}},
    )
    # Operator authorize admits valid sha256 pinned digest cleanly
    auth = client.post(
        "/operations/execute",
        json={"operation_name": "artex.authorize", "input": {"engagement_id": "eng-solo", "project_id": 2}},
    )
    assert auth.status_code == 200 and auth.json()["output"]["artifact_admitted"] is True

    res = client.post(
        "/operations/execute",
        json={"operation_name": "artex.launch_swarm", "input": {"engagement_id": "eng-solo", "project_id": 2, "idempotency_key": "solo-1", "team": "blue"}},
    )
    assert res.status_code == 200, res.text
    assert res.json()["output"]["tasks_completed"] == 1
    assert "artex-standalone" in res.json()["output"]["tasks"][0]["output_text"]

    # Unpinned tag digest is rejected with 422 on authorize
    client.post(
        "/operations/execute",
        json={"operation_name": "artex.plan", "input": {"engagement_id": "eng-bad", "project_id": 2, "allowed_targets": ["box.lab"], "artifact_digest": "latest"}},
    )
    bad = client.post(
        "/operations/execute",
        json={"operation_name": "artex.authorize", "input": {"engagement_id": "eng-bad", "project_id": 2}},
    )
    assert bad.status_code == 422
