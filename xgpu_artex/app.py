"""FastAPI HTTP service for the out-of-process xgpu-artex plugin (A1/A2, PLG01-PLG04, Red/Blue Swarm)."""

from __future__ import annotations

import json
import os
import re
import secrets
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from xgpu_artex import __version__
from xgpu_artex.delegation import (
    DelegationAuthError,
    extract_bearer_token,
    is_delegation_secret_required,
    is_insecure_dev_mode,
    require_delegation_secret_on_startup,
    resolve_delegation_secret,
    verify_delegation_token,
)
from xgpu_artex.engagement import ArtexEngagementService, EngagementScopeError
from xgpu_artex.findings import FindingRepository
from xgpu_artex.harness_bridge import (
    HarnessCapabilityPort,
    HttpHarnessCapabilityBridge,
    NullHarnessBridge,
)
from xgpu_artex.pod_defense import (
    DefensePolicyError,
    PodArtexDefenseController,
    SignedTelemetryEvent,
)
from xgpu_artex.remediation import BlueTeamRemediator, ingest_signed_otel_alert
from xgpu_artex.scanners import ScopedSecurityScanner, build_sarif_report
from xgpu_artex.store import ArtexStore
from xgpu_artex.swarm import SecuritySwarmOrchestrator

MANIFEST_PATH = Path(__file__).resolve().parent.parent / "plugin.manifest.json"


class OperationExecuteRequest(BaseModel):
    operation_id: str = Field(default="", max_length=64)
    operation_name: str = Field(min_length=3, max_length=128)
    input: dict[str, Any] = Field(default_factory=dict)


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _ok(step: str, output: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "SUCCEEDED",
        "progress": 1.0,
        "steps": [{"name": step, "status": "SUCCEEDED"}],
        "output": output,
    }


def _configured_emitter_secret() -> str | None:
    return (os.getenv("XGPU_ARTEX_EMITTER_SECRET") or "").strip() or None


def _check_startup(delegation_secret: str | None) -> None:
    """Fail closed: delegation secret and emitter secret are required unless the dev mode is explicit."""
    require_delegation_secret_on_startup(delegation_secret)
    if _configured_emitter_secret() is None and not is_insecure_dev_mode():
        raise RuntimeError("XGPU_ARTEX_EMITTER_SECRET must be set (signs Pod-Artex telemetry events)")


def _emitter_signing_secret() -> str:
    return _configured_emitter_secret() or secrets.token_urlsafe(32)


def _build_optional_harness_bridge() -> HarnessCapabilityPort:
    core_url = (os.getenv("XGPU_CORE_URL") or "").strip()
    core_token = (os.getenv("XGPU_CORE_TOKEN") or "").strip()
    if core_url and core_token:
        return HttpHarnessCapabilityBridge(core_url=core_url, core_token=core_token)
    harness_url = (os.getenv("XGPU_HARNESS_URL") or "").strip()
    if harness_url:
        return HttpHarnessCapabilityBridge(
            harness_url=harness_url,
            delegation_token=(os.getenv("XGPU_HARNESS_DELEGATION_TOKEN") or "").strip(),
        )
    return NullHarnessBridge()


def _serialize_finding(f: Any) -> dict[str, Any]:
    return {
        "finding_id": f.finding_id,
        "project_id": f.project_id,
        "engagement_id": f.engagement_id,
        "engagement_revision": f.engagement_revision,
        "asset_ref": f.asset_ref,
        "title": f.title,
        "declared_severity": f.declared_severity,
        "status": f.status.value,
        "validated_by": f.validated_by,
        "evidence_count": len(f.evidence),
    }


def _build_handlers(
    eng: ArtexEngagementService,
    findings: FindingRepository,
    defense: PodArtexDefenseController,
    swarm: SecuritySwarmOrchestrator,
    remediator: BlueTeamRemediator,
    scanner: ScopedSecurityScanner,
    store: ArtexStore,
) -> dict[str, Callable[[dict[str, Any]], dict[str, Any]]]:
    def _plan(inp: dict[str, Any]) -> dict[str, Any]:
        targets = tuple(str(t) for t in inp["allowed_targets"])
        rev = eng.plan_revision(
            engagement_id=str(inp["engagement_id"]),
            project_id=int(inp["project_id"]),
            owner=str(inp.get("owner", "operator")),
            allowed_targets=targets,
            artifact_digest=str(inp.get("artifact_digest", "sha256:" + "0" * 64)),
            max_cost_usd=float(inp.get("max_cost_usd", 2.0)),
            max_tokens=int(inp.get("max_tokens", 50_000)),
        )
        return _ok(
            "plan_revision",
            {
                "engagement_id": rev.engagement_id,
                "revision": rev.revision,
                "project_id": rev.project_id,
                "allowed_targets": list(rev.allowed_targets),
                "authorized_by": rev.authorized_by,
            },
        )

    def _authorize(inp: dict[str, Any]) -> dict[str, Any]:
        eid = str(inp["engagement_id"])
        pid = int(inp["project_id"])
        latest = eng._latest(eid, pid)
        rev_num = int(inp.get("revision") or latest.revision)
        rev = eng.authorize_revision(
            engagement_id=eid,
            revision=rev_num,
            approver=str(inp.get("approver") or "security-lead"),
        )
        admitted = False
        if bool(inp.get("admit_artifact", True)):
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", rev.artifact_digest):
                raise ValueError(f"SEC08 requires a pinned sha256:<64-hex> digest, got {rev.artifact_digest!r}")
            eng.approve_artifact(project_id=pid, artifact_digest=rev.artifact_digest)
            admitted = True
        return _ok(
            "authorize_revision",
            {
                "engagement_id": rev.engagement_id,
                "revision": rev.revision,
                "authorized_by": rev.authorized_by,
                "artifact_admitted": admitted,
                "allowed_targets": list(rev.allowed_targets),
            },
        )

    def _list_engagements(inp: dict[str, Any]) -> dict[str, Any]:
        pid = int(inp["project_id"])
        items = []
        for history in eng._revisions.values():
            rev = history[-1]
            if rev.project_id != pid:
                continue
            items.append(
                {
                    "engagement_id": rev.engagement_id,
                    "revision": rev.revision,
                    "owner": rev.owner,
                    "authorized_by": rev.authorized_by or "PENDING",
                    "allowed_targets": list(rev.allowed_targets),
                    "max_cost_usd": rev.max_cost_usd,
                }
            )
        return _ok("list_engagements", {"items": items})

    def _start(inp: dict[str, Any]) -> dict[str, Any]:
        run, created = eng.start(
            engagement_id=str(inp["engagement_id"]),
            project_id=int(inp["project_id"]),
            idempotency_key=str(inp["idempotency_key"]),
        )
        return _ok(
            "start_engagement",
            {
                "created": created,
                "run_id": run.run_id,
                "engagement_id": run.engagement_id,
                "revision": run.revision,
                "state": run.state.value,
            },
        )

    def _status(inp: dict[str, Any]) -> dict[str, Any]:
        eid = str(inp["engagement_id"])
        project_id = int(inp["project_id"])
        rev = eng._latest(eid, project_id)
        runs = [
            {
                "run_id": r.run_id,
                "revision": r.revision,
                "state": r.state.value,
                "cost_usd": r.cost_usd,
                "tokens_used": r.tokens_used,
                "actions_count": len(r.executed_actions),
            }
            for r in eng._runs.values()
            if r.engagement_id == eid and r.project_id == project_id
        ]
        matching_findings = [
            f for f in findings._findings.values() if f.engagement_id == eid and f.project_id == project_id
        ]
        return _ok(
            "inspect_status",
            {
                "engagement_id": eid,
                "latest_revision": rev.revision,
                "authorized_by": rev.authorized_by,
                "allowed_targets": list(rev.allowed_targets),
                "runs": runs,
                "findings_count": len(matching_findings),
            },
        )

    def _stop(inp: dict[str, Any]) -> dict[str, Any]:
        eid = str(inp["engagement_id"])
        project_id = int(inp["project_id"])
        stopped_runs: list[str] = []
        if inp.get("run_id"):
            run = eng.emergency_stop(run_id=str(inp["run_id"]))
            stopped_runs.append(run.run_id)
        else:
            for r in list(eng._runs.values()):
                if r.engagement_id == eid and r.project_id == project_id:
                    eng.emergency_stop(run_id=r.run_id)
                    stopped_runs.append(r.run_id)
        return _ok("emergency_stop", {"engagement_id": eid, "stopped_run_ids": stopped_runs})

    def _launch_swarm(inp: dict[str, Any]) -> dict[str, Any]:
        out = swarm.launch_swarm(
            project_id=int(inp["project_id"]),
            engagement_id=str(inp["engagement_id"]),
            idempotency_key=str(inp["idempotency_key"]),
            team=str(inp.get("team") or "purple"),
            model=str(inp.get("model") or "qwen2.5-1.5b-gguf"),
            kb_id=str(inp["kb_id"]) if inp.get("kb_id") else None,
            tasks=list(inp.get("tasks") or []) or None,
            record_hypotheses=bool(inp.get("record_hypotheses", True)),
        )
        return _ok("launch_swarm", out)

    def _list_swarms(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "list_swarms",
            {
                "items": swarm.list_swarms(
                    project_id=int(inp["project_id"]),
                    engagement_id=str(inp["engagement_id"]) if inp.get("engagement_id") else None,
                )
            },
        )

    def _inspect_swarm(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "inspect_swarm",
            store.get_swarm(swarm_id=str(inp["swarm_id"]), project_id=int(inp["project_id"])),
        )

    def _blue_remediate(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "blue_remediate",
            remediator.remediate_finding(
                project_id=int(inp["project_id"]),
                finding_id=str(inp["finding_id"]),
                file_path=str(inp.get("file_path") or "app/handler.py"),
                vulnerable_snippet=str(inp.get("vulnerable_snippet") or ""),
                reproducer_pattern=str(inp.get("reproducer_pattern") or ""),
                model=str(inp.get("model") or "qwen2.5-1.5b-gguf"),
                kb_id=str(inp["kb_id"]) if inp.get("kb_id") else None,
                validator_id=str(inp.get("validator_id") or "artex-blue-remediator"),
            ),
        )

    def _list_remediations(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "list_remediations",
            {
                "items": store.list_remediations(
                    project_id=int(inp["project_id"]),
                    finding_id=str(inp["finding_id"]) if inp.get("finding_id") else None,
                )
            },
        )

    def _run_scan(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "run_scan",
            scanner.run_scoped_scan(
                project_id=int(inp["project_id"]),
                engagement_id=str(inp["engagement_id"]),
                idempotency_key=str(inp["idempotency_key"]),
                scan_kind=str(inp.get("scan_kind") or "http_headers"),
                target_url=str(inp.get("target_url") or ""),
                files=dict(inp.get("files") or {}) or None,
                record_hypotheses=bool(inp.get("record_hypotheses", True)),
            ),
        )

    def _export_sarif(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok("export_sarif", build_sarif_report(findings, project_id=int(inp["project_id"])))

    def _ingest_otel_alert(inp: dict[str, Any]) -> dict[str, Any]:
        return _ok(
            "ingest_otel_alert",
            ingest_signed_otel_alert(
                defense=defense,
                store=store,
                project_id=int(inp["project_id"]),
                source=str(inp.get("source") or "otel"),
                event_type=str(inp["event_type"]),
                target_resource=str(inp["target_resource"]),
                signature=str(inp["signature"]),
                emitter_id=str(inp["emitter_id"]) if inp.get("emitter_id") else None,
                event_id=str(inp["event_id"]) if inp.get("event_id") else None,
                source_ip=str(inp["source_ip"]) if inp.get("source_ip") else None,
                detail=str(inp.get("detail") or ""),
            ),
        )

    def _list_findings(inp: dict[str, Any]) -> dict[str, Any]:
        pid = int(inp["project_id"])
        eid = str(inp["engagement_id"]) if inp.get("engagement_id") else None
        items = [
            _serialize_finding(f)
            for f in findings._findings.values()
            if f.project_id == pid and (eid is None or f.engagement_id == eid)
        ]
        return _ok("list_findings", {"items": items})

    def _record_hypothesis(inp: dict[str, Any]) -> dict[str, Any]:
        pid = int(inp["project_id"])
        eid = str(inp["engagement_id"])
        rev = eng._latest(eid, pid)
        f = findings.record_hypothesis(
            project_id=pid,
            engagement_id=eid,
            engagement_revision=rev.revision,
            asset_ref=str(inp["asset_ref"]),
            title=str(inp["title"]),
            declared_severity=str(inp.get("declared_severity") or "MEDIUM"),
        )
        return _ok("record_hypothesis", _serialize_finding(f))

    def _validate_finding(inp: dict[str, Any]) -> dict[str, Any]:
        f = findings.validate(
            finding_id=str(inp["finding_id"]),
            validator_id=str(inp.get("validator_id") or "independent-validator"),
            reproduced=bool(inp.get("reproduced", True)),
            raw_excerpt=str(inp.get("raw_excerpt") or ""),
            secrets_to_redact=tuple(str(s) for s in (inp.get("secrets_to_redact") or ())),
        )
        return _ok("validate_finding", _serialize_finding(f))

    def _list_incidents(inp: dict[str, Any]) -> dict[str, Any]:
        pid = int(inp["project_id"])
        stored = {row["incident_id"]: row for row in store.list_incidents(project_id=pid)}
        for inc in defense._incidents_by_dedup.values():
            if inc.project_id == pid and inc.incident_id not in stored:
                stored[inc.incident_id] = {
                    "incident_id": inc.incident_id,
                    "project_id": inc.project_id,
                    "source": inc.source_emitter,
                    "severity": inc.severity,
                    "target_resource": inc.target_resource,
                    "source_ip": inc.source_ip or "",
                    "proposed_action": inc.proposed_action.value,
                    "defense_mode": defense.mode.value,
                    "status": "SHADOW_TRIAGED" if defense.mode.value == "SHADOW" else "OPEN",
                }
        return _ok("list_incidents", {"items": list(stored.values())})

    return {
        "artex.plan": _plan,
        "artex.authorize": _authorize,
        "artex.list_engagements": _list_engagements,
        "artex.start": _start,
        "artex.status": _status,
        "artex.stop": _stop,
        "artex.launch_swarm": _launch_swarm,
        "artex.list_swarms": _list_swarms,
        "artex.inspect_swarm": _inspect_swarm,
        "artex.list_findings": _list_findings,
        "artex.record_hypothesis": _record_hypothesis,
        "artex.validate_finding": _validate_finding,
        "artex.blue_remediate": _blue_remediate,
        "artex.list_remediations": _list_remediations,
        "artex.run_scan": _run_scan,
        "artex.export_sarif": _export_sarif,
        "artex.ingest_otel_alert": _ingest_otel_alert,
        "artex.list_incidents": _list_incidents,
    }


def create_app(
    *,
    engagement_service: ArtexEngagementService | None = None,
    findings_repo: FindingRepository | None = None,
    defense_controller: PodArtexDefenseController | None = None,
    store: ArtexStore | None = None,
    harness_bridge: HarnessCapabilityPort | None = None,
    delegation_secret: str | None = None,
    _defer_startup_check: bool = False,
) -> FastAPI:
    if not _defer_startup_check:
        _check_startup(delegation_secret)
    manifest_doc = load_manifest()
    eng = engagement_service or ArtexEngagementService()
    findings = findings_repo or FindingRepository()
    defense = defense_controller or PodArtexDefenseController(
        emitter_signing_secret=_emitter_signing_secret(),
        owned_resources=set(),
    )
    db_store = store or ArtexStore(os.getenv("XGPU_ARTEX_DB_PATH") or ":memory:")
    bridge = harness_bridge or _build_optional_harness_bridge()
    swarm_orch = SecuritySwarmOrchestrator(
        engagement=eng,
        findings=findings,
        store=db_store,
        harness=bridge,
    )
    remediator = BlueTeamRemediator(findings=findings, store=db_store, harness=bridge)
    scanner = ScopedSecurityScanner(engagement=eng, findings=findings)
    handlers = _build_handlers(eng, findings, defense, swarm_orch, remediator, scanner, db_store)

    op_scopes = {
        op["name"]: tuple(op.get("required_scopes") or ())
        for op in manifest_doc.get("operations", [])
    }

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        _check_startup(delegation_secret)
        yield

    app = FastAPI(title="xgpu-artex", version=__version__, lifespan=_lifespan)
    app.state.engagement_service = eng
    app.state.findings_repo = findings
    app.state.defense_controller = defense
    app.state.store = db_store
    app.state.swarm_orchestrator = swarm_orch
    app.state.remediator = remediator
    app.state.scanner = scanner

    def _enforce_delegation(
        authorization: str | None,
        *,
        required_scopes: tuple[str, ...],
        project_id: int | None = None,
    ) -> None:
        secret = resolve_delegation_secret(delegation_secret)
        if secret is None:
            if is_delegation_secret_required():
                raise HTTPException(status_code=503, detail="Delegation secret is required in production")
            return
        token = extract_bearer_token(authorization)
        if not token:
            raise HTTPException(status_code=401, detail="Missing Bearer delegation token")
        try:
            verify_delegation_token(
                token,
                secret=secret,
                expected_audience=manifest_doc["id"],
                expected_project_id=project_id,
                required_scopes=required_scopes,
            )
        except DelegationAuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "plugin_id": manifest_doc["id"], "version": __version__}

    @app.get("/manifest")
    def manifest() -> dict[str, Any]:
        return manifest_doc

    @app.post("/webhooks/alerts")
    def ingest_alert_webhook(
        payload: dict[str, Any],
        x_artex_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Signed webhook for Prometheus Alertmanager, Loki Ruler, Falco & OTel alert batches (POD01)."""
        project_id = int(payload["project_id"])
        source = str(payload.get("source") or "alertmanager")
        alerts = payload.get("alerts")
        if not isinstance(alerts, list) or not alerts:
            raise HTTPException(status_code=422, detail="Webhook payload requires a non-empty `alerts` list")
        triaged: list[dict[str, Any]] = []
        for idx, alert in enumerate(alerts):
            labels = alert.get("labels") or {}
            annotations = alert.get("annotations") or {}
            sig = str(alert.get("signature") or x_artex_signature or "")
            if not sig:
                raise HTTPException(status_code=403, detail="Missing HMAC signature (X-Artex-Signature or alert.signature)")
            try:
                doc = ingest_signed_otel_alert(
                    defense=defense,
                    store=db_store,
                    project_id=project_id,
                    source=source,
                    event_type=str(alert.get("event_type") or labels.get("alertname") or "anomalous_egress"),
                    target_resource=str(alert.get("target_resource") or labels.get("instance") or labels.get("pod") or "unknown"),
                    source_ip=alert.get("source_ip") or labels.get("source_ip"),
                    detail=str(alert.get("detail") or annotations.get("summary") or annotations.get("description") or ""),
                    event_id=str(alert.get("event_id") or f"wh-{idx + 1}"),
                    emitter_id=str(alert.get("emitter_id") or f"webhook:{source}"),
                    signature=sig,
                )
            except DefensePolicyError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            triaged.append(doc)
        return {"accepted": len(triaged), "mode": defense.mode.value, "incidents": triaged}

    @app.post("/operations/execute")
    def execute_operation(
        body: OperationExecuteRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        op = body.operation_name
        inp = body.input or {}
        pid = int(inp["project_id"]) if inp.get("project_id") is not None else None
        _enforce_delegation(authorization, required_scopes=op_scopes.get(op, ()), project_id=pid)

        handler = handlers.get(op)
        if handler is None:
            raise HTTPException(status_code=404, detail=f"Unsupported operation: {op}")
        try:
            return handler(inp)
        except (EngagementScopeError, DefensePolicyError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/capabilities/{capability_name}")
    def invoke_capability(
        capability_name: str,
        payload: dict[str, Any] | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        body = payload or {}
        pid = int(body["project_id"]) if body.get("project_id") is not None else None
        cap_required = {
            "artex.engagement.status": ("artex:read",),
            "pod.defense.triage": ("pod:triage",),
        }
        _enforce_delegation(
            authorization,
            required_scopes=cap_required.get(capability_name, ("artex:read",)),
            project_id=pid,
        )
        if capability_name == "artex.engagement.status":
            eid = str(body["engagement_id"])
            project_id = int(body["project_id"])
            try:
                rev = eng._latest(eid, project_id)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return {
                "engagement_id": eid,
                "revision": rev.revision,
                "authorized_by": rev.authorized_by,
                "allowed_targets": list(rev.allowed_targets),
            }
        if capability_name == "pod.defense.triage":
            try:
                event = SignedTelemetryEvent(
                    event_id=str(body["event_id"]),
                    project_id=int(body["project_id"]),
                    emitter_id=str(body["emitter_id"]),
                    signature=str(body["signature"]),
                    event_type=str(body["event_type"]),
                    source_ip=body.get("source_ip"),
                    target_resource=str(body["target_resource"]),
                    detail=str(body.get("detail", "")),
                    occurred_at=datetime.now(UTC),
                )
                incident, created = defense.ingest_and_triage(event)
                return {
                    "created": created,
                    "incident_id": incident.incident_id,
                    "severity": incident.severity,
                    "proposed_action": incident.proposed_action.value,
                    "target_resource": incident.target_resource,
                }
            except DefensePolicyError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
        raise HTTPException(status_code=404, detail=f"Unknown capability: {capability_name}")

    return app


app = create_app(_defer_startup_check=True)
