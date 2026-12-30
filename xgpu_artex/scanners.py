"""Real Deterministic Security Scanners & SARIF 2.1.0 Exporter for xgpu-artex (ADR-0001 / ART04).

All active/passive scans run strictly through `ArtexEngagementService.execute_action()` so scope
allowlists, SEC08 admission, budget caps, and the out-of-band emergency stop apply deterministically.
Every automated discovery is recorded ONLY as `FindingStatus.HYPOTHESIS` until independently validated.
"""

from __future__ import annotations

import ast
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from xgpu_artex.engagement import ArtexEngagementService
from xgpu_artex.findings import FindingRepository, FindingStatus

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC-001", "Hardcoded XGPU PAT or Bearer token", re.compile(r"xgpu_pat_[A-Za-z0-9_-]{12,}")),
    ("SEC-002", "Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("SEC-003", "Embedded Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-004", "Hardcoded password literal", re.compile(r"(?i)(?:password|passwd|api_secret)\s*=\s*['\"][^'\"]{8,}['\"]")),
)

_SQL_INTERP_RE = re.compile(r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.+\{[^}]+\}")

_REQUIRED_SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("strict-transport-security", "HDR-HSTS", "Missing Strict-Transport-Security (HSTS) header"),
    ("content-security-policy", "HDR-CSP", "Missing Content-Security-Policy (CSP) header"),
    ("x-content-type-options", "HDR-XCTO", "Missing X-Content-Type-Options: nosniff header"),
    ("x-frame-options", "HDR-XFO", "Missing X-Frame-Options clickjacking protection header"),
)


def _default_http_probe(url: str, timeout: float) -> tuple[int, dict[str, str]]:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "xgpu-artex-scanner/1.4"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}


def audit_http_headers(
    target_url: str,
    *,
    timeout: float = 5.0,
    probe: Callable[[str, float], tuple[int, dict[str, str]]] | None = None,
) -> dict[str, Any]:
    """Perform deterministic passive HTTP security header & CORS posture audit."""
    fetcher = probe or _default_http_probe
    status_code, headers = fetcher(target_url, timeout)
    norm_headers = {k.lower(): v for k, v in headers.items()}
    issues: list[dict[str, str]] = []

    for header_name, rule_id, message in _REQUIRED_SECURITY_HEADERS:
        if header_name not in norm_headers:
            issues.append({"rule_id": rule_id, "severity": "MEDIUM", "title": message})

    acao = norm_headers.get("access-control-allow-origin", "")
    acac = norm_headers.get("access-control-allow-credentials", "").lower()
    if acao.strip() == "*" and acac == "true":
        issues.append(
            {
                "rule_id": "HDR-CORS",
                "severity": "HIGH",
                "title": "Wildcard Access-Control-Allow-Origin combined with Allow-Credentials: true",
            }
        )
    if "server" in norm_headers and any(ch.isdigit() for ch in norm_headers["server"]):
        issues.append(
            {
                "rule_id": "HDR-SERVER",
                "severity": "LOW",
                "title": f"Server banner leaks version info: {norm_headers['server'][:80]}",
            }
        )
    return {"target_url": target_url, "status_code": status_code, "headers_checked": len(norm_headers), "issues": issues}


def audit_static_code(files: dict[str, str]) -> list[dict[str, Any]]:
    """Deterministic Python AST + regex SAST & secret scanner (zero external binaries required)."""
    issues: list[dict[str, Any]] = []
    for rel_path, content in files.items():
        for rule_id, title, pattern in _SECRET_PATTERNS:
            if pattern.search(content):
                issues.append({"rule_id": rule_id, "severity": "CRITICAL", "file": rel_path, "title": f"{title} in {rel_path}"})
        if _SQL_INTERP_RE.search(content):
            issues.append(
                {
                    "rule_id": "SAST-SQLI",
                    "severity": "HIGH",
                    "file": rel_path,
                    "title": f"Potential SQL string interpolation in {rel_path}",
                }
            )
        if rel_path.endswith(".py"):
            try:
                tree = ast.parse(content, filename=rel_path)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = _call_name(node.func)
                    if func_name in ("eval", "exec"):
                        issues.append(
                            {
                                "rule_id": "SAST-EXEC",
                                "severity": "HIGH",
                                "file": rel_path,
                                "line": getattr(node, "lineno", 1),
                                "title": f"Unsafe dynamic execution `{func_name}()` in {rel_path}:{getattr(node, 'lineno', 1)}",
                            }
                        )
                    elif func_name == "pickle.loads":
                        issues.append(
                            {
                                "rule_id": "SAST-PICKLE",
                                "severity": "HIGH",
                                "file": rel_path,
                                "line": getattr(node, "lineno", 1),
                                "title": f"Unsafe deserialization `pickle.loads()` in {rel_path}:{getattr(node, 'lineno', 1)}",
                            }
                        )
                    elif func_name.startswith("subprocess.") and any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords
                    ):
                        issues.append(
                            {
                                "rule_id": "SAST-SHELL",
                                "severity": "HIGH",
                                "file": rel_path,
                                "line": getattr(node, "lineno", 1),
                                "title": f"Subprocess invoked with shell=True in {rel_path}:{getattr(node, 'lineno', 1)}",
                            }
                        )
    return issues


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return ""


class ScopedSecurityScanner:
    """Runs deterministic HTTP/SAST scans strictly within an authorized EngagementRevision."""

    def __init__(
        self,
        *,
        engagement: ArtexEngagementService,
        findings: FindingRepository,
        http_probe: Callable[[str, float], tuple[int, dict[str, str]]] | None = None,
    ) -> None:
        self.engagement = engagement
        self.findings = findings
        self.http_probe = http_probe

    def run_scoped_scan(
        self,
        *,
        project_id: int,
        engagement_id: str,
        idempotency_key: str,
        scan_kind: str = "http_headers",
        target_url: str = "",
        files: dict[str, str] | None = None,
        record_hypotheses: bool = True,
    ) -> dict[str, Any]:
        rev = self.engagement._latest(engagement_id, project_id)
        if not target_url:
            if not rev.allowed_targets:
                raise ValueError("Engagement revision has no allowed targets")
            target_url = f"https://{rev.allowed_targets[0]}"
        elif "://" not in target_url:
            target_url = f"https://{target_url}"

        run, _created = self.engagement.start(
            engagement_id=engagement_id,
            project_id=project_id,
            idempotency_key=idempotency_key,
        )
        # Fail-closed scope, budget & emergency-stop enforcement BEFORE running any scanner!
        self.engagement.execute_action(
            run_id=run.run_id,
            target_url=target_url,
            action_name=f"scanner:{scan_kind}",
            cost_usd=0.002,
            tokens=50,
        )

        host = (urlparse(target_url).hostname or target_url).lower()
        if scan_kind == "http_headers":
            raw = audit_http_headers(target_url, probe=self.http_probe)
            issues = raw["issues"]
        elif scan_kind == "static_sast":
            if not files:
                raise ValueError("static_sast scan requires non-empty `files` mapping (path -> code)")
            issues = audit_static_code(files)
            raw = {"files_scanned": len(files), "issues": issues}
        else:
            raise ValueError(f"Unsupported scan_kind {scan_kind!r}; expected 'http_headers' or 'static_sast'")

        created_finding_ids: list[str] = []
        if record_hypotheses:
            for item in issues:
                hyp = self.findings.record_hypothesis(
                    project_id=project_id,
                    engagement_id=engagement_id,
                    engagement_revision=rev.revision,
                    asset_ref=host,
                    title=f"[{item['rule_id']}] {item['title']}",
                    declared_severity=item.get("severity", "MEDIUM"),
                )
                created_finding_ids.append(hyp.finding_id)

        return {
            "project_id": project_id,
            "engagement_id": engagement_id,
            "run_id": run.run_id,
            "scan_kind": scan_kind,
            "target_url": target_url,
            "issues_found": len(issues),
            "issues": issues,
            "hypotheses_recorded": len(created_finding_ids),
            "finding_ids": created_finding_ids,
            "detail": raw,
        }


def build_sarif_report(findings_repo: FindingRepository, *, project_id: int) -> dict[str, Any]:
    """Export ONLY validated findings (`CONFIRMED`/`FIXED`/`RETESTED`) in SARIF 2.1.0 format (ART04)."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}

    for f in findings_repo._findings.values():
        if f.project_id != project_id or f.status in (FindingStatus.HYPOTHESIS, FindingStatus.REJECTED):
            continue
        rule_id = f"ARTEX-{f.declared_severity}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f"ArtexValidated{f.declared_severity.title()}Finding",
                "shortDescription": {"text": f"Independently validated {f.declared_severity} security finding"},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.declared_severity, "warning"),
                "message": {"text": f"[{f.status.value.upper()}] {f.title} (asset: {f.asset_ref})"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.asset_ref}}}],
                "properties": {
                    "finding_id": f.finding_id,
                    "engagement_id": f.engagement_id,
                    "status": f.status.value,
                    "validated_by": f.validated_by,
                    "evidence_digests": [e.artifact_digest for e in f.evidence],
                    "data_only": True,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "xgpu-artex",
                        "informationUri": "https://github.com/TBS093A/xgpu-plugin-artex",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
