"""Optional PLG03 bridges to xgpu-harness (RAG + Core LLM routing) and xgpu-infra (consumer=artex targets).

ADR-0001 isolation invariant:
- xgpu-harness is STRICTLY OPTIONAL. When unconfigured or unreachable, NullHarnessBridge provides
  clean deterministic behavior while keeping ScopeRevision, SEC08 admission, Findings, Pod-Artex,
  and the out-of-band kill switch 100% intact inside xgpu-artex.
- Never reads Harness or Infra databases or tfstate; communicates solely via PLG03 HTTP capabilities.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Protocol


class HarnessCapabilityPort(Protocol):
    """Optional cross-module DRY port consuming xgpu-harness PLG03 capabilities."""

    def query_rag(self, *, project_id: int, query: str, kb_id: str | None = None, top_k: int = 3) -> list[dict[str, Any]]: ...

    def route_llm(
        self,
        *,
        project_id: int,
        model: str,
        messages: list[dict[str, str]],
        ref_id: str = "",
    ) -> dict[str, Any]: ...


class NullHarnessBridge:
    """Standalone fallback when xgpu-harness is not attached (ADR-0001 isolation)."""

    def query_rag(self, *, project_id: int, query: str, kb_id: str | None = None, top_k: int = 3) -> list[dict[str, Any]]:
        return []

    def route_llm(
        self,
        *,
        project_id: int,
        model: str,
        messages: list[dict[str, str]],
        ref_id: str = "",
    ) -> dict[str, Any]:
        prompt = " ".join(m.get("content", "") for m in messages if m.get("role") == "user").strip()
        return {
            "model": model or "standalone-deterministic",
            "provider": "artex-standalone",
            "content": f"[artex-standalone] Scoped security check executed: {prompt[:200]}",
            "total_tokens": max(20, len(prompt.split()) * 2),
            "cost_usd": 0.001,
            "cache_hit": False,
        }


class HttpHarnessCapabilityBridge:
    """PLG03 HTTP client reusing Harness `harness.rag.query` & `harness.llm.route` with consumer='artex'.

    Supports both Core's sanctioned PLG03 proxy (`POST {core_url}/plugins/xgpu-harness/capabilities/{cap}`)
    and direct plugin URL (`harness_url`) for isolated tests.
    """

    def __init__(
        self,
        *,
        harness_url: str = "",
        delegation_token: str = "",
        core_url: str = "",
        core_token: str = "",
        timeout: float = 60.0,
    ) -> None:
        self.harness_url = harness_url.rstrip("/")
        self.delegation_token = delegation_token.strip()
        self.core_url = core_url.rstrip("/")
        self.core_token = core_token.strip()
        self.timeout = timeout

    def _call(self, capability: str, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.core_url and self.core_token:
            url = f"{self.core_url}/plugins/xgpu-harness/capabilities/{capability}"
            headers["Authorization"] = f"Bearer {self.core_token}"
            body: dict[str, Any] = {"project_id": payload.get("project_id"), "payload": payload}
        else:
            url = f"{self.harness_url}/capabilities/{capability}"
            if self.delegation_token:
                headers["Authorization"] = f"Bearer {self.delegation_token}"
            body = payload
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("output") if isinstance(data, dict) and "output" in data else data

    def query_rag(self, *, project_id: int, query: str, kb_id: str | None = None, top_k: int = 3) -> list[dict[str, Any]]:
        try:
            body: dict[str, Any] = {"project_id": project_id, "query": query, "top_k": top_k}
            if kb_id:
                body["kb_id"] = kb_id
            data = self._call("harness.rag.query", body)
            return list(data.get("hits") or [])
        except (urllib.error.URLError, urllib.error.HTTPError):
            return []

    def route_llm(
        self,
        *,
        project_id: int,
        model: str,
        messages: list[dict[str, str]],
        ref_id: str = "",
    ) -> dict[str, Any]:
        return self._call(
            "harness.llm.route",
            {
                "project_id": project_id,
                "model": model,
                "messages": messages,
                "consumer": "artex",
                "ref_id": ref_id,
            },
        )
