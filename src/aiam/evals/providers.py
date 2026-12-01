"""Model providers for behavioral evaluation. All speak the OpenAI-compatible chat completions API."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

import httpx


class ProviderError(RuntimeError):
    pass


class Provider:
    name: str
    model: str

    def complete(self, messages: list[dict[str, str]]) -> str:
        raise NotImplementedError

    def describe(self) -> str:
        return f"{self.name}:{self.model}"


class ChatCompletionsProvider(Provider):
    def __init__(self, name: str, base_url: str, model: str, auth: Callable[[], dict[str, str]], params: dict[str, Any] | None = None, timeout: float = 120.0, max_retries: int = 4):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._auth = auth
        self.params = params or {}
        self.timeout = timeout
        self.max_retries = max_retries

    def complete(self, messages: list[dict[str, str]]) -> str:
        body = {"model": self.model, "messages": messages, **self.params}
        delay = 2.0
        last = ""
        for attempt in range(self.max_retries + 1):
            try:
                resp = httpx.post(f"{self.base_url}/chat/completions", json=body, headers={**self._auth(), "Content-Type": "application/json"}, timeout=self.timeout)
            except httpx.HTTPError as exc:
                last = str(exc)
            else:
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        return data["choices"][0]["message"]["content"] or ""
                    except (ValueError, KeyError, IndexError, TypeError) as exc:
                        raise ProviderError(f"{self.name}: unexpected response shape ({exc}): {resp.text[:200]}") from exc
                last = f"HTTP {resp.status_code}: {resp.text[:300]}"
                if resp.status_code not in (408, 409, 429, 500, 502, 503, 504):
                    raise ProviderError(f"{self.name}: {last}")
                retry_after = resp.headers.get("retry-after")
                if retry_after and retry_after.isdigit():
                    delay = max(delay, float(retry_after))
            if attempt < self.max_retries:
                time.sleep(delay)
                delay = min(delay * 2, 30)
        raise ProviderError(f"{self.name}: giving up after retries: {last}")


class _AzureCliToken:
    """Entra ID token for Azure OpenAI from the Azure CLI (works locally and after azure/login in Actions)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires = 0.0

    def __call__(self) -> dict[str, str]:
        with self._lock:
            if self._token is None or time.time() > self._expires - 300:
                az = shutil.which("az") or shutil.which("az.cmd")
                if not az:
                    raise ProviderError("azure-openai: install the Azure CLI and run `az login` (or azure/login in Actions) for Entra ID auth")
                out = subprocess.run([az, "account", "get-access-token", "--resource", "https://cognitiveservices.azure.com", "-o", "json"], capture_output=True, text=True)
                if out.returncode != 0:
                    raise ProviderError(f"azure-openai: az account get-access-token failed: {out.stderr.strip()}")
                data = json.loads(out.stdout)
                self._token = data["accessToken"]
                self._expires = float(data.get("expires_on") or time.time() + 1800)
            return {"Authorization": f"Bearer {self._token}"}


def _params_from_env() -> dict[str, Any]:
    raw = os.environ.get("AIAM_EVAL_PARAMS")
    return json.loads(raw) if raw else {}


def make_provider(name: str, model: str | None = None) -> Provider:
    """Build the eval model provider.

    Only Azure OpenAI with Microsoft Entra ID is supported: locally via `az login`, in GitHub
    Actions via OIDC `azure/login` with a federated credential that holds only the
    "Cognitive Services OpenAI User" role. GitHub Models was retired on 2026-07-30.
    """
    params = _params_from_env()
    if name == "azure-openai":
        endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT")
        deployment = model or os.environ.get("AZURE_OPENAI_DEPLOYMENT")
        if not endpoint or not deployment:
            raise ProviderError("azure-openai: set AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_DEPLOYMENT (or --model)")
        return ChatCompletionsProvider("azure-openai", endpoint.rstrip("/") + "/openai/v1", deployment, _AzureCliToken(), params)
    raise ProviderError(f"unknown provider {name!r} (expected azure-openai)")


class CachingProvider(Provider):
    """Content-addressed response cache, so re-running an unchanged case costs nothing."""

    def __init__(self, inner: Provider, cache_dir: Path):
        self.inner = inner
        self.name = inner.name
        self.model = inner.model
        self.cache_dir = cache_dir
        self.hits = 0

    def complete(self, messages: list[dict[str, str]]) -> str:
        key = hashlib.sha256(json.dumps([self.inner.describe(), getattr(self.inner, "params", {}), messages], sort_keys=True).encode()).hexdigest()
        path = self.cache_dir / f"{key}.json"
        if path.exists():
            self.hits += 1
            return json.loads(path.read_text(encoding="utf-8"))["output"]
        output = self.inner.complete(messages)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"output": output}), encoding="utf-8")
        return output
