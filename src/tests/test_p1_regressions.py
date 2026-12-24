"""Regression tests for the P1 findings left open after the first pass."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src import app as app_module
from src.auth import hash_api_key

REPO = Path(__file__).resolve().parents[2]


def _client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rate_limit: dict,
    policy: str = "",
) -> TestClient:
    config = {
        "providers": {
            "p": {"base_url": "https://api.example.com/v1", "api_key_env": "P1_UNSET"}
        },
        "aliases": {"default-chat": {"provider": "p", "model": "m"}},
        "rate_limit": rate_limit,
        "auth": {
            "enabled": True,
            "api_keys": {"one": hash_api_key("k1"), "two": hash_api_key("k2")},
        },
        "log_file": str(tmp_path / "gw.log"),
        "audit_log_file": str(tmp_path / "audit.jsonl"),
    }
    if policy:
        (tmp_path / "policy.yaml").write_text(policy)
        config["policy_file"] = str(tmp_path / "policy.yaml")
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    monkeypatch.delenv("P1_UNSET", raising=False)
    monkeypatch.setattr(app_module, "CONFIG_PATH", str(path))
    for name in ("_config", "_limiter", "_audit_trail", "_policy_engine"):
        monkeypatch.setattr(app_module, name, None)
    return TestClient(app_module.app)


def _post(client: TestClient, client_id: str, key: str = "k1") -> int:
    return client.post(
        "/v1/chat",
        headers={"X-API-Key": key},
        json={
            "client_id": client_id,
            "model": "default-chat",
            "messages": [{"role": "user", "content": "hello"}],
        },
    ).status_code


# --- F6: rotating client_id must not bypass limits or blocks ---


def test_rotating_client_id_does_not_reset_request_limit(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, {"requests_per_minute": 2})

    assert [_post(client, "a"), _post(client, "b"), _post(client, "c")] == [
        200,
        200,
        429,
    ]
    assert _post(client, "d", key="k2") == 200


def test_rotating_client_id_does_not_reset_token_budget(tmp_path, monkeypatch):
    client = _client(
        tmp_path, monkeypatch, {"requests_per_minute": 100, "tokens_per_minute": 1}
    )

    assert _post(client, "a") == 200
    assert _post(client, "b") == 429


def test_client_id_cannot_borrow_another_keys_bucket(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch, {"requests_per_minute": 1})

    assert _post(client, "two") == 200
    assert _post(client, "x", key="k2") == 200


def test_per_key_limit_can_be_raised_for_shared_keys(tmp_path, monkeypatch):
    client = _client(
        tmp_path,
        monkeypatch,
        {"requests_per_minute": 1, "key_requests_per_minute": 2},
    )

    assert [_post(client, c) for c in ("a", "a", "b", "c")] == [200, 429, 200, 429]


def test_blocked_clients_matches_authenticated_key(tmp_path, monkeypatch):
    client = _client(
        tmp_path,
        monkeypatch,
        {"requests_per_minute": 100},
        policy=(
            "rules:\n"
            "  - name: block-one\n"
            "    description: blocked key\n"
            "    action: DENY\n"
            "    conditions:\n"
            "      blocked_clients: [one]\n"
        ),
    )

    assert _post(client, "anything-else") == 403
    assert _post(client, "anything-else", key="k2") == 200


# --- F7: SECURITY.md must describe the code that ships ---


def test_security_policy_does_not_deny_shipped_code():
    text = (REPO / "SECURITY.md").read_text()
    assert list((REPO / "src" / "src").glob("*.py"))
    for claim in ("No executable code", "No network calls", "no Python packages"):
        assert claim not in text
