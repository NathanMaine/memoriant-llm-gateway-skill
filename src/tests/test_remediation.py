"""Regression tests for the findings fixed in AUDIT_AND_PLAN.md."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from src import app as app_module
from src.audit import AuditTrail, hash_content
from src.compliance import generate_evidence_package
from src.limiter import RateLimiter, RateLimitExceeded
from src.policy import PolicyConfig, PolicyDecision, PolicyEngine, RequestContext

REPO = Path(__file__).resolve().parents[2]
SKILL = REPO / "skills" / "llm-gateway" / "SKILL.md"


# --- F1: plugin manifest and agent definition ---


def test_manifest_component_paths_are_loadable() -> None:
    manifest = json.loads((REPO / ".claude-plugin" / "plugin.json").read_text())
    agents = manifest.get("agents", [])
    agents = [agents] if isinstance(agents, str) else agents
    for path in agents:
        assert path.endswith(".md") and (REPO / path).is_file(), path


def test_agents_have_frontmatter() -> None:
    for agent in (REPO / "agents").glob("*.md"):
        match = re.match(r"\A---\n(.*?)\n---\n", agent.read_text(), re.S)
        assert match, "{} has no frontmatter".format(agent.name)
        assert "name:" in match.group(1) and "description:" in match.group(1)


@pytest.mark.skipif(shutil.which("claude") is None, reason="claude CLI not installed")
def test_plugin_validates() -> None:
    result = subprocess.run(
        ["claude", "plugin", "validate", str(REPO)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --- F2: a configured policy file that cannot load must not allow everything ---


@pytest.mark.parametrize(
    "content, error",
    [(None, FileNotFoundError), ("- not\n- a mapping\n", ValueError)],
)
def test_unloadable_policy_file_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content, error
) -> None:
    policy = tmp_path / "policy.yaml"
    if content is not None:
        policy.write_text(content)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"policy_file": str(policy)}))
    monkeypatch.setattr(app_module, "CONFIG_PATH", str(config))
    monkeypatch.setattr(app_module, "_config", None)
    monkeypatch.setattr(app_module, "_policy_engine", None)

    with pytest.raises(error):
        app_module.get_policy_engine()


# --- F3: tokens_per_minute must be enforced ---


def test_exhausted_token_budget_blocks_next_request() -> None:
    limiter = RateLimiter(requests_per_minute=100, tokens_per_minute=10)
    limiter.check("c")
    with pytest.raises(RateLimitExceeded):
        limiter.record_tokens("c", 50)

    with pytest.raises(RateLimitExceeded, match="Token"):
        limiter.check("c")
    limiter.check("other")


# --- F4: evidence packages must not silently omit events ---


def _trail(tmp_path: Path) -> AuditTrail:
    trail = AuditTrail(str(tmp_path / "audit.jsonl"))
    for i, (action, decision) in enumerate(
        [
            ("chat_completion", "ALLOW"),
            ("policy_violation", "DENY"),
            ("approval_required", "REQUIRE_APPROVAL"),
            ("auth_failure", "DENY"),
        ]
    ):
        trail.append(
            request_id="r{}".format(i),
            client_id="c",
            model="m",
            action=action,
            prompt_hash=hash_content("p"),
            response_hash="",
            policy_decision=decision,
        )
    return trail


@pytest.mark.parametrize(
    "framework, control_id", [("HIPAA", "164.312(b)"), ("SOC2", "CC7.1")]
)
def test_monitoring_evidence_includes_blocked_requests(
    tmp_path: Path, framework: str, control_id: str
) -> None:
    package = generate_evidence_package(
        entries=_trail(tmp_path).read_entries(),
        control_id=control_id,
        framework=framework,
    )
    assert package.matching_entries == 4


@pytest.mark.parametrize(
    "start, end, expected",
    [
        ("2025-03-01", "2025-03-31", 1),
        ("2025-03-31T00:00:00Z", "2025-03-31T23:59:59Z", 1),
        ("2025-04-01", "2025-04-30", 0),
        # 23:30 at UTC-2 is 01:30 UTC on April 1st.
        (None, "2025-03-31T23:30:00-02:00", 1),
    ],
)
def test_date_range_is_inclusive(
    tmp_path: Path, start, end: str, expected: int
) -> None:
    entries = _trail(tmp_path).read_entries()[:1]
    entries[0].timestamp = "2025-03-31T23:59:59.500000+00:00"
    package = generate_evidence_package(
        entries=entries,
        control_id="164.312(b)",
        framework="HIPAA",
        date_start=start,
        date_end=end,
    )
    assert package.matching_entries == expected


# --- F5: SKILL.md must describe the gateway that actually ships ---


def _json_block_after(heading: str) -> str:
    text = SKILL.read_text()
    return text[text.index(heading) :].split("```json\n", 1)[1].split("```", 1)[0]


def test_skill_audit_entry_fields_match_real_entries(tmp_path: Path) -> None:
    documented = set(
        re.findall(r'^  "(\w+)":', _json_block_after("### Audit Entry Fields"), re.M)
    )
    real = set(_trail(tmp_path).read_entries()[0].to_dict())
    assert documented == real


def test_skill_evidence_package_fields_match_real_package(tmp_path: Path) -> None:
    documented = set(
        re.findall(
            r'^  "(\w+)":', _json_block_after("### Evidence Package Format"), re.M
        )
    )
    package = generate_evidence_package(
        entries=_trail(tmp_path).read_entries(),
        control_id="164.312(b)",
        framework="HIPAA",
    )
    assert documented == set(package.to_dict())


def test_skill_default_action_claim_matches_engine() -> None:
    """If the skill offers a DENY default, the engine has to honor it."""
    if "configurable: ALLOW or DENY" not in SKILL.read_text():
        return
    engine = PolicyEngine(PolicyConfig.from_dict({"default_action": "DENY"}))
    result = engine.evaluate(RequestContext(client_id="c", model="m", prompt_text="x"))
    assert result.decision == PolicyDecision.DENY
