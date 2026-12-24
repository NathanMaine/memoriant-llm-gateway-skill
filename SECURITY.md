# Security Policy

## What This Repository Contains

Two parts with different risk profiles:

- **The plugin** (`skills/`, `agents/`, `.claude-plugin/`): markdown instructions and manifests. Claude Code carries them out with its own tools.
- **The gateway** (`src/`): a Python (FastAPI) HTTP server with third-party dependencies listed in `src/requirements.txt`. It runs only if you start it.

## What the Gateway Does When Run

- Listens for HTTP requests. It does not terminate TLS, so keep it on localhost or behind a TLS proxy.
- Sends prompts of allowed requests to the provider `base_url` set in its config, with the API key read from the environment variable named there.
- Writes a log file and a JSONL audit trail. Prompts and responses are recorded as hashes, not as text.
- Checks `X-API-Key` against SHA-256 hashes only when `auth.enabled` is true. It is off if the config omits it.

Known limits: rate limits are held in memory per process and reset on restart. `client_id` is chosen by the caller, so use authentication if limits or blocks must hold. PII detection is pattern matching and will miss cases. Do not deploy with the example key hash in `src/config/example.config.json`.

## Sensitive Content Handling

This plugin helps users work with compliance-sensitive systems. Key security properties:

- The skill explicitly instructs Claude never to suggest storing raw prompt or response content — only hashed values
- Policy files written by this skill may contain rule names that reference PII, PHI, or CUI categories — this is normal and expected
- API keys referenced in gateway configurations are always referenced as environment variable names, never as literal values

## Audit Trail Guidance

When this skill helps verify audit trail integrity, it reads JSONL entries provided by the user. The skill:
- Never transmits audit trail content externally
- Only performs hash verification logic in Claude's reasoning context
- Instructs the user on remediation steps if tampering is detected

## Reporting a Vulnerability

If you discover a security issue, please email nathan@memoriant.com (do not open a public issue).

We will respond within 48 hours and provide a fix timeline.

## Auditing This Repository

1. Plugin: read `skills/llm-gateway/SKILL.md` and `agents/` to see the instructions given to the AI.
2. Gateway: review `src/src/` and `src/requirements.txt` before running it.
3. There are no compiled binaries or `node_modules`.
