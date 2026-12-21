# Migration guide

## Upgrading from 0.10.x to 0.11.0

Install with `uv add --dev pytaut==0.11.0` on Python 3.12 or newer.
Existing v5 project policies still load. Restart any long-running daemon
after upgrading. Older module caches will be rebuilt automatically.

- Run `taut check . --no-cache --verbose` before enabling new review gates.
  More precise call resolution can expose existing transaction, test HTTP
  and blocking I/O findings. Review the call chain for indirect ASYNC001 cases.
- Confirm the item type of each session provider. A synchronous manager no
  longer implicitly yields an async SQLAlchemy session. Set
  `transaction.provider_item_types` for untyped or custom managers.
  Existing direct psycopg classifications retain their effects alongside
  new built-in effects. Approved wrappers still require a distinct symbol.
- Use `taut review . --base HEAD` to compare the current tree and a commit
  with the same engine. The [review guide](docs/review.md) covers opt-in gates.
  When reading JSON, count lexical-only calls as a subset of resolved calls.

## Upgrading from 0.9.0 to 0.10.0

- Install with `uv add --dev pytaut==0.10.0` (Python 3.12 or newer).
- Configuration and JSON report schemas remain v5; no configuration migration is required.
- Built-in human-readable output is now English, including JSON message/help/reason values.
  Integrations should use rule IDs and structured fields rather than matching translated text.
- Old cached results and daemon status are invalidated. The first check rebuilds analysis.
- Callback/lambda detection is stronger and can report violations missed in 0.9.0.
  Review new findings; selected rules can be staged as advisory during adoption.
- Python remains the default engine. The separate Rust PoC is not part of this release's
  installation requirements.

## Migrating legacy configuration to schema v5

Version 0.5.0 requires Python 3.12+ and configuration schema v5. The legacy
`.policy/policy.toml` location remains supported, but v1-v4 configurations must be migrated before
validation:

```bash
taut config migrate . --output migrated-policy.toml
taut config validate . --config migrated-policy.toml
taut audit . --config migrated-policy.toml --format json > assurance-v5.json
taut check . --config migrated-policy.toml --format json > report-v5.json
```

Migration does not modify the source unless `--output` is supplied. It upgrades the schema, adds
the `taut.backend` pack and built-in providers when omitted, and creates every assurance feature
decision as `absent`. A v4 policy also receives the explicit default
`response_mapper_name = "from_internal"`. This is intentionally conservative: `taut audit`
reports every detected feature that must be reviewed and changed to `required`.

Strict schema v5 requires an explicit decision for all built-in feature domains. A required feature
must have both code evidence and active policy setup. Every Python source must also be analyzed or
matched by a reasoned `[[tool.taut.exclusions]]` entry. Existing unreasoned `exclude` patterns
remain valid for discovery but fail strict assurance when they leave Python files unaccounted for.

With `taut.backend`, an omitted `providers` key uses the stable defaults:

```toml
providers = ["taut.python-core", "taut.fastapi", "taut.pydantic", "taut.pytest", "taut.sqlalchemy", "taut.tortoise"]
```

An explicit list is authoritative. Strict third-party rule packs must now expose an
`AssuranceAuditorV1` that covers every rule in the pack; non-strict adoption remains available
while a plugin adds that contract.

JSON output uses report schema v5 and includes the structured `assurance` object. Exit code `2`
now also means strict assurance is incomplete. `INDETERMINATE` retains its earlier meaning: a safe
judgment was impossible because a required capability, fact, stage, or resolution candidate was
unavailable.

For rollback, restore the 0.4.0 lockfile and schema-v4 configuration and install `pytaut==0.4.0`
in a separate environment. Keep the v5 configuration and reports for comparison until the new CI
result is accepted.
