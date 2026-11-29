# Why check HTTP calls inside a database session?

A notification worker reads what it needs to send, calls a delivery service, and records the result. If the read starts a transaction and the worker waits for the delivery service inside it, a slow HTTP response can keep a database connection busy. The order that worked for this worker was to read the inputs, close the session, send the notification, then record the outcome in a new transaction.

## What Taut can see

Here is the same boundary in a small example that calls a payment API. The policy knows which function opens a session and which client makes an external call. That gives the check a specific line to flag.

```python
# TX002 points to the HTTP call inside the session.
async with get_async_session():
    await payment_client.get("/status")
```

This example needs no database input, so the fix is to drop the session around the call:

```python
await payment_client.get("/status")
```

Both versions make the same request. The check only establishes where that request happens. A worker that retries a delivery still needs its own tests for duplicate sends.

## Run the two cases

From the repository root:

```bash
uv run --locked --python 3.12 pytest -v tests/contract/test_rule_fixture_semantics.py \
  -k 'registered_rule_fixtures_have_expected_semantics and TX002'
```

Both tests should pass. The violation case requires a `TX002` finding. The compliant case requires zero `TX002` findings. Either test fails if the rule cannot reach a verdict.

[Before](../tests/fixtures/rules/runtime/transaction_violation.py) · [After](../tests/fixtures/rules/runtime/transaction_compliant.py) · [Rule implementation](../src/taut/policy/rules/runtime_safety.py)
