# Security Sonar · AWS Bedrock AgentCore NIST AI RMF 1.0 Assessor

A strictly **read-only** `boto3` assessor for **Amazon Bedrock AgentCore** that emits findings
in Security Sonar's **NIST AI RMF 1.0** (`GOVERN`, `MAP`, `MEASURE`, `MANAGE`) JSON schema.

## Quickstart

```bash
cd ~/code/agentcore-rmf-assessor
uv sync --extra dev

# Offline demo (shows realistic misconfigurations + writes HTML executive scorecard)
uv run agentcore-assess --demo gaps --html-report /tmp/agentcore-scorecard.html

# Offline demo (hardened reference baseline)
uv run agentcore-assess --demo hardened

# Live read-only assessment against a client AWS account
uv run agentcore-assess --region us-east-1 --profile client-readonly \
  --html-report client-agentcore-rmf.html
```

### One workload in a shared account (`--scope`)

```bash
uv run agentcore-assess --region us-east-2 --profile client-readonly \
  --scope claims-agent --html-report claims-agent-rmf.html
```

Only runtimes, gateways, policy engines, memories and guardrails whose names start with the
prefix are assessed (`-` and `_` compare equal, since runtime names can't contain hyphens), so
another workload's guardrail can't pass a control for this one. CloudTrail and IAM holders of
broad managed policies are still checked account-wide. The output gains a `scope` block listing
what was assessed; without `--scope` it is unchanged.

## Client Onboarding (Least-Privilege Read-Only IAM)

Attach [`iam/security-sonar-agentcore-readonly-policy.json`](iam/security-sonar-agentcore-readonly-policy.json)
to a read-only IAM role in the client account. No write, mutate, or secret-read permissions are used.

## Output schema v1

`schema_version: "1.0"`. Every finding carries a `control_id` from the
**Security Sonar Agent Platform Controls** catalog (`agentcore_assessor/catalog.py`, v1.0):
fifteen platform-neutral controls, `SSC-01` to `SSC-15`, one per question in the brief
*Fifteen Questions to Ask Before AWS Bedrock AgentCore Goes to Production*. The top-level
`controls` list rolls findings up per control:

- `status`: worst finding status (`pass` / `warn` / `fail`), `not_assessed` when no check maps
  to the control, or `needs_code_review` for a code-review control that configuration can't
  decide (SSC-04, end-user identity verified in agent code).
- `assessment`: `automated`, `partial`, `code-review`, or `manual`.
- `manual_checks`: what an assessor must still verify by hand.

Control IDs are stable and cited in published reports: add new IDs, never renumber.

| Control | Assessment | Findings |
|---|---|---|
| SSC-01 Inventory, autonomy level, owner | partial | `agentcore-asset-inventory`, `agentcore-control-plane-health` |
| SSC-02 Private network, no general egress | automated | `runtime-vpc-isolation`, `runtime-no-general-egress` |
| SSC-03 No raw secrets | automated | `runtime-zero-raw-env-secrets` |
| SSC-04 End-user identity verified, not claimed | code-review | `gateway-inbound-auth-enforced`, `runtime-jwt-authorizer-configured` |
| SSC-05 No caller-supplied user IDs | automated | `user-id-delegation-restricted` |
| SSC-06 Policy engine attached and enforcing | automated | `gateway-policy-engine-attached`, `gateway-cedar-enforce-mode`, `cedar-policy-engines-provisioned` |
| SSC-07 No route around the gateway; no passthrough | partial | `runtime-reachable-only-via-gateway`, `gateway-targets-no-jwt-passthrough` |
| SSC-08 Execution role scoped as if an attacker held it | partial | `iam-execution-roles-least-privilege` |
| SSC-09 Human gates on destructive actions | manual | — |
| SSC-10 Prompt-attack blocking, redaction | automated | `bedrock-guardrails-*` |
| SSC-11 Memory encryption, isolation, expiry | partial | `memory-*` |
| SSC-12 Evaluations with human spot-checks | manual | — |
| SSC-13 Immutable, scanned artifacts | partial | `runtime-immutable-image-digests` |
| SSC-14 An audit record the agent cannot write | partial | `cloudtrail-multi-region-validated`, `gateway-data-events-logged`, `execution-role-cannot-write-telemetry` |
| SSC-15 Kill switch on every path | partial | `killswitch-deterministic-cedar-gate` |

`iam-execution-roles-least-privilege` fails on `AdministratorAccess`, `PowerUserAccess`,
`*:*`, and any service-wide `service:*` grant on `Resource: "*"` (what AWS-managed
`*FullAccess` policies grant).

## Reviewer results (`--review`)

Code-review and manual checks are answered by a person, then fed back in so the scorecard is
regenerated from recorded evidence rather than edited by hand:

```bash
uv run agentcore-assess --region us-east-2 --profile client-readonly \
  --review client-review.json --html-report client-agentcore-rmf.html
```

```json
{
  "reviewer": "Name, firm",
  "reviewed_at": "2026-12-01",
  "scope": "runtime, version, image digest, source revision reviewed",
  "controls": {
    "SSC-04": {"status": "fail", "evidence": "what was read and what it showed"}
  }
}
```

A reviewed control's status is the worse of its automated status and the reviewer's, so a
review can lower a control but never hide an automated failure. A reviewer `fail` sets
`overall_compliant: false`. Reviewed controls carry `review` and `automated_status`; the result
carries a top-level `review` block. Without `--review` the output is unchanged.

IAM checks that read policy documents (`user-id-delegation-restricted`,
`execution-role-cannot-write-telemetry`) use a simplified evaluation that ignores `Resource`
and `Condition`, so a match means "review this grant", not proof of access.

## Six Assessed Domains

1. `1_inventory_and_supply_chain` (`GOVERN 1.4/1.5/1.6/6.1`, `MAP 1.1`, `MANAGE 2.2`)
2. `2_identity_and_credentials` (`GOVERN 2.1/3.2`, `MAP 4.2`, `MEASURE 2.7`, `MANAGE 1.3/3.1`)
3. `3_tool_gating_and_policy` (`GOVERN 1.2/1.3`, `MAP 2.1/2.2/3.5`, `MANAGE 1.3/2.2`)
4. `4_isolation_network_and_memory` (`MAP 4.2`, `MEASURE 2.7`, `MANAGE 1.3/2.3/3.1`)
5. `5_safety_guardrails_and_evals` (`MEASURE 2.5/2.6/2.7/2.10`, `MANAGE 1.3`)
6. `6_audit_and_killswitch` (`GOVERN 1.7`, `MEASURE 2.8`, `MANAGE 2.3/2.4/4.1`)

## Golden-output tests

`tests/golden/` holds the full JSON for both demos (timings stripped). After an intended
change to findings, controls, or schema, regenerate and review the diff:

```bash
UPDATE_GOLDEN=1 uv run pytest tests/test_golden.py
```

## Exit Codes
- `0` — `overall_compliant: true` (zero `fail` findings; `warn` findings may still be present)
- `2` — one or more `fail` findings detected
