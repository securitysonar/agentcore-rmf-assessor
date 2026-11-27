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

## Client Onboarding (Least-Privilege Read-Only IAM)

Attach [`iam/security-sonar-agentcore-readonly-policy.json`](iam/security-sonar-agentcore-readonly-policy.json)
to a read-only IAM role in the client account. No write, mutate, or secret-read permissions are used.

## Six Assessed Domains

1. `1_inventory_and_supply_chain` (`GOVERN 1.4/1.5/1.6/6.1`, `MAP 1.1`, `MANAGE 2.2`)
2. `2_identity_and_credentials` (`GOVERN 2.1/3.2`, `MAP 4.2`, `MEASURE 2.7`, `MANAGE 1.3/3.1`)
3. `3_tool_gating_and_policy` (`GOVERN 1.2/1.3`, `MAP 2.1/2.2/3.5`, `MANAGE 1.3/2.2`)
4. `4_isolation_network_and_memory` (`MAP 4.2`, `MEASURE 2.7`, `MANAGE 1.3/2.3/3.1`)
5. `5_safety_guardrails_and_evals` (`MEASURE 2.5/2.6/2.7/2.10`, `MANAGE 1.3`)
6. `6_audit_and_killswitch` (`GOVERN 1.7`, `MEASURE 2.8`, `MANAGE 2.3/2.4/4.1`)

## Exit Codes
- `0` — `overall_compliant: true` (zero `fail` findings; `warn` findings may still be present)
- `2` — one or more `fail` findings detected
