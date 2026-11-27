"""Read-only AWS Bedrock AgentCore assessor mapped to NIST AI RMF 1.0.

Inspects 6 domains using strictly read-only boto3 calls (bedrock-agentcore-control,
bedrock, iam, kms, cloudtrail, sts) and emits findings in Security Sonar's
NIST AI RMF 1.0 JSON schema (see rmf.py).
"""

from __future__ import annotations

import re
import time
from typing import Any, Protocol

from agentcore_assessor.rmf import attach_rmf, make_finding, rollup_domains, summarize_rmf

SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|token|bearer)"
)
SECRET_ENV_VAL_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
MAX_RECOMMENDED_MEMORY_DAYS = 90


class AwsClients(Protocol):
    """Minimal read-only client factory interface (wraps a boto3.Session)."""

    def client(self, service_name: str) -> Any: ...


class BotoSessionAdapter:
    """Thin wrapper caching boto3 clients for one region/profile."""

    def __init__(self, region: str, profile: str | None = None) -> None:
        import boto3

        self._session = boto3.Session(profile_name=profile, region_name=region)
        self._clients: dict[str, Any] = {}

    def client(self, service_name: str) -> Any:
        if service_name not in self._clients:
            self._clients[service_name] = self._session.client(service_name)
        return self._clients[service_name]


def _paginate_list(
    fn: Any, items_key: str, page_key: str = "nextToken", **kwargs: Any
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        call_kwargs = dict(kwargs)
        if cursor:
            call_kwargs[page_key] = cursor
        resp: dict[str, Any] = fn(**call_kwargs)
        out.extend(resp.get(items_key, []))
        cursor = resp.get("nextToken")
        if not cursor:
            break
    return out


def _safe_call(fn: Any, *args: Any, **kwargs: Any) -> tuple[Any, str | None]:
    try:
        return fn(*args, **kwargs), None
    except Exception as e:  # noqa: BLE001 - surface IAM/API errors as findings rather than crashing
        return None, f"{type(e).__name__}: {e}"


def _role_name_from_arn(role_arn: str) -> str:
    return role_arn.rsplit("/", 1)[-1] if "/" in role_arn else role_arn


def _policy_has_wildcard_admin(doc: dict[str, Any]) -> bool:
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if st.get("Effect") != "Allow":
            continue
        actions = st.get("Action", [])
        resources = st.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if ("*" in actions) and ("*" in resources):
            return True
    return False


def _assess_inventory_and_supply_chain(
    runtimes: list[dict[str, Any]],
    gateways: list[dict[str, Any]],
    memories: list[dict[str, Any]],
    policy_engines: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    total_assets = len(runtimes) + len(gateways) + len(memories) + len(policy_engines)
    has_assets = total_assets > 0
    findings.append(
        make_finding(
            "agentcore-asset-inventory",
            "AgentCore resources discovered and cataloged via bedrock-agentcore-control",
            "pass" if has_assets else "warn",
            "info" if has_assets else "low",
            ["GOVERN 1.6", "MAP 1.1"],
            f"runtimes={len(runtimes)}, gateways={len(gateways)}, "
            f"memories={len(memories)}, policy_engines={len(policy_engines)}",
        )
    )

    unpinned_images: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        artifact = rt.get("agentRuntimeArtifact") or {}
        uri = str((artifact.get("containerConfiguration") or {}).get("containerUri", ""))
        if uri and "@sha256:" not in uri:
            unpinned_images.append(f"{name}({uri})")

    pinned_ok = len(unpinned_images) == 0
    findings.append(
        make_finding(
            "runtime-immutable-image-digests",
            "AgentCore runtime container images pinned to immutable @sha256 digests",
            "pass" if pinned_ok else "warn",
            "info" if pinned_ok else "medium",
            ["GOVERN 1.4", "GOVERN 6.1"],
            "all runtime container URIs digest-pinned"
            if pinned_ok
            else f"mutable_tags={unpinned_images}",
        )
    )

    unready: list[str] = []
    for rt in runtimes:
        if rt.get("status") not in (None, "READY", "ACTIVE"):
            unready.append(f"runtime:{rt.get('agentRuntimeName')}:{rt.get('status')}")
    for gw in gateways:
        if gw.get("status") not in (None, "READY", "ACTIVE"):
            unready.append(f"gateway:{gw.get('name')}:{gw.get('status')}")

    ready_ok = len(unready) == 0
    findings.append(
        make_finding(
            "agentcore-control-plane-health",
            "All discovered AgentCore runtimes and gateways are in READY/ACTIVE state",
            "pass" if ready_ok else "warn",
            "info" if ready_ok else "low",
            ["GOVERN 1.5", "MANAGE 2.2"],
            f"unready={unready}" if unready else "all discovered runtimes and gateways healthy",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "counts": {
                    "runtimes": len(runtimes),
                    "gateways": len(gateways),
                    "memories": len(memories),
                    "policy_engines": len(policy_engines),
                },
                "unpinned_images": unpinned_images,
                "unready_resources": unready,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_identity_and_credentials(
    aws: AwsClients,
    runtimes: list[dict[str, Any]],
    gateways: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    iam = aws.client("iam")

    # 1. Check runtime environment variables for raw secrets (should use AgentCore Identity Vault)
    secret_leaks: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        env = rt.get("environmentVariables") or {}
        for k, v in env.items():
            if SECRET_ENV_KEY_RE.search(str(k)) or SECRET_ENV_VAL_RE.search(str(v)):
                secret_leaks.append(f"{name}:{k}")

    env_ok = len(secret_leaks) == 0
    findings.append(
        make_finding(
            "runtime-zero-raw-env-secrets",
            "AgentCore runtimes hold no secret-like env vars (use Identity Token Vault)",
            "pass" if env_ok else "fail",
            "info" if env_ok else "high",
            ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
            "no secret-like env vars found" if env_ok else f"flagged_keys={secret_leaks}",
        )
    )

    # 2. Check inbound OIDC / JWT authorizers on runtimes and gateways
    unauthed_runtimes = [
        rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        for rt in runtimes
        if not (rt.get("authorizerConfiguration") or {}).get("customJWTAuthorizer")
    ]
    unauthed_gateways = [
        gw.get("name") or gw.get("gatewayId", "unknown")
        for gw in gateways
        if str(gw.get("authorizerType", "NONE")).upper() == "NONE"
    ]
    auth_ok = len(unauthed_gateways) == 0
    findings.append(
        make_finding(
            "gateway-inbound-auth-enforced",
            "All AgentCore Gateways enforce inbound authentication (authorizerType != NONE)",
            "pass" if auth_ok else "fail",
            "info" if auth_ok else "high",
            ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
            "all gateways enforce inbound auth"
            if auth_ok
            else f"unauthenticated_gateways={unauthed_gateways}",
        )
    )
    findings.append(
        make_finding(
            "runtime-jwt-authorizer-configured",
            "AgentCore Runtimes configure custom JWT/OIDC inbound authorizer (beyond IAM SigV4)",
            "pass" if len(unauthed_runtimes) == 0 else "warn",
            "info" if len(unauthed_runtimes) == 0 else "low",
            ["GOVERN 2.1", "GOVERN 3.2"],
            "all runtimes configure OIDC/JWT authorizer"
            if not unauthed_runtimes
            else f"iam_only_runtimes={unauthed_runtimes}",
        )
    )

    # 3. Check IAM execution roles for wildcard AdministratorAccess / *:*
    role_arns = sorted(
        {
            str(r["roleArn"])
            for r in (*runtimes, *gateways)
            if isinstance(r.get("roleArn"), str) and r["roleArn"]
        }
    )
    overprivileged: list[str] = []
    iam_errors: list[str] = []
    for arn in role_arns:
        role_name = _role_name_from_arn(arn)
        attached, err = _safe_call(iam.list_attached_role_policies, RoleName=role_name)
        if err:
            iam_errors.append(f"{role_name}: {err}")
            continue
        for pol in (attached or {}).get("AttachedPolicies", []):
            pol_arn = str(pol.get("PolicyArn", ""))
            if pol_arn.endswith(":policy/AdministratorAccess") or pol_arn.endswith(
                ":policy/PowerUserAccess"
            ):
                overprivileged.append(f"{role_name}({pol.get('PolicyName')})")
                continue
            p_meta, p_err = _safe_call(iam.get_policy, PolicyArn=pol_arn)
            if p_err or not p_meta:
                continue
            ver_id = p_meta.get("Policy", {}).get("DefaultVersionId")
            if ver_id:
                pv, pv_err = _safe_call(iam.get_policy_version, PolicyArn=pol_arn, VersionId=ver_id)
                if not pv_err and pv:
                    doc = pv.get("PolicyVersion", {}).get("Document", {})
                    if isinstance(doc, dict) and _policy_has_wildcard_admin(doc):
                        overprivileged.append(f"{role_name}({pol.get('PolicyName')}:*:*)")

        inline, in_err = _safe_call(iam.list_role_policies, RoleName=role_name)
        if not in_err and inline:
            for pname in inline.get("PolicyNames", []):
                rp, rp_err = _safe_call(iam.get_role_policy, RoleName=role_name, PolicyName=pname)
                if not rp_err and rp:
                    doc = rp.get("PolicyDocument", {})
                    if isinstance(doc, dict) and _policy_has_wildcard_admin(doc):
                        overprivileged.append(f"{role_name}(inline:{pname}:*:*)")

    iam_status: Any = "fail" if overprivileged else ("warn" if iam_errors else "pass")
    findings.append(
        make_finding(
            "iam-execution-roles-least-privilege",
            "AgentCore IAM execution roles avoid AdministratorAccess and wildcard *:* policies",
            iam_status,
            "high" if overprivileged else ("low" if iam_errors else "info"),
            ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
            f"checked_roles={len(role_arns)}, overprivileged={overprivileged}"
            + (f", iam_errors={iam_errors}" if iam_errors else ""),
        )
    )

    return attach_rmf(
        {
            "checks": {
                "secret_env_leaks": secret_leaks,
                "unauthenticated_gateways": unauthed_gateways,
                "iam_only_runtimes": unauthed_runtimes,
                "overprivileged_roles": overprivileged,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_tool_gating_and_policy(
    gateways: list[dict[str, Any]],
    policy_engines: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    no_engine: list[str] = []
    log_only: list[str] = []
    enforcing: list[str] = []
    for gw in gateways:
        name = gw.get("name") or gw.get("gatewayId", "unknown")
        pec = gw.get("policyEngineConfiguration") or {}
        if not pec.get("arn"):
            no_engine.append(name)
        else:
            mode = str(pec.get("mode", "LOG_ONLY")).upper()
            if mode == "ENFORCE":
                enforcing.append(name)
            else:
                log_only.append(f"{name}({mode})")

    attached_ok = len(no_engine) == 0
    findings.append(
        make_finding(
            "gateway-policy-engine-attached",
            "Every AgentCore Gateway attaches a deterministic Cedar Policy Engine",
            "pass" if attached_ok else "fail",
            "info" if attached_ok else "high",
            ["MAP 2.1", "MAP 3.5", "MANAGE 1.3"],
            f"enforcing={len(enforcing)}, log_only={log_only}, unattached={no_engine}",
        )
    )

    enforce_ok = len(log_only) == 0 and attached_ok
    findings.append(
        make_finding(
            "gateway-cedar-enforce-mode",
            "Attached Cedar Policy Engines run in ENFORCE mode (not LOG_ONLY)",
            "pass" if enforce_ok else ("fail" if log_only else "warn"),
            "info" if enforce_ok else ("high" if log_only else "medium"),
            ["GOVERN 1.2", "MANAGE 1.3", "MANAGE 2.2"],
            f"enforcing={enforcing}, non_enforcing={log_only}",
        )
    )

    pe_present = len(policy_engines) > 0
    findings.append(
        make_finding(
            "cedar-policy-engines-provisioned",
            "Account provisions at least one active AgentCore Cedar Policy Engine",
            "pass" if pe_present else "warn",
            "info" if pe_present else "medium",
            ["GOVERN 1.3", "MAP 2.2"],
            f"policy_engines={len(policy_engines)}",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "enforcing_gateways": enforcing,
                "log_only_gateways": log_only,
                "gateways_without_policy_engine": no_engine,
                "policy_engine_count": len(policy_engines),
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_isolation_network_and_memory(
    aws: AwsClients,
    runtimes: list[dict[str, Any]],
    memories: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    kms = aws.client("kms")

    # 1. Runtime VPC network isolation (vs PUBLIC)
    public_runtimes: list[str] = []
    vpc_runtimes: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        net = rt.get("networkConfiguration") or {}
        mode = str(net.get("networkMode", "PUBLIC")).upper()
        if mode == "VPC":
            vpc_runtimes.append(name)
        else:
            public_runtimes.append(f"{name}({mode})")

    vpc_ok = len(public_runtimes) == 0
    findings.append(
        make_finding(
            "runtime-vpc-isolation",
            "AgentCore Runtimes run in private VPC mode (not PUBLIC network mode)",
            "pass" if vpc_ok else "fail",
            "info" if vpc_ok else "high",
            ["MAP 4.2", "MEASURE 2.7", "MANAGE 1.3"],
            f"vpc_runtimes={len(vpc_runtimes)}, public_runtimes={public_runtimes}",
        )
    )

    # 2. Memory CMK encryption, KMS rotation, and bounded retention TTL
    no_cmk: list[str] = []
    no_rotation: list[str] = []
    excessive_ttl: list[str] = []
    for mem in memories:
        name = mem.get("name") or mem.get("id", "unknown")
        key_arn = mem.get("encryptionKeyArn")
        if not key_arn:
            no_cmk.append(name)
        else:
            rot, err = _safe_call(kms.get_key_rotation_status, KeyId=key_arn)
            if not err and rot and not rot.get("KeyRotationEnabled", False):
                no_rotation.append(f"{name}({key_arn})")
        ttl = mem.get("eventExpiryDuration")
        if ttl is None or int(ttl) > MAX_RECOMMENDED_MEMORY_DAYS:
            excessive_ttl.append(f"{name}(ttl={ttl}d)")

    cmk_ok = len(no_cmk) == 0
    findings.append(
        make_finding(
            "memory-cmk-encryption",
            "AgentCore Memory stores are encrypted with customer-managed KMS keys (CMKs)",
            "pass" if cmk_ok else "fail",
            "info" if cmk_ok else "high",
            ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
            f"memories={len(memories)}, missing_cmk={no_cmk}",
        )
    )

    rot_ok = len(no_rotation) == 0
    findings.append(
        make_finding(
            "memory-kms-key-rotation",
            "Customer-managed KMS keys encrypting AgentCore Memory enable automatic rotation",
            "pass" if rot_ok else "warn",
            "info" if rot_ok else "medium",
            ["MANAGE 3.1"],
            "all checked CMKs have rotation enabled"
            if rot_ok
            else f"rotation_disabled={no_rotation}",
        )
    )

    ttl_ok = len(excessive_ttl) == 0
    findings.append(
        make_finding(
            "memory-bounded-retention-ttl",
            f"AgentCore Memory eventExpiryDuration is bounded (<= {MAX_RECOMMENDED_MEMORY_DAYS}d)",
            "pass" if ttl_ok else "warn",
            "info" if ttl_ok else "medium",
            ["MAP 4.2", "MANAGE 2.3"],
            "all memory stores have bounded TTL" if ttl_ok else f"unbounded_ttl={excessive_ttl}",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "vpc_runtimes": vpc_runtimes,
                "public_runtimes": public_runtimes,
                "memories_missing_cmk": no_cmk,
                "kms_rotation_disabled": no_rotation,
                "memories_excessive_ttl": excessive_ttl,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_safety_guardrails_and_evals(aws: AwsClients) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    bedrock = aws.client("bedrock")

    raw_guardrails, gr_err = _safe_call(_paginate_list, bedrock.list_guardrails, "guardrails")
    guardrails = raw_guardrails or []

    prompt_attack_blocking: list[str] = []
    pii_blocking: list[str] = []
    grounding_enabled: list[str] = []
    for g in guardrails:
        gid = g.get("id") or g.get("arn")
        ver = g.get("version", "DRAFT")
        detail, d_err = _safe_call(
            bedrock.get_guardrail, guardrailIdentifier=gid, guardrailVersion=ver
        )
        if d_err or not detail:
            continue
        gname = detail.get("name") or str(gid)
        for flt in (detail.get("contentPolicy") or {}).get("filters", []):
            if (
                flt.get("type") == "PROMPT_ATTACK"
                and flt.get("inputStrength") in ("HIGH", "MEDIUM")
                and flt.get("inputAction", "BLOCK") == "BLOCK"
            ):
                prompt_attack_blocking.append(gname)
        si = detail.get("sensitiveInformationPolicy") or {}
        if si.get("piiEntities") or si.get("regexes"):
            pii_blocking.append(gname)
        if (detail.get("contextualGroundingPolicy") or {}).get("filters"):
            grounding_enabled.append(gname)

    has_gr = len(guardrails) > 0
    pa_ok = len(prompt_attack_blocking) > 0
    findings.append(
        make_finding(
            "bedrock-guardrails-prompt-attack",
            "Amazon Bedrock Guardrails configured with PROMPT_ATTACK filter in BLOCK mode",
            "pass" if pa_ok else ("warn" if gr_err else "fail"),
            "info" if pa_ok else ("low" if gr_err else "high"),
            ["MEASURE 2.6", "MEASURE 2.7", "MANAGE 1.3"],
            f"error={gr_err}"
            if gr_err
            else f"guardrails={len(guardrails)}, prompt_attack_blocking={prompt_attack_blocking}",
        )
    )
    findings.append(
        make_finding(
            "bedrock-guardrails-pii-protection",
            "Amazon Bedrock Guardrails include PII / sensitive-information redaction rules",
            "pass" if len(pii_blocking) > 0 else "warn",
            "info" if len(pii_blocking) > 0 else "medium",
            ["MEASURE 2.7", "MEASURE 2.10"],
            f"pii_guardrails={pii_blocking}",
        )
    )
    findings.append(
        make_finding(
            "bedrock-guardrails-contextual-grounding",
            "Amazon Bedrock Guardrails include contextual grounding checks",
            "pass" if len(grounding_enabled) > 0 else "warn",
            "info" if len(grounding_enabled) > 0 else "low",
            ["MEASURE 2.5", "MEASURE 2.6"],
            f"grounding_guardrails={grounding_enabled}, total_guardrails={len(guardrails)}",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "guardrail_count": len(guardrails),
                "has_guardrails": has_gr,
                "prompt_attack_blocking": prompt_attack_blocking,
                "pii_guardrails": pii_blocking,
                "grounding_guardrails": grounding_enabled,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_audit_and_killswitch(
    aws: AwsClients,
    gateways: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    ct = aws.client("cloudtrail")

    trails_resp, ct_err = _safe_call(ct.describe_trails, includeShadowTrails=False)
    trails = (trails_resp or {}).get("trailList", [])

    active_trails: list[str] = []
    validated_trails: list[str] = []
    for t in trails:
        tname = str(t.get("Name", "unknown"))
        st, st_err = _safe_call(ct.get_trail_status, Name=tname)
        is_logging = bool((st or {}).get("IsLogging", False)) if not st_err else False
        if is_logging:
            active_trails.append(tname)
            if t.get("LogFileValidationEnabled") and t.get("IsMultiRegionTrail"):
                validated_trails.append(tname)

    audit_ok = len(validated_trails) > 0
    findings.append(
        make_finding(
            "cloudtrail-multi-region-validated",
            "Active multi-region CloudTrail trail with log-file integrity validation enabled",
            "pass" if audit_ok else ("warn" if ct_err else "fail"),
            "info" if audit_ok else ("low" if ct_err else "high"),
            ["MEASURE 2.8", "MANAGE 4.1"],
            f"error={ct_err}"
            if ct_err
            else f"active_trails={active_trails}, validated_multi_region={validated_trails}",
        )
    )

    # Kill-switch readiness: at least one gateway with ENFORCE Cedar policy engine enables
    # deterministic out-of-band `forbid` emergency disengagement without redeploying agent code.
    enforcing_gws = [
        gw.get("name") or gw.get("gatewayId", "unknown")
        for gw in gateways
        if str((gw.get("policyEngineConfiguration") or {}).get("mode", "")).upper() == "ENFORCE"
    ]
    ks_ok = len(enforcing_gws) > 0 or len(gateways) == 0
    findings.append(
        make_finding(
            "killswitch-deterministic-cedar-gate",
            "Deterministic out-of-band kill switch available via ENFORCE Cedar Policy Engine",
            "pass" if ks_ok else "warn",
            "info" if ks_ok else "medium",
            ["MANAGE 2.3", "MANAGE 2.4", "GOVERN 1.7"],
            f"enforcing_gateways={enforcing_gws} (supports immediate Cedar forbid disengagement)",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "active_trails": active_trails,
                "validated_multi_region_trails": validated_trails,
                "enforcing_killswitch_gateways": enforcing_gws,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def assess_account(aws: AwsClients, region: str) -> dict[str, Any]:
    """Run all 6 read-only AWS Bedrock AgentCore NIST AI RMF 1.0 domains."""
    t0 = time.monotonic()
    sts = aws.client("sts")
    ident, _ = _safe_call(sts.get_caller_identity)
    account_id = str((ident or {}).get("Account", "unknown"))

    ac = aws.client("bedrock-agentcore-control")

    raw_runtimes, _ = _safe_call(_paginate_list, ac.list_agent_runtimes, "agentRuntimes")
    runtimes: list[dict[str, Any]] = []
    for r in raw_runtimes or []:
        detail, err = _safe_call(ac.get_agent_runtime, agentRuntimeId=r["agentRuntimeId"])
        runtimes.append({**r, **(detail or {})} if not err else r)

    raw_gateways, _ = _safe_call(_paginate_list, ac.list_gateways, "items")
    gateways: list[dict[str, Any]] = []
    for g in raw_gateways or []:
        detail, err = _safe_call(ac.get_gateway, gatewayIdentifier=g["gatewayId"])
        inner = (detail or {}).get("gateway", detail) if not err else {}
        gateways.append({**g, **(inner or {})})

    raw_engines, _ = _safe_call(_paginate_list, ac.list_policy_engines, "policyEngines")
    policy_engines = raw_engines or []

    raw_memories, _ = _safe_call(_paginate_list, ac.list_memories, "memories")
    memories: list[dict[str, Any]] = []
    for m in raw_memories or []:
        detail, err = _safe_call(ac.get_memory, memoryId=m["id"])
        inner = (detail or {}).get("memory", detail) if not err else {}
        memories.append({**m, **(inner or {})})

    domains = {
        "1_inventory_and_supply_chain": _assess_inventory_and_supply_chain(
            runtimes, gateways, memories, policy_engines
        ),
        "2_identity_and_credentials": _assess_identity_and_credentials(aws, runtimes, gateways),
        "3_tool_gating_and_policy": _assess_tool_gating_and_policy(gateways, policy_engines),
        "4_isolation_network_and_memory": _assess_isolation_network_and_memory(
            aws, runtimes, memories
        ),
        "5_safety_guardrails_and_evals": _assess_safety_guardrails_and_evals(aws),
        "6_audit_and_killswitch": _assess_audit_and_killswitch(aws, gateways),
    }

    rmf = rollup_domains(domains)
    overall_compliant = all(bool(d.get("compliant", True)) for d in domains.values())
    return {
        "ok": True,
        "task": "assess-agentcore-posture",
        "assessor": "security-sonar-agentcore-assessor",
        "account_id": account_id,
        "region": region,
        "overall_compliant": overall_compliant,
        "nist_ai_rmf_summary": rmf,
        "domains": domains,
        "timings_s": {"collect": round(time.monotonic() - t0, 2)},
    }


__all__ = ["AwsClients", "BotoSessionAdapter", "assess_account", "summarize_rmf"]
