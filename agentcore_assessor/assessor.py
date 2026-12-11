"""Read-only AWS Bedrock AgentCore assessor mapped to NIST AI RMF 1.0.

Inspects 6 domains using strictly read-only boto3 calls (bedrock-agentcore-control,
bedrock, iam, kms, cloudtrail, ec2, sts) and emits findings in Security Sonar's
NIST AI RMF 1.0 JSON schema (see rmf.py). Every finding maps to a platform-neutral
control in catalog.py; the output carries a per-control rollup.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
import urllib.parse
from typing import Any, Protocol

from agentcore_assessor.catalog import CATALOG_NAME, CATALOG_VERSION, rollup_controls
from agentcore_assessor.rmf import attach_rmf, make_finding, rollup_domains, summarize_rmf

SCHEMA_VERSION = "1.0"

SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|token|bearer)"
)
SECRET_ENV_VAL_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
# Names that describe where or how to check a token, not a credential: a secret-like
# name with one of these suffixes is flagged only if its value looks like a secret.
NON_SECRET_ENV_SUFFIX_RE = re.compile(
    r"(?i)_(url|uri|endpoint|issuer|audience|header|ttl|lifetime|use|type)$"
)
MAX_RECOMMENDED_MEMORY_DAYS = 90

# AWS managed policy that grants GetWorkloadAccessTokenForUserId among broad permissions
# (AgentCore Developer Guide, IAM section).
FULL_ACCESS_POLICY_ARN = "arn:aws:iam::aws:policy/BedrockAgentCoreFullAccess"
# Actions that issue user-scoped credentials or accept a user ID the platform does not verify.
USER_ID_ACTIONS = (
    "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
    "bedrock-agentcore:InvokeAgentRuntimeForUser",
)
# Actions that let agent code append to its own operational record.
TELEMETRY_WRITE_ACTIONS = (
    "logs:PutLogEvents",
    "xray:PutTraceSegments",
)
GATEWAY_DATA_EVENT_RESOURCE_TYPE = "AWS::BedrockAgentCore::Gateway"

# Finding ID -> catalog control ID (catalog.py). Every finding must appear here.
FINDING_CONTROLS: dict[str, str] = {
    "agentcore-asset-inventory": "SSC-01",
    "agentcore-control-plane-health": "SSC-01",
    "runtime-vpc-isolation": "SSC-02",
    "runtime-no-general-egress": "SSC-02",
    "runtime-zero-raw-env-secrets": "SSC-03",
    "gateway-inbound-auth-enforced": "SSC-04",
    "runtime-jwt-authorizer-configured": "SSC-04",
    "user-id-delegation-restricted": "SSC-05",
    "gateway-policy-engine-attached": "SSC-06",
    "gateway-cedar-enforce-mode": "SSC-06",
    "cedar-policy-engines-provisioned": "SSC-06",
    "runtime-reachable-only-via-gateway": "SSC-07",
    "gateway-targets-no-jwt-passthrough": "SSC-07",
    "iam-execution-roles-least-privilege": "SSC-08",
    "bedrock-guardrails-prompt-attack": "SSC-10",
    "bedrock-guardrails-pii-protection": "SSC-10",
    "bedrock-guardrails-contextual-grounding": "SSC-10",
    "memory-cmk-encryption": "SSC-11",
    "memory-kms-key-rotation": "SSC-11",
    "memory-bounded-retention-ttl": "SSC-11",
    "runtime-immutable-image-digests": "SSC-13",
    "cloudtrail-multi-region-validated": "SSC-14",
    "gateway-data-events-logged": "SSC-14",
    "execution-role-cannot-write-telemetry": "SSC-14",
    "killswitch-deterministic-cedar-gate": "SSC-15",
}

RoleDocs = dict[str, list[tuple[str, dict[str, Any]]]]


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


def _norm(name: str) -> str:
    return name.lower().replace("-", "_")


def in_scope(name: str | None, scope: str | None) -> bool:
    """True when no scope is set, or the resource name starts with it.

    Hyphens and underscores compare equal, because AgentCore runtime names
    can't contain hyphens while gateway names usually do.
    """
    if not scope:
        return True
    return bool(name) and _norm(str(name)).startswith(_norm(scope))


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


def _policy_service_wildcards(doc: dict[str, Any]) -> list[str]:
    """Service-wide grants (``service:*``) on ``Resource: "*"`` in Allow statements.

    These are what AWS-managed ``*FullAccess`` policies grant (``bedrock:*``,
    ``logs:*``, ...): not account admin, but every action of a service on every
    resource, which is the blast radius SSC-08 asks about.
    """
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    found: list[str] = []
    for st in stmts:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        if "*" not in _as_list(st.get("Resource", [])):
            continue
        for a in _as_list(st.get("Action", [])):
            if isinstance(a, str) and a.endswith(":*") and a not in found:
                found.append(a)
    return found


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _decode_policy_doc(doc: Any) -> dict[str, Any] | None:
    """IAM returns policy documents as dicts via boto3, but may hand back URL-encoded JSON."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        try:
            loaded = json.loads(urllib.parse.unquote(doc))
        except ValueError:
            return None
        return loaded if isinstance(loaded, dict) else None
    return None


def _action_matches(patterns: list[Any], action: str) -> bool:
    return any(fnmatch.fnmatchcase(action.lower(), str(p).lower()) for p in patterns)


def _doc_allows(doc: dict[str, Any], action: str) -> bool:
    """True if the document allows `action` and no Deny statement in it covers the action.

    Simplified evaluation: ignores Resource and Condition, so it errs toward reporting
    an action as allowed. Treat a match as "review this", not proof of access.
    """
    allowed = False
    for st in _as_list(doc.get("Statement")):
        if not isinstance(st, dict):
            continue
        if "Action" in st:
            covered = _action_matches(_as_list(st["Action"]), action)
        elif "NotAction" in st:
            covered = not _action_matches(_as_list(st["NotAction"]), action)
        else:
            covered = False
        if not covered:
            continue
        if st.get("Effect") == "Deny":
            return False
        if st.get("Effect") == "Allow":
            allowed = True
    return allowed


def _collect_role_policy_docs(aws: AwsClients, role_arns: list[str]) -> tuple[RoleDocs, list[str]]:
    """Fetch every attached and inline policy document for each role (read-only IAM calls)."""
    iam = aws.client("iam")
    docs: RoleDocs = {}
    errors: list[str] = []
    for arn in role_arns:
        role_name = _role_name_from_arn(arn)
        role_docs: list[tuple[str, dict[str, Any]]] = []
        attached, err = _safe_call(iam.list_attached_role_policies, RoleName=role_name)
        if err:
            errors.append(f"{role_name}: {err}")
        for pol in (attached or {}).get("AttachedPolicies", []):
            pol_arn = str(pol.get("PolicyArn", ""))
            p_meta, p_err = _safe_call(iam.get_policy, PolicyArn=pol_arn)
            ver_id = (p_meta or {}).get("Policy", {}).get("DefaultVersionId") if not p_err else None
            if not ver_id:
                continue
            pv, pv_err = _safe_call(iam.get_policy_version, PolicyArn=pol_arn, VersionId=ver_id)
            doc = _decode_policy_doc((pv or {}).get("PolicyVersion", {}).get("Document"))
            if not pv_err and doc is not None:
                role_docs.append((str(pol.get("PolicyName", pol_arn)), doc))
        inline, in_err = _safe_call(iam.list_role_policies, RoleName=role_name)
        for pname in (inline or {}).get("PolicyNames", []) if not in_err else []:
            rp, rp_err = _safe_call(iam.get_role_policy, RoleName=role_name, PolicyName=pname)
            doc = _decode_policy_doc((rp or {}).get("PolicyDocument"))
            if not rp_err and doc is not None:
                role_docs.append((f"inline:{pname}", doc))
        docs[role_name] = role_docs
    return docs, errors


def _roles_allowing(role_docs: RoleDocs, actions: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for role_name, policies in sorted(role_docs.items()):
        for label, doc in policies:
            for action in actions:
                if _doc_allows(doc, action):
                    hits.append(f"{role_name}({label}:{action})")
    return hits


def _runtime_role_arns(runtimes: list[dict[str, Any]]) -> list[str]:
    return sorted(
        {str(r["roleArn"]) for r in runtimes if isinstance(r.get("roleArn"), str) and r["roleArn"]}
    )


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
    runtime_role_docs: RoleDocs,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    iam = aws.client("iam")

    # 1. Check runtime environment variables for raw secrets (should use AgentCore Identity Vault)
    secret_leaks: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        env = rt.get("environmentVariables") or {}
        for k, v in env.items():
            secret_name = SECRET_ENV_KEY_RE.search(str(k)) and not NON_SECRET_ENV_SUFFIX_RE.search(
                str(k)
            )
            if secret_name or SECRET_ENV_VAL_RE.search(str(v)):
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

    # 3. Check IAM execution roles for AdministratorAccess, *:*, and service-wide svc:*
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
                    elif isinstance(doc, dict):
                        for a in _policy_service_wildcards(doc):
                            overprivileged.append(f"{role_name}({pol.get('PolicyName')}:{a})")

        inline, in_err = _safe_call(iam.list_role_policies, RoleName=role_name)
        if not in_err and inline:
            for pname in inline.get("PolicyNames", []):
                rp, rp_err = _safe_call(iam.get_role_policy, RoleName=role_name, PolicyName=pname)
                if not rp_err and rp:
                    doc = rp.get("PolicyDocument", {})
                    if isinstance(doc, dict) and _policy_has_wildcard_admin(doc):
                        overprivileged.append(f"{role_name}(inline:{pname}:*:*)")
                    elif isinstance(doc, dict):
                        for a in _policy_service_wildcards(doc):
                            overprivileged.append(f"{role_name}(inline:{pname}:{a})")

    iam_status: Any = "fail" if overprivileged else ("warn" if iam_errors else "pass")
    findings.append(
        make_finding(
            "iam-execution-roles-least-privilege",
            "AgentCore IAM execution roles avoid AdministratorAccess, wildcard *:*, and "
            "service-wide service:* grants on all resources",
            iam_status,
            "high" if overprivileged else ("low" if iam_errors else "info"),
            ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
            f"checked_roles={len(role_arns)}, overprivileged={overprivileged}"
            + (f", iam_errors={iam_errors}" if iam_errors else ""),
        )
    )

    # 4. Caller-supplied user-ID path: AgentCore issues user-scoped tokens for any user ID
    #    passed to GetWorkloadAccessTokenForUserId / InvokeAgentRuntimeForUser without
    #    verifying it. Flag execution roles that allow it (any code in the session can use
    #    those credentials) and any principal holding the broad managed policy that grants it.
    role_user_id_grants = _roles_allowing(runtime_role_docs, USER_ID_ACTIONS)
    ents, ents_err = _safe_call(iam.list_entities_for_policy, PolicyArn=FULL_ACCESS_POLICY_ARN)
    full_access_holders = sorted(
        [f"role:{r.get('RoleName')}" for r in (ents or {}).get("PolicyRoles", [])]
        + [f"user:{u.get('UserName')}" for u in (ents or {}).get("PolicyUsers", [])]
        + [f"group:{g.get('GroupName')}" for g in (ents or {}).get("PolicyGroups", [])]
    )
    if role_user_id_grants:
        uid_status: Any = "fail"
        uid_sev: Any = "high"
    elif full_access_holders:
        uid_status, uid_sev = "warn", "high"
    elif ents_err:
        uid_status, uid_sev = "warn", "low"
    else:
        uid_status, uid_sev = "pass", "info"
    findings.append(
        make_finding(
            "user-id-delegation-restricted",
            "No execution role or broad managed policy allows issuing tokens for "
            "caller-supplied user IDs (GetWorkloadAccessTokenForUserId, "
            "InvokeAgentRuntimeForUser)",
            uid_status,
            uid_sev,
            ["GOVERN 2.1", "MANAGE 1.3"],
            f"execution_role_grants={role_user_id_grants}, "
            f"BedrockAgentCoreFullAccess_attached_to={full_access_holders}"
            + (f", error={ents_err}" if ents_err else "")
            + " (simplified IAM evaluation: Resource and Condition ignored)",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "secret_env_leaks": secret_leaks,
                "unauthenticated_gateways": unauthed_gateways,
                "iam_only_runtimes": unauthed_runtimes,
                "overprivileged_roles": overprivileged,
                "execution_roles_allowing_user_id_tokens": role_user_id_grants,
                "full_access_policy_holders": full_access_holders,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _runtime_gateway_restriction(ac: Any, rt: dict[str, Any]) -> tuple[str, str]:
    """Return (state, detail): state is restricted | unrestricted | unknown."""
    jwt = (rt.get("authorizerConfiguration") or {}).get("customJWTAuthorizer")
    if jwt:
        awc = jwt.get("allowedWorkloadConfiguration") or {}
        if awc.get("hostingEnvironments") or awc.get("workloadIdentities"):
            return "restricted", "jwt allowedWorkloadConfiguration"
        return "unrestricted", "jwt authorizer without allowedWorkloadConfiguration"
    arn = rt.get("agentRuntimeArn")
    if not arn:
        return "unknown", "no agentRuntimeArn"
    resp, err = _safe_call(ac.get_resource_policy, resourceArn=arn)
    if err:
        if "ResourceNotFound" in err:
            return "unrestricted", "sigv4 without resource policy"
        return "unknown", f"resource policy unreadable: {err}"
    doc = _decode_policy_doc((resp or {}).get("policy"))
    if doc is None:
        return "unrestricted", "sigv4 without resource policy"
    for st in _as_list(doc.get("Statement")):
        if (
            isinstance(st, dict)
            and st.get("Effect") == "Deny"
            and _action_matches(_as_list(st.get("Action")), "bedrock-agentcore:InvokeAgentRuntime")
        ):
            return "restricted", "sigv4 resource policy with Deny on InvokeAgentRuntime"
    return "unrestricted", "sigv4 resource policy without Deny on InvokeAgentRuntime"


def _assess_tool_gating_and_policy(
    aws: AwsClients,
    runtimes: list[dict[str, Any]],
    gateways: list[dict[str, Any]],
    policy_engines: list[dict[str, Any]],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    ac = aws.client("bedrock-agentcore-control")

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

    # Gateway bypass: AWS warns a caller who reaches the runtime directly bypasses the
    # gateway's policies, guardrails, and interceptors entirely.
    unrestricted_rt: list[str] = []
    unknown_rt: list[str] = []
    restricted_rt: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        state, detail = _runtime_gateway_restriction(ac, rt)
        bucket = {"restricted": restricted_rt, "unrestricted": unrestricted_rt}.get(
            state, unknown_rt
        )
        bucket.append(f"{name}({detail})")
    if not runtimes:
        bypass_status: Any = "pass"
        bypass_sev: Any = "info"
        bypass_ev = "no runtimes"
    elif not gateways:
        bypass_status, bypass_sev = "warn", "high"
        bypass_ev = "no gateway fronts the runtimes; callers invoke runtimes directly"
    elif unrestricted_rt:
        bypass_status, bypass_sev = "warn", "high"
        bypass_ev = f"directly_invocable={unrestricted_rt}, restricted={restricted_rt}"
    elif unknown_rt:
        bypass_status, bypass_sev = "warn", "low"
        bypass_ev = f"unknown={unknown_rt}, restricted={restricted_rt}"
    else:
        bypass_status, bypass_sev = "pass", "info"
        bypass_ev = f"restricted={restricted_rt}"
    findings.append(
        make_finding(
            "runtime-reachable-only-via-gateway",
            "Runtimes accept invocations only through their gateway "
            "(JWT allowedWorkloadConfiguration or SigV4 resource-policy Deny)",
            bypass_status,
            bypass_sev,
            ["MAP 4.2", "MANAGE 1.3"],
            bypass_ev,
        )
    )

    # Outbound: token passthrough replays the caller's token to the target; AWS recommends
    # on-behalf-of token exchange instead for production.
    passthrough: list[str] = []
    target_errors: list[str] = []
    for gw in gateways:
        gid = gw.get("gatewayId")
        gname = gw.get("name") or gid or "unknown"
        targets, t_err = _safe_call(
            _paginate_list, ac.list_gateway_targets, "items", gatewayIdentifier=gid
        )
        if t_err:
            target_errors.append(f"{gname}: {t_err}")
            continue
        for tgt in targets or []:
            detail, d_err = _safe_call(
                ac.get_gateway_target, gatewayIdentifier=gid, targetId=tgt.get("targetId")
            )
            if d_err:
                target_errors.append(f"{gname}/{tgt.get('name')}: {d_err}")
                continue
            for cpc in (detail or {}).get("credentialProviderConfigurations", []):
                if str(cpc.get("credentialProviderType", "")).upper() == "JWT_PASSTHROUGH":
                    passthrough.append(f"{gname}/{tgt.get('name') or tgt.get('targetId')}")
    pt_status: Any = "warn" if passthrough or target_errors else "pass"
    findings.append(
        make_finding(
            "gateway-targets-no-jwt-passthrough",
            "Gateway targets use on-behalf-of exchange or scoped credentials, not JWT passthrough",
            pt_status,
            "medium" if passthrough else ("low" if target_errors else "info"),
            ["MAP 4.2", "MANAGE 1.3"],
            f"passthrough_targets={passthrough}"
            + (f", errors={target_errors}" if target_errors else ""),
        )
    )

    return attach_rmf(
        {
            "checks": {
                "enforcing_gateways": enforcing,
                "log_only_gateways": log_only,
                "gateways_without_policy_engine": no_engine,
                "policy_engine_count": len(policy_engines),
                "directly_invocable_runtimes": unrestricted_rt,
                "gateway_restricted_runtimes": restricted_rt,
                "jwt_passthrough_targets": passthrough,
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

    # 3. No general internet egress: a VPC runtime has general egress when a subnet routes
    #    0.0.0.0/0 (or ::/0) to an internet or NAT gateway AND a security group allows all
    #    outbound traffic to anywhere. PUBLIC-mode runtimes have internet egress by design.
    ec2 = aws.client("ec2")
    open_egress: list[str] = [f"{p.split('(')[0]}(PUBLIC network mode)" for p in public_runtimes]
    egress_unknown: list[str] = []
    for rt in runtimes:
        name = rt.get("agentRuntimeName") or rt.get("agentRuntimeId", "unknown")
        net = rt.get("networkConfiguration") or {}
        if str(net.get("networkMode", "PUBLIC")).upper() != "VPC":
            continue
        cfg = net.get("networkModeConfig") or {}
        subnets = list(cfg.get("subnets") or [])
        sgs = list(cfg.get("securityGroups") or [])
        rts, rt_err = _safe_call(
            ec2.describe_route_tables,
            Filters=[{"Name": "association.subnet-id", "Values": subnets}],
        )
        if rt_err:
            egress_unknown.append(f"{name}: {rt_err}")
            continue
        associated: set[str] = set()
        default_route = False
        for table in (rts or {}).get("RouteTables", []):
            for assoc in table.get("Associations", []):
                if assoc.get("SubnetId"):
                    associated.add(str(assoc["SubnetId"]))
            for route in table.get("Routes", []):
                dest = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
                target = str(route.get("GatewayId") or route.get("NatGatewayId") or "")
                if dest in ("0.0.0.0/0", "::/0") and target.startswith(("igw-", "nat-")):
                    default_route = True
        unassociated = sorted(set(subnets) - associated)
        sg_resp, sg_err = _safe_call(ec2.describe_security_groups, GroupIds=sgs)
        if sg_err:
            egress_unknown.append(f"{name}: {sg_err}")
            continue
        sg_open = False
        for sg in (sg_resp or {}).get("SecurityGroups", []):
            for perm in sg.get("IpPermissionsEgress", []):
                anywhere = any(
                    r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])
                ) or any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                if anywhere and str(perm.get("IpProtocol")) == "-1":
                    sg_open = True
        if default_route and sg_open:
            open_egress.append(f"{name}(default route to internet/NAT and all-open security group)")
        elif unassociated:
            egress_unknown.append(f"{name}: subnets on the VPC main route table {unassociated}")

    if open_egress:
        eg_status: Any = "fail"
        eg_sev: Any = "high"
    elif egress_unknown:
        eg_status, eg_sev = "warn", "low"
    else:
        eg_status, eg_sev = "pass", "info"
    findings.append(
        make_finding(
            "runtime-no-general-egress",
            "Runtimes have no general internet egress; data leaves only through approved paths",
            eg_status,
            eg_sev,
            ["MAP 4.2", "MANAGE 1.3"],
            f"open_egress={open_egress}"
            + (f", not_evaluated={egress_unknown}" if egress_unknown else ""),
        )
    )

    return attach_rmf(
        {
            "checks": {
                "vpc_runtimes": vpc_runtimes,
                "public_runtimes": public_runtimes,
                "runtimes_with_general_egress": open_egress,
                "memories_missing_cmk": no_cmk,
                "kms_rotation_disabled": no_rotation,
                "memories_excessive_ttl": excessive_ttl,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def _assess_safety_guardrails_and_evals(
    aws: AwsClients, scope: str | None = None
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    bedrock = aws.client("bedrock")

    raw_guardrails, gr_err = _safe_call(_paginate_list, bedrock.list_guardrails, "guardrails")
    guardrails = [g for g in raw_guardrails or [] if in_scope(g.get("name"), scope)]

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

    checks: dict[str, Any] = {}
    if scope:
        checks["guardrails_in_scope"] = [g.get("name") for g in guardrails]
    return attach_rmf(
        {
            "checks": {
                **checks,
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
    runtime_role_docs: RoleDocs,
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

    # Gateway data events (tool calls with identity) are off by default in CloudTrail.
    data_event_trails: list[str] = []
    for tname in active_trails:
        sel, sel_err = _safe_call(ct.get_event_selectors, TrailName=tname)
        if sel_err:
            continue
        for adv in (sel or {}).get("AdvancedEventSelectors", []):
            fields = {
                str(fs.get("Field")): [str(v) for v in fs.get("Equals", [])]
                for fs in adv.get("FieldSelectors", [])
            }
            if GATEWAY_DATA_EVENT_RESOURCE_TYPE in fields.get(
                "resources.type", []
            ) and "Data" in fields.get("eventCategory", []):
                data_event_trails.append(tname)
    de_ok = bool(data_event_trails) or not gateways
    findings.append(
        make_finding(
            "gateway-data-events-logged",
            "CloudTrail records AgentCore Gateway data events (tool calls), which are off "
            "by default",
            "pass" if de_ok else "warn",
            "info" if de_ok else "medium",
            ["MEASURE 2.8", "MANAGE 4.1"],
            f"trails_with_gateway_data_events={data_event_trails}, gateways={len(gateways)}",
        )
    )

    # Agent code holds the execution role's credentials; if that role can write logs or
    # traces, the agent (or injected code) can append to its own record.
    telemetry_writers = _roles_allowing(runtime_role_docs, TELEMETRY_WRITE_ACTIONS)
    tw_ok = not telemetry_writers
    findings.append(
        make_finding(
            "execution-role-cannot-write-telemetry",
            "Runtime execution roles cannot append to logs or traces; the audit record is "
            "written outside the agent's credentials",
            "pass" if tw_ok else "warn",
            "info" if tw_ok else "medium",
            ["MEASURE 2.8", "MANAGE 4.1"],
            f"telemetry_write_grants={telemetry_writers} (platform logging may require some "
            "of these; keep an authoritative copy the role cannot write)",
        )
    )

    return attach_rmf(
        {
            "checks": {
                "trails_with_gateway_data_events": data_event_trails,
                "execution_roles_with_telemetry_write": telemetry_writers,
                "active_trails": active_trails,
                "validated_multi_region_trails": validated_trails,
                "enforcing_killswitch_gateways": enforcing_gws,
            },
            "compliant": all(f["status"] != "fail" for f in findings),
        },
        findings,
    )


def assess_account(aws: AwsClients, region: str, scope: str | None = None) -> dict[str, Any]:
    """Run all 6 read-only AWS Bedrock AgentCore NIST AI RMF 1.0 domains.

    ``scope`` limits the assessment to one workload in a shared account: only
    runtimes, gateways, policy engines, memories and guardrails whose names
    start with it are assessed. Account-level checks (CloudTrail, IAM holders
    of broad managed policies) still cover the whole account.
    """
    t0 = time.monotonic()
    sts = aws.client("sts")
    ident, _ = _safe_call(sts.get_caller_identity)
    account_id = str((ident or {}).get("Account", "unknown"))

    ac = aws.client("bedrock-agentcore-control")

    raw_runtimes, _ = _safe_call(_paginate_list, ac.list_agent_runtimes, "agentRuntimes")
    raw_runtimes = [r for r in raw_runtimes or [] if in_scope(r.get("agentRuntimeName"), scope)]
    runtimes: list[dict[str, Any]] = []
    for r in raw_runtimes:
        detail, err = _safe_call(ac.get_agent_runtime, agentRuntimeId=r["agentRuntimeId"])
        runtimes.append({**r, **(detail or {})} if not err else r)

    raw_gateways, _ = _safe_call(_paginate_list, ac.list_gateways, "items")
    raw_gateways = [g for g in raw_gateways or [] if in_scope(g.get("name"), scope)]
    gateways: list[dict[str, Any]] = []
    for g in raw_gateways:
        detail, err = _safe_call(ac.get_gateway, gatewayIdentifier=g["gatewayId"])
        inner = (detail or {}).get("gateway", detail) if not err else {}
        gateways.append({**g, **(inner or {})})

    raw_engines, _ = _safe_call(_paginate_list, ac.list_policy_engines, "policyEngines")
    policy_engines = [e for e in raw_engines or [] if in_scope(e.get("name"), scope)]

    raw_memories, _ = _safe_call(_paginate_list, ac.list_memories, "memories")
    raw_memories = [m for m in raw_memories or [] if in_scope(m.get("name") or m.get("id"), scope)]
    memories: list[dict[str, Any]] = []
    for m in raw_memories:
        detail, err = _safe_call(ac.get_memory, memoryId=m["id"])
        inner = (detail or {}).get("memory", detail) if not err else {}
        memories.append({**m, **(inner or {})})

    runtime_role_docs, _ = _collect_role_policy_docs(aws, _runtime_role_arns(runtimes))

    domains = {
        "1_inventory_and_supply_chain": _assess_inventory_and_supply_chain(
            runtimes, gateways, memories, policy_engines
        ),
        "2_identity_and_credentials": _assess_identity_and_credentials(
            aws, runtimes, gateways, runtime_role_docs
        ),
        "3_tool_gating_and_policy": _assess_tool_gating_and_policy(
            aws, runtimes, gateways, policy_engines
        ),
        "4_isolation_network_and_memory": _assess_isolation_network_and_memory(
            aws, runtimes, memories
        ),
        "5_safety_guardrails_and_evals": _assess_safety_guardrails_and_evals(aws, scope),
        "6_audit_and_killswitch": _assess_audit_and_killswitch(aws, gateways, runtime_role_docs),
    }

    all_findings: list[dict[str, Any]] = []
    for payload in domains.values():
        for f in payload["findings"]:
            f["control_id"] = FINDING_CONTROLS[f["id"]]
            all_findings.append(f)

    rmf = rollup_domains(domains)
    overall_compliant = all(bool(d.get("compliant", True)) for d in domains.values())
    result: dict[str, Any] = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "task": "assess-agentcore-posture",
        "assessor": "security-sonar-agentcore-assessor",
        "control_catalog": {"name": CATALOG_NAME, "version": CATALOG_VERSION},
        "account_id": account_id,
        "region": region,
        "overall_compliant": overall_compliant,
        "controls": rollup_controls(all_findings),
        "nist_ai_rmf_summary": rmf,
        "domains": domains,
        "timings_s": {"collect": round(time.monotonic() - t0, 2)},
    }
    if scope:
        result["scope"] = {
            "name_prefix": scope,
            "assessed": {
                "runtimes": [r.get("agentRuntimeName") for r in runtimes],
                "gateways": [g.get("name") for g in gateways],
                "policy_engines": [e.get("name") for e in policy_engines],
                "memories": [m.get("name") or m.get("id") for m in memories],
                "guardrails": domains["5_safety_guardrails_and_evals"]["checks"][
                    "guardrails_in_scope"
                ],
            },
            "account_wide": [
                "CloudTrail trails",
                "IAM principals holding broad AgentCore managed policies",
            ],
        }
    return result


__all__ = [
    "FINDING_CONTROLS",
    "SCHEMA_VERSION",
    "AwsClients",
    "BotoSessionAdapter",
    "assess_account",
    "summarize_rmf",
]
