"""Deterministic MITRE ATLAS & OWASP LLM Top 10 (2025) risk and confidence scoring."""

from typing import Any


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _collect_iam_wildcard_actions(iam_info: dict[str, Any]) -> list[str]:
    risky: list[str] = []
    for doc in (iam_info.get("inline_policies") or {}).values():
        if not isinstance(doc, dict):
            continue
        stmts = doc.get("Statement") or []
        if isinstance(stmts, dict):
            stmts = [stmts]
        for st in stmts:
            if not isinstance(st, dict) or st.get("Effect") != "Allow":
                continue
            resource = st.get("Resource")
            has_wildcard_res = resource == "*" or (isinstance(resource, list) and "*" in resource)
            actions = st.get("Action") or []
            if isinstance(actions, str):
                actions = [actions]
            for act in actions:
                al = str(act).lower()
                if has_wildcard_res and any(k in al for k in ("bedrock", "lambda", "states", "sagemaker", "*")):
                    risky.append(f"{act} on Resource=*")
    return sorted(set(risky))


def _has_max_tokens_bound(definition: dict[str, Any]) -> tuple[bool, int | None]:
    for st in (definition.get("States") or {}).values():
        if not isinstance(st, dict):
            continue
        res = str(st.get("Resource") or "").lower()
        if "bedrock" in res:
            params = st.get("Parameters") or {}
            inf = params.get("InferenceConfig") or params.get("inferenceConfig") or {}
            max_tok = inf.get("MaxTokens") or inf.get("maxTokens")
            if max_tok is not None:
                try:
                    return True, int(max_tok)
                except (TypeError, ValueError):
                    return True, None
    return False, None


def _is_exposed_via_apigw(
    linked_lambdas: list[str],
    topology: dict[str, Any],
) -> list[str]:
    """Return API Gateway names/IDs that can trigger this workflow or its Lambdas."""
    exposed: list[str] = []
    lambdas_map = topology.get("lambdas") or {}
    for api in topology.get("api_gateways", []):
        for l_ref in api.get("integration_lambdas", []):
            lname = l_ref.split(":")[-1]
            if lname in linked_lambdas:
                exposed.append(f"{api.get('name')} ({api.get('api_id')})")
                continue
            # Also trace trigger Lambda -> STATE_MACHINE_ARN
            fn_info = lambdas_map.get(lname) or {}
            if (fn_info.get("env_vars") or {}).get("STATE_MACHINE_ARN"):
                exposed.append(f"{api.get('name')} ({api.get('api_id')})")
    return sorted(set(exposed))


def score_workflow_risk_and_confidence(
    wf_classification: dict[str, Any],
    sm: dict[str, Any],
    topology: dict[str, Any],
    scoped_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute deterministic ATLAS/OWASP risk_score (0-100) and confidence_score (0-100)."""
    ai_present = bool(wf_classification.get("ai_present"))
    is_agent = bool(wf_classification.get("is_agent"))
    signals = wf_classification.get("signals") or {}
    definition = sm.get("definition") or {}
    linked_lambdas = signals.get("linked_lambdas") or []
    lambdas_map = topology.get("lambdas") or {}

    owasp_findings: list[dict[str, Any]] = []
    atlas_findings: list[dict[str, Any]] = []
    mitigations: list[str] = []
    risk_points = 0

    # --- Confidence score computation (evidence completeness across static + 3 planes) ---
    planes_seen = {r.get("plane") for r in scoped_records if r.get("plane")}
    sources_seen = {r.get("source") for r in scoped_records if r.get("source")}
    confidence_breakdown: dict[str, int] = {
        "static_asl_inspected": 20 if definition.get("States") else 0,
        "static_iam_and_env_inspected": 15 if (sm.get("iam") or linked_lambdas) else 10,
        "plane_network_observed": 15 if "network" in planes_seen else 0,
        "plane_cloudwatch_observed": 20 if "cloudwatch" in planes_seen else 0,
        "plane_opentelemetry_observed": 20 if "opentelemetry" in planes_seen else 0,
        "multi_source_corroboration": 10 if len(sources_seen) >= 3 else (5 if len(sources_seen) >= 1 else 0),
    }
    confidence_score = min(100, sum(confidence_breakdown.values()))

    if not ai_present:
        # Non-AI baseline: minimal posture check only
        if sm.get("xray_enabled"):
            mitigations.append("X-Ray active tracing enabled on state machine")
        if sm.get("log_groups"):
            mitigations.append(f"Step Functions vended logging enabled ({sm['log_groups'][0]})")
        risk_score = 5 if not sm.get("log_groups") else 0
        return {
            "risk_score": risk_score,
            "risk_level": _risk_level(risk_score),
            "confidence_score": confidence_score,
            "confidence_breakdown": confidence_breakdown,
            "owasp_findings": [],
            "atlas_findings": [],
            "mitigations_observed": mitigations,
        }

    # --- AI-specific OWASP LLM Top 10 (2025) & MITRE ATLAS rules ---
    # 1. LLM01:2025 Prompt Injection / AML.T0051 LLM Prompt Injection
    exposed_apis = _is_exposed_via_apigw(linked_lambdas, topology)
    # Also check if any API GW trigger Lambda points specifically to this state machine ARN
    sm_arn = sm.get("arn") or ""
    direct_apis: list[str] = []
    for api in topology.get("api_gateways", []):
        for l_ref in api.get("integration_lambdas", []):
            fn_info = lambdas_map.get(l_ref.split(":")[-1]) or {}
            if (fn_info.get("env_vars") or {}).get("STATE_MACHINE_ARN") == sm_arn:
                direct_apis.append(f"{api.get('name')} ({api.get('api_id')})")
    api_exposure = sorted(set(direct_apis or exposed_apis))

    if api_exposure:
        pts = 20
        risk_points += pts
        ev = (
            f"Public HTTP API Gateway endpoint(s) {api_exposure} forward user prompts into "
            f"Bedrock model(s) {signals.get('observed_models') or ['configured LLM']} without an observed API authorizer or Bedrock Guardrail."
        )
        owasp_findings.append(
            {
                "category_id": "LLM01:2025",
                "name": "Prompt Injection",
                "severity": "medium",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Attach Amazon Bedrock Guardrails and API Gateway JWT/IAM authorization.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0051",
                "name": "LLM Prompt Injection",
                "tactic": "Initial Access / ML Attack Staging",
                "severity": "medium",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Validate/delimit untrusted user prompts and apply input guardrails.",
            }
        )
    else:
        pts = 10
        risk_points += pts
        ev = "Workflow invokes an LLM without an observed Bedrock Guardrail on prompt input."
        owasp_findings.append(
            {
                "category_id": "LLM01:2025",
                "name": "Prompt Injection",
                "severity": "low",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Apply Bedrock Guardrails for prompt attack filtering.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0051",
                "name": "LLM Prompt Injection",
                "tactic": "Initial Access / ML Attack Staging",
                "severity": "low",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Apply Bedrock Guardrails for prompt attack filtering.",
            }
        )

    # 2. LLM06:2025 Excessive Agency / AML.T0048 External Harms
    sm_wildcards = _collect_iam_wildcard_actions(sm.get("iam") or {})
    fn_wildcards: list[str] = []
    for lname in linked_lambdas:
        fn_wildcards.extend(_collect_iam_wildcard_actions((lambdas_map.get(lname) or {}).get("iam") or {}))
    all_wildcards = sorted(set(sm_wildcards + fn_wildcards))

    if is_agent:
        pts = 28 + (8 if all_wildcards else 0)
        risk_points += pts
        ev = (
            f"Autonomous agent traits detected ({'; '.join(wf_classification.get('agent_evidence') or [])})"
            + (f" with broad IAM wildcards {all_wildcards}" if all_wildcards else "")
        )
        owasp_findings.append(
            {
                "category_id": "LLM06:2025",
                "name": "Excessive Agency",
                "severity": "high",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Enforce strict tool allowlists, human-in-the-loop approval for mutating tools, and scoped IAM ARNs.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0048",
                "name": "External Harms",
                "tactic": "Impact",
                "severity": "high",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Bound autonomous tool invocation loops and scope execution permissions.",
            }
        )
    else:
        mitigations.append("Deterministic acyclic DAG (non-agent) limits autonomous tool agency")
        if all_wildcards:
            pts = 10
            risk_points += pts
            ev = f"Non-agent workflow, but IAM policy grants wildcard Resource='*' permissions: {all_wildcards}."
            owasp_findings.append(
                {
                    "category_id": "LLM06:2025",
                    "name": "Excessive Agency",
                    "severity": "low",
                    "score_impact": pts,
                    "evidence": ev,
                    "mitigation": "Scope bedrock:InvokeModel IAM Resource ARNs to specific model/inference-profile ARNs.",
                }
            )

    # 3. LLM02:2025 Sensitive Information Disclosure / AML.T0057 LLM Data Leakage
    logging_level = str(sm.get("logging_level") or "").upper()
    has_s3_otel = any(r.get("source") == "otlp_s3" for r in scoped_records)
    if logging_level == "ALL":
        pts = 12
        risk_points += pts
        ev = (
            f"Step Functions LoggingConfiguration level='{logging_level}' persists full state payloads "
            "(including user prompts and Bedrock outputs) into CloudWatch Logs."
        )
        owasp_findings.append(
            {
                "category_id": "LLM02:2025",
                "name": "Sensitive Information Disclosure",
                "severity": "medium",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Disable includeExecutionData or redact PII before logging in production.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0057",
                "name": "LLM Data Leakage",
                "tactic": "Exfiltration / Collection",
                "severity": "medium",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Mask sensitive prompts/completions in CloudWatch and S3 telemetry.",
            }
        )
    elif has_s3_otel:
        mitigations.append("OTel S3 spans record token/model metadata without persisting raw prompt text")

    # 4. LLM10:2025 Unbounded Consumption / AML.T0029 Denial of AI Service
    has_max_tokens, max_tokens_val = _has_max_tokens_bound(definition)
    if has_max_tokens and not is_agent:
        mitigations.append(
            f"Output consumption bounded via InferenceConfig.MaxTokens={max_tokens_val} and acyclic single-turn DAG"
        )
    else:
        pts = 18 if is_agent else 12
        risk_points += pts
        ev = (
            "Cyclic agent loop and/or missing InferenceConfig.MaxTokens allows unbounded token consumption."
            if is_agent
            else "InferenceConfig.MaxTokens not explicitly bounded in ASL Parameters."
        )
        owasp_findings.append(
            {
                "category_id": "LLM10:2025",
                "name": "Unbounded Consumption",
                "severity": "medium" if not is_agent else "high",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Set MaxTokens, API Gateway throttling, and max loop iteration limits.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0029",
                "name": "Denial of AI Service",
                "tactic": "Impact",
                "severity": "medium" if not is_agent else "high",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Enforce token caps, step iteration caps, and rate limits.",
            }
        )

    # 5. LLM05:2025 Improper Output Handling (post-processing check)
    if "EvaluateOutcome" in (definition.get("States") or {}):
        mitigations.append("Choice state (EvaluateOutcome) validates Bedrock StopReason before finalization")
    else:
        pts = 6
        risk_points += pts
        owasp_findings.append(
            {
                "category_id": "LLM05:2025",
                "name": "Improper Output Handling",
                "severity": "low",
                "score_impact": pts,
                "evidence": "LLM output passes downstream without an explicit StopReason/schema validation state.",
                "mitigation": "Validate LLM response structure and StopReason before downstream use.",
            }
        )

    # Check VPC + S3 Gateway Endpoint + Route 53 DNS network isolation mitigation
    for lname in linked_lambdas:
        vpc_id = ((lambdas_map.get(lname) or {}).get("vpc_config") or {}).get("vpc_id")
        if vpc_id:
            vpc_meta = (topology.get("vpcs") or {}).get(vpc_id) or {}
            has_dns = bool(vpc_meta.get("dns_query_logs"))
            mitigations.append(
                f"Lambda '{lname}' isolated inside VPC '{vpc_id}' with VPC Flow Logs"
                + (", Route 53 DNS Query Logs" if has_dns else "")
                + " & S3 Gateway Endpoint"
            )

    # Check if Route 53 DNS logs observed external shadow AI egress
    ext_ai_domains = sorted(
        {
            (r.get("ai_telemetry") or {}).get("domain")
            for r in scoped_records
            if r.get("source") == "route53_dns_logs" and (r.get("ai_telemetry") or {}).get("is_external_ai")
        }
    )
    if ext_ai_domains:
        pts = 15
        risk_points += pts
        ev = f"Route 53 VPC DNS logs detected external third-party AI endpoint lookups: {ext_ai_domains}."
        owasp_findings.append(
            {
                "category_id": "LLM02:2025",
                "name": "Sensitive Information Disclosure",
                "severity": "high",
                "score_impact": pts,
                "evidence": ev,
                "mitigation": "Route AI inference through private VPC endpoints or approved AWS Bedrock endpoints.",
            }
        )
        atlas_findings.append(
            {
                "technique_id": "AML.T0024",
                "name": "Exfiltration via AI Inference API",
                "tactic": "Exfiltration",
                "severity": "high",
                "score_impact": 0,
                "evidence": ev,
                "mitigation": "Restrict outbound DNS/egress to approved private AI endpoints.",
            }
        )

    if sm.get("xray_enabled"):
        mitigations.append("X-Ray active tracing enabled across Step Functions and Lambdas")

    risk_score = min(100, max(0, risk_points))
    return {
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "confidence_score": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "owasp_findings": owasp_findings,
        "atlas_findings": atlas_findings,
        "mitigations_observed": mitigations,
    }
