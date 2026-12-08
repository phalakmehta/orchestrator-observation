"""Explainable AI Presence & Agent vs. Non-Agent Classification Engine."""

import json
from datetime import datetime, timezone
from typing import Any

from orchestrator.judge import LLMJudge, combine_deterministic_and_judge
from orchestrator.risk_scorer import score_workflow_risk_and_confidence

AI_SERVICE_KEYWORDS = (
    "bedrock",
    "sagemaker",
    "comprehend",
    "textract",
    "rekognition",
    "translate",
    "polly",
    "lex",
)
AGENT_SERVICE_KEYWORDS = (
    "bedrock-agent",
    "bedrock-agentcore",
    "invokeagent",
    "bedrock:invokeagent",
)
LLM_ENV_KEYS = (
    "BEDROCK_MODEL_ID",
    "LLM_MODEL",
    "MODEL_ID",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GENAI_MODEL",
)
AGENT_ENV_KEYS = (
    "AGENT_TOOLS",
    "REACT_LOOP",
    "BEDROCK_AGENT_ID",
    "AGENT_ID",
    "AGENT_ALIAS_ID",
    "MAX_AGENT_ITERATIONS",
)


def analyze_asl_graph(definition: dict[str, Any]) -> dict[str, Any]:
    """Inspect ASL state machine graph for AI/agent resources and cyclic feedback loops."""
    states = definition.get("States") or {}
    edges: dict[str, list[str]] = {}
    ai_states: list[dict[str, str]] = []
    agent_states: list[dict[str, str]] = []
    choice_states: list[str] = []
    map_states: list[str] = []

    def collect_edges(state_name: str, st: dict[str, Any]) -> list[str]:
        targets: list[str] = []
        if isinstance(st.get("Next"), str):
            targets.append(st["Next"])
        for ch in st.get("Choices", []) or []:
            if isinstance(ch, dict) and isinstance(ch.get("Next"), str):
                targets.append(ch["Next"])
        if isinstance(st.get("Default"), str):
            targets.append(st["Default"])
        for ct in st.get("Catch", []) or []:
            if isinstance(ct, dict) and isinstance(ct.get("Next"), str):
                targets.append(ct["Next"])
        return targets

    for sname, st in states.items():
        if not isinstance(st, dict):
            continue
        stype = str(st.get("Type") or "")
        res = str(st.get("Resource") or "")
        res_lower = res.lower()

        if stype == "Choice":
            choice_states.append(sname)
        elif stype == "Map":
            map_states.append(sname)

        if any(k in res_lower for k in AGENT_SERVICE_KEYWORDS):
            agent_states.append({"state": sname, "resource": res})
            ai_states.append({"state": sname, "resource": res})
        elif any(k in res_lower for k in AI_SERVICE_KEYWORDS):
            ai_states.append({"state": sname, "resource": res})

        edges[sname] = collect_edges(sname, st)

    # Cycle detection via DFS (3-color: 0=unvisited, 1=visiting, 2=visited)
    color: dict[str, int] = {k: 0 for k in states}
    stack: list[str] = []
    cycles: list[list[str]] = []

    def dfs(node: str) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in edges.get(node, []):
            if nxt not in color:
                continue
            if color[nxt] == 1:
                idx = stack.index(nxt)
                cycles.append(stack[idx:] + [nxt])
            elif color[nxt] == 0:
                dfs(nxt)
        stack.pop()
        color[node] = 2

    start_at = definition.get("StartAt")
    if isinstance(start_at, str) and start_at in color:
        dfs(start_at)
    for node in list(color.keys()):
        if color[node] == 0:
            dfs(node)

    # Check if any cycle is an agentic feedback loop (involves an AI state or Choice/Map -> Task loop)
    feedback_cycles: list[list[str]] = []
    ai_state_names = {a["state"] for a in ai_states}
    for cyc in cycles:
        cyc_set = set(cyc)
        if cyc_set & ai_state_names or cyc_set & set(choice_states) or cyc_set & set(map_states):
            feedback_cycles.append(cyc)

    return {
        "state_count": len(states),
        "edges": edges,
        "ai_states": ai_states,
        "agent_states": agent_states,
        "choice_states": choice_states,
        "map_states": map_states,
        "cycles": cycles,
        "feedback_cycles": feedback_cycles,
        "has_cycle": len(cycles) > 0,
        "has_feedback_loop": len(feedback_cycles) > 0,
    }


def _policy_statements(iam_info: dict[str, Any]) -> list[dict[str, Any]]:
    stmts: list[dict[str, Any]] = []
    for doc in (iam_info.get("inline_policies") or {}).values():
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except json.JSONDecodeError:
                continue
        if isinstance(doc, dict):
            raw_stmts = doc.get("Statement") or []
            if isinstance(raw_stmts, dict):
                raw_stmts = [raw_stmts]
            stmts.extend(s for s in raw_stmts if isinstance(s, dict))
    return stmts


def _scan_iam_actions(iam_info: dict[str, Any]) -> tuple[list[str], list[str]]:
    ai_actions: list[str] = []
    agent_actions: list[str] = []
    for stmt in _policy_statements(iam_info):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action") or []
        if isinstance(actions, str):
            actions = [actions]
        for act in actions:
            act_l = str(act).lower()
            if any(k in act_l for k in ("bedrock-agent", "bedrock:invokeagent", "agentcore")):
                agent_actions.append(str(act))
                ai_actions.append(str(act))
            elif any(act_l.startswith(f"{svc}:") or svc in act_l for svc in AI_SERVICE_KEYWORDS):
                ai_actions.append(str(act))
    return sorted(set(ai_actions)), sorted(set(agent_actions))


def _scope_records_for_workflow(
    sm: dict[str, Any],
    linked_lambda_names: set[str],
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return telemetry records belonging to this workflow or its correlated traces."""
    sm_arn = sm.get("arn") or ""
    sm_name = sm.get("name") or ""
    exec_arn_prefix = sm_arn.replace(":stateMachine:", ":execution:") + ":" if ":stateMachine:" in sm_arn else ""
    exec_names = {ex.get("name") for ex in sm.get("executions", []) if ex.get("name")}
    exec_arns = {ex.get("execution_arn") for ex in sm.get("executions", []) if ex.get("execution_arn")}

    seed_trace_ids: set[str] = set()
    seed_exec_ids: set[str] = set(exec_names)

    for rec in records:
        ck = rec.get("correlation_keys") or {}
        res_id = str(rec.get("resource_id") or "")
        ex_arn = ck.get("execution_arn") or ""
        if (
            res_id == sm_arn
            or res_id == sm_name
            or res_id in linked_lambda_names
            or ex_arn in exec_arns
            or (exec_arn_prefix and ex_arn.startswith(exec_arn_prefix))
            or (ck.get("exec_id") and ck["exec_id"] in exec_names)
        ):
            if rec.get("trace_id"):
                seed_trace_ids.add(rec["trace_id"])
            if ck.get("exec_id"):
                seed_exec_ids.add(ck["exec_id"])

    scoped: list[dict[str, Any]] = []
    for rec in records:
        ck = rec.get("correlation_keys") or {}
        res_id = str(rec.get("resource_id") or "")
        ex_arn = ck.get("execution_arn") or ""
        tid = rec.get("trace_id")
        eid = ck.get("exec_id")
        if (
            res_id == sm_arn
            or res_id == sm_name
            or res_id in linked_lambda_names
            or ex_arn in exec_arns
            or (exec_arn_prefix and ex_arn.startswith(exec_arn_prefix))
            or (eid and eid in seed_exec_ids)
            or (tid and tid in seed_trace_ids)
        ):
            scoped.append(rec)
    return scoped


def classify_workflow(
    sm: dict[str, Any],
    lambdas_map: dict[str, dict[str, Any]],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Classify a single workflow into non-ai-workflow | ai-workflow-non-agent | ai-agent."""
    sm_name = sm.get("name") or sm.get("arn") or "unknown"
    sm_arn = sm.get("arn") or ""
    definition = sm.get("definition") or {}

    asl_analysis = analyze_asl_graph(definition)

    # Resolve linked Lambdas from ASL refs
    linked_lambdas: dict[str, dict[str, Any]] = {}
    for ref in sm.get("lambda_refs", []):
        ref_name = ref.split(":")[-1]
        if ref_name in lambdas_map:
            linked_lambdas[ref_name] = lambdas_map[ref_name]
        elif ref in lambdas_map:
            linked_lambdas[ref] = lambdas_map[ref]

    ai_evidence: list[str] = []
    agent_evidence: list[str] = []

    # 1. Static ASL signals
    for st in asl_analysis["ai_states"]:
        ai_evidence.append(f"ASL state '{st['state']}' invokes AI resource '{st['resource']}'")
    for st in asl_analysis["agent_states"]:
        agent_evidence.append(f"ASL state '{st['state']}' invokes AWS agent resource '{st['resource']}'")
    if asl_analysis["has_feedback_loop"]:
        agent_evidence.append(
            f"ASL graph contains cyclic feedback back-edge(s): {asl_analysis['feedback_cycles']}"
        )

    # 2. Static IAM signals (State Machine + Linked Lambdas)
    sm_ai_acts, sm_agent_acts = _scan_iam_actions(sm.get("iam") or {})
    if sm_ai_acts:
        ai_evidence.append(f"State machine IAM role grants AI permissions: {sm_ai_acts}")
    if sm_agent_acts:
        agent_evidence.append(f"State machine IAM role grants Agent permissions: {sm_agent_acts}")

    for fn_name, fn_info in linked_lambdas.items():
        fn_ai_acts, fn_agent_acts = _scan_iam_actions(fn_info.get("iam") or {})
        if fn_ai_acts:
            ai_evidence.append(f"Linked Lambda '{fn_name}' IAM role grants AI permissions: {fn_ai_acts}")
        if fn_agent_acts:
            agent_evidence.append(f"Linked Lambda '{fn_name}' IAM role grants Agent permissions: {fn_agent_acts}")

        env_vars = fn_info.get("env_vars") or {}
        for k in LLM_ENV_KEYS:
            if env_vars.get(k):
                ai_evidence.append(f"Linked Lambda '{fn_name}' env var '{k}={env_vars[k]}' indicates LLM usage")
        for k in AGENT_ENV_KEYS:
            if env_vars.get(k):
                agent_evidence.append(f"Linked Lambda '{fn_name}' env var '{k}' indicates autonomous agent loop/tools")

    # 3. Observed Telemetry signals
    scoped_records = _scope_records_for_workflow(sm, set(linked_lambdas.keys()), records)
    observed_models: set[str] = set()
    observed_finish_reasons: set[str] = set()
    llm_calls_by_exec: dict[str, int] = {}

    for rec in scoped_records:
        ai_tel = rec.get("ai_telemetry")
        if isinstance(ai_tel, dict) and ai_tel:
            model_id = ai_tel.get("model_id")
            if model_id:
                observed_models.add(str(model_id))
            src = rec.get("source")
            op = rec.get("operation")
            if src == "otlp_s3" and model_id:
                ai_evidence.append(f"OTLP S3 span '{op}' recorded gen_ai.request.model='{model_id}'")
            elif src == "xray":
                ai_evidence.append(f"X-Ray subsegment '{op}' observed AI service call")
            elif src == "sfn_vended_logs":
                ai_evidence.append(f"Step Functions vended log '{op}' observed Bedrock invocation")
            elif src == "lambda_logs" and model_id:
                ai_evidence.append(f"Lambda log '{op}' recorded model_id='{model_id}'")
            elif src == "route53_dns_logs":
                ai_evidence.append(
                    f"Route 53 DNS query log observed AI domain '{ai_tel.get('domain')}' ({ai_tel.get('provider')})"
                )

            # Check finish_reasons / stop_reason for tool_use
            reasons: list[str] = []
            if isinstance(ai_tel.get("finish_reasons"), list):
                reasons.extend(str(r) for r in ai_tel["finish_reasons"])
            if ai_tel.get("stop_reason"):
                reasons.append(str(ai_tel["stop_reason"]))
            for r in reasons:
                observed_finish_reasons.add(r)
                if r.lower() == "tool_use":
                    agent_evidence.append(f"Telemetry ({src}) observed finish_reason='tool_use'")

            # Agent service in telemetry
            tel_op = str(ai_tel.get("operation") or "").lower()
            if any(k in tel_op for k in ("invokeagent", "bedrock-agent")):
                agent_evidence.append(f"Telemetry ({src}) observed agent runtime operation '{ai_tel.get('operation')}'")

            # Count LLM invocations per exec_id
            eid = (rec.get("correlation_keys") or {}).get("exec_id")
            if eid and src in ("sfn_vended_logs", "otlp_s3"):
                if src == "sfn_vended_logs" and "TaskSucceeded" in str(op) and "bedrock" in str((rec.get("detail") or {}).get("resource", "")).lower():
                    llm_calls_by_exec[eid] = llm_calls_by_exec.get(eid, 0) + 1
                elif src == "otlp_s3" and model_id:
                    llm_calls_by_exec[eid] = llm_calls_by_exec.get(eid, 0) + 1

    multi_turn_execs = [eid for eid, cnt in llm_calls_by_exec.items() if cnt > 1]
    if multi_turn_execs:
        agent_evidence.append(
            f"Telemetry observed multiple LLM invocations within single execution(s): {multi_turn_execs}"
        )

    # Deduplicate evidence while preserving order
    ai_evidence = list(dict.fromkeys(ai_evidence))
    agent_evidence = list(dict.fromkeys(agent_evidence))

    ai_present = len(ai_evidence) > 0
    if not ai_present:
        is_agent = False
        classification = "non-ai-workflow"
        decision_reason = (
            f"Workflow '{sm_name}' has {asl_analysis['state_count']} deterministic state(s) "
            "with no AI/ML service integrations in ASL, IAM policies, environment variables, or telemetry."
        )
    elif len(agent_evidence) > 0:
        is_agent = True
        classification = "ai-agent"
        decision_reason = (
            f"Workflow '{sm_name}' invokes AI ({sorted(observed_models) or 'static AI resource'}) "
            f"AND exhibits autonomous agent control traits: {'; '.join(agent_evidence)}."
        )
    else:
        is_agent = False
        classification = "ai-workflow-non-agent"
        decision_reason = (
            f"Workflow '{sm_name}' invokes AI ({', '.join(sorted(observed_models)) or 'Bedrock'}), "
            f"but orchestration is a fixed acyclic DAG ({asl_analysis['state_count']} states, 0 cyclic back-edges), "
            f"no bedrock-agent/agentcore runtime is used, finish_reasons={sorted(observed_finish_reasons) or ['end_turn']}, "
            "and each execution performs at most 1 deterministic LLM call without autonomous tool-dispatch loops."
        )

    return {
        "workflow_name": sm_name,
        "workflow_arn": sm_arn,
        "ai_present": ai_present,
        "is_agent": is_agent,
        "classification": classification,
        "ai_evidence": ai_evidence,
        "agent_evidence": agent_evidence,
        "decision_reason": decision_reason,
        "signals": {
            "state_count": asl_analysis["state_count"],
            "has_cycle": asl_analysis["has_cycle"],
            "has_feedback_loop": asl_analysis["has_feedback_loop"],
            "cycle_paths": asl_analysis["cycles"],
            "ai_states": asl_analysis["ai_states"],
            "agent_states": asl_analysis["agent_states"],
            "linked_lambdas": sorted(linked_lambdas.keys()),
            "observed_models": sorted(observed_models),
            "observed_finish_reasons": sorted(observed_finish_reasons),
            "scoped_telemetry_records": len(scoped_records),
        },
    }


def classify_function(
    fn_info: dict[str, Any],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Classify an individual Lambda function for AI presence and agentic markers."""
    fn_name = fn_info.get("function_name") or "unknown"
    ai_evidence: list[str] = []
    agent_evidence: list[str] = []

    fn_ai_acts, fn_agent_acts = _scan_iam_actions(fn_info.get("iam") or {})
    if fn_ai_acts:
        ai_evidence.append(f"IAM role grants AI permissions: {fn_ai_acts}")
    if fn_agent_acts:
        agent_evidence.append(f"IAM role grants Agent permissions: {fn_agent_acts}")

    env_vars = fn_info.get("env_vars") or {}
    for k in LLM_ENV_KEYS:
        if env_vars.get(k):
            ai_evidence.append(f"Env var '{k}={env_vars[k]}'")
    for k in AGENT_ENV_KEYS:
        if env_vars.get(k):
            agent_evidence.append(f"Env var '{k}'")

    for rec in records:
        if rec.get("resource_id") != fn_name:
            continue
        ai_tel = rec.get("ai_telemetry")
        if isinstance(ai_tel, dict) and ai_tel:
            model_id = ai_tel.get("model_id")
            if model_id:
                ai_evidence.append(f"Telemetry ({rec.get('source')}) recorded model_id='{model_id}'")
            reasons = list(ai_tel.get("finish_reasons") or [])
            if ai_tel.get("stop_reason"):
                reasons.append(str(ai_tel["stop_reason"]))
            if any(str(r).lower() == "tool_use" for r in reasons):
                agent_evidence.append(f"Telemetry ({rec.get('source')}) observed finish_reason='tool_use'")

    ai_evidence = list(dict.fromkeys(ai_evidence))
    agent_evidence = list(dict.fromkeys(agent_evidence))

    ai_present = len(ai_evidence) > 0
    if not ai_present:
        is_agent = False
        classification = "non-ai-workflow"
        decision_reason = f"Function '{fn_name}' has no AI/LLM IAM permissions, env markers, or gen_ai telemetry."
    elif agent_evidence:
        is_agent = True
        classification = "ai-agent"
        decision_reason = f"Function '{fn_name}' exhibits agent markers: {'; '.join(agent_evidence)}."
    else:
        is_agent = False
        classification = "ai-workflow-non-agent"
        decision_reason = f"Function '{fn_name}' handles AI telemetry/config without autonomous agent loop markers."

    return {
        "function_name": fn_name,
        "function_arn": fn_info.get("function_arn"),
        "ai_present": ai_present,
        "is_agent": is_agent,
        "classification": classification,
        "ai_evidence": ai_evidence,
        "agent_evidence": agent_evidence,
        "decision_reason": decision_reason,
    }


def classify_all_workflows(
    topology: dict[str, Any],
    unified_records: list[dict[str, Any]],
    judge: LLMJudge | None = None,
) -> dict[str, Any]:
    """Classify all discovered state machines & functions with ATLAS/OWASP risk & confidence."""
    lambdas_map = topology.get("lambdas") or {}
    active_judge = judge or LLMJudge(region=topology.get("region") or "ap-southeast-2")

    workflow_results: list[dict[str, Any]] = []
    for sm in topology.get("state_machines", []):
        wf_res = classify_workflow(sm, lambdas_map, unified_records)
        scoped_records = _scope_records_for_workflow(
            sm, set(wf_res["signals"]["linked_lambdas"]), unified_records
        )
        det_assessment = score_workflow_risk_and_confidence(wf_res, sm, topology, scoped_records)
        judge_eval = active_judge.evaluate(wf_res, det_assessment)
        wf_res.update(combine_deterministic_and_judge(det_assessment, judge_eval))
        workflow_results.append(wf_res)

    function_results = [
        classify_function(fn_info, unified_records)
        for fn_info in lambdas_map.values()
    ]

    counts = {"ai-agent": 0, "ai-workflow-non-agent": 0, "non-ai-workflow": 0}
    for wf in workflow_results:
        counts[wf["classification"]] = counts.get(wf["classification"], 0) + 1

    risk_scores = [wf["risk_score"] for wf in workflow_results]
    conf_scores = [wf["confidence_score"] for wf in workflow_results]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "region": topology.get("region"),
        "summary": {
            "total_workflows": len(workflow_results),
            "total_functions": len(function_results),
            "counts_by_classification": counts,
            "highest_risk_score": max(risk_scores) if risk_scores else 0,
            "average_confidence_score": round(sum(conf_scores) / len(conf_scores), 1) if conf_scores else 0.0,
            "judge_provider": active_judge.provider,
            "judge_model": active_judge.model,
        },
        "workflows": workflow_results,
        "functions": function_results,
    }
