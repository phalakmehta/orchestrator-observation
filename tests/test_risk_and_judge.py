"""Unit tests for MITRE ATLAS + OWASP risk/confidence scoring and pluggable LLM Judge."""

import json

from orchestrator.classifier import classify_all_workflows
from orchestrator.judge import LLMJudge, combine_deterministic_and_judge
from orchestrator.risk_scorer import score_workflow_risk_and_confidence


def _sample_topology_and_records():
    ai_sm = {
        "name": "orch-ai-workflow",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-ai-workflow",
        "logging_level": "ALL",
        "log_groups": ["/aws/vendedlogs/states/orch-ai-workflow"],
        "xray_enabled": True,
        "iam": {
            "inline_policies": {
                "p": {"Statement": [{"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"}]}
            }
        },
        "lambda_refs": [
            "arn:aws:lambda:ap-southeast-2:123:function:orch-step1-prepare",
            "arn:aws:lambda:ap-southeast-2:123:function:orch-step3-finalize",
        ],
        "executions": [{"name": "exec-1", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-1"}],
        "definition": {
            "StartAt": "PreparePrompt",
            "States": {
                "PreparePrompt": {"Type": "Task", "Resource": "arn:aws:lambda:ap-southeast-2:123:function:orch-step1-prepare", "Next": "InvokeBedrock"},
                "InvokeBedrock": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse",
                    "Parameters": {"ModelId": "apac.amazon.nova-micro-v1:0", "InferenceConfig": {"MaxTokens": 128}},
                    "Next": "EvaluateOutcome",
                },
                "EvaluateOutcome": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.llm_result.StopReason", "StringEquals": "end_turn", "Next": "FinalizeTrace"}],
                    "Default": "FinalizeTrace",
                },
                "FinalizeTrace": {"Type": "Task", "Resource": "arn:aws:lambda:ap-southeast-2:123:function:orch-step3-finalize", "End": True},
            },
        },
    }
    plain_sm = {
        "name": "orch-plain-health-workflow",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-plain-health-workflow",
        "logging_level": "ALL",
        "log_groups": ["/aws/vendedlogs/states/orch-plain-health-workflow"],
        "xray_enabled": True,
        "iam": {},
        "lambda_refs": [],
        "executions": [{"name": "exec-p1", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-plain-health-workflow:exec-p1"}],
        "definition": {
            "StartAt": "HealthCheck",
            "States": {"HealthCheck": {"Type": "Pass", "Next": "Healthy"}, "Healthy": {"Type": "Succeed"}},
        },
    }
    agent_sm = {
        "name": "orch-react-agent",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-react-agent",
        "logging_level": "ALL",
        "log_groups": ["/aws/vendedlogs/states/orch-react-agent"],
        "xray_enabled": True,
        "iam": {
            "inline_policies": {
                "p": {"Statement": [{"Effect": "Allow", "Action": ["bedrock:*", "lambda:InvokeFunction"], "Resource": "*"}]}
            }
        },
        "lambda_refs": [],
        "executions": [],
        "definition": {
            "StartAt": "PlanWithLLM",
            "States": {
                "PlanWithLLM": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse", "Next": "Decide"},
                "Decide": {"Type": "Choice", "Choices": [{"Variable": "$.llm_result.StopReason", "StringEquals": "tool_use", "Next": "PlanWithLLM"}], "Default": "Done"},
                "Done": {"Type": "Succeed"},
            },
        },
    }

    topology = {
        "region": "ap-southeast-2",
        "state_machines": [ai_sm, plain_sm, agent_sm],
        "api_gateways": [
            {
                "api_id": "api-1",
                "name": "orch-workflow-api",
                "integration_lambdas": ["arn:aws:lambda:ap-southeast-2:123:function:orch-api-trigger"],
            }
        ],
        "lambdas": {
            "orch-api-trigger": {"function_name": "orch-api-trigger", "env_vars": {"STATE_MACHINE_ARN": ai_sm["arn"]}, "iam": {}, "vpc_config": {}},
            "orch-step1-prepare": {"function_name": "orch-step1-prepare", "env_vars": {"OTEL_S3_BUCKET": "b"}, "iam": {}, "vpc_config": {"vpc_id": "vpc-1"}},
            "orch-step3-finalize": {"function_name": "orch-step3-finalize", "env_vars": {"BEDROCK_MODEL_ID": "apac.amazon.nova-micro-v1:0"}, "iam": {}, "vpc_config": {}},
        },
    }

    records = [
        {"plane": "network", "source": "vpc_flow_logs", "resource_id": "orch-step1-prepare", "trace_id": "t1", "correlation_keys": {"exec_id": "exec-1"}, "ai_telemetry": None},
        {"plane": "cloudwatch", "source": "sfn_vended_logs", "resource_id": ai_sm["arn"], "operation": "TaskStateExited:InvokeBedrock", "trace_id": "t1", "correlation_keys": {"exec_id": "exec-1", "execution_arn": ai_sm["executions"][0]["execution_arn"]}, "ai_telemetry": {"model_id": "apac.amazon.nova-micro-v1:0", "stop_reason": "end_turn"}},
        {"plane": "opentelemetry", "source": "otlp_s3", "resource_id": "orch-step3-finalize", "operation": "FinalizeTrace", "trace_id": "t1", "correlation_keys": {"exec_id": "exec-1"}, "ai_telemetry": {"model_id": "apac.amazon.nova-micro-v1:0", "finish_reasons": ["end_turn"]}},
        {"plane": "cloudwatch", "source": "sfn_vended_logs", "resource_id": plain_sm["arn"], "operation": "ExecutionSucceeded", "trace_id": "t2", "correlation_keys": {"exec_id": "exec-p1", "execution_arn": plain_sm["executions"][0]["execution_arn"]}, "ai_telemetry": None},
    ]
    return topology, records


def test_deterministic_risk_and_confidence_across_three_classes(monkeypatch):
    monkeypatch.delenv("LLM_JUDGE_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_JUDGE_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    topology, records = _sample_topology_and_records()
    report = classify_all_workflows(topology, records)
    by_name = {w["workflow_name"]: w for w in report["workflows"]}

    plain = by_name["orch-plain-health-workflow"]
    assert plain["risk_score"] == 0
    assert plain["risk_level"] == "low"
    assert plain["owasp_findings"] == []
    assert plain["atlas_findings"] == []
    assert plain["scoring_mode"] == "deterministic_only"
    assert plain["judge_evaluation"]["status"] == "skipped_no_api_key"

    ai_wf = by_name["orch-ai-workflow"]
    assert 25 <= ai_wf["risk_score"] < 60
    assert ai_wf["confidence_score"] == 100
    assert {f["category_id"] for f in ai_wf["owasp_findings"]} >= {"LLM01:2025", "LLM02:2025", "LLM06:2025"}
    assert {f["technique_id"] for f in ai_wf["atlas_findings"]} >= {"AML.T0051", "AML.T0057"}

    agent_wf = by_name["orch-react-agent"]
    assert agent_wf["risk_score"] > ai_wf["risk_score"]
    assert agent_wf["risk_level"] in ("high", "critical")
    assert {f["category_id"] for f in agent_wf["owasp_findings"]} >= {"LLM06:2025", "LLM10:2025"}
    assert {f["technique_id"] for f in agent_wf["atlas_findings"]} >= {"AML.T0048", "AML.T0029"}


def test_llm_judge_hybrid_blending_and_error_fallback():
    topology, records = _sample_topology_and_records()

    # 1. Mocked LLM Judge returning fenced JSON
    def fake_gemini(prompt: str) -> str:
        assert "AML.T0051" in prompt or "LLM01:2025" in prompt
        return """```json
        {
          "judge_risk_score": 40,
          "judge_confidence_score": 90,
          "rubric_scores": {
            "prompt_injection_exposure": 15,
            "excessive_agency_and_iam": 8,
            "data_leakage_and_logging": 10,
            "unbounded_consumption": 2,
            "output_and_supply_chain": 5
          },
          "atlas_techniques": ["AML.T0051", "AML.T0057"],
          "owasp_categories": ["LLM01:2025", "LLM02:2025"],
          "rationale": "Deterministic pipeline with bounded MaxTokens but public HTTP ingress and full logging."
        }
        ```"""

    judge = LLMJudge(provider="gemini", model="gemini-2.5-flash", transport_fn=fake_gemini)
    report = classify_all_workflows(topology, records, judge=judge)
    ai_wf = next(w for w in report["workflows"] if w["workflow_name"] == "orch-ai-workflow")
    assert ai_wf["scoring_mode"] == "hybrid_deterministic_plus_llm_judge"
    assert ai_wf["judge_evaluation"]["status"] == "completed"
    assert ai_wf["judge_evaluation"]["judge_risk_score"] == 40
    expected_risk = round(0.6 * ai_wf["deterministic_scores"]["risk_score"] + 0.4 * 40)
    assert ai_wf["risk_score"] == expected_risk

    # 2. Broken Judge falls back cleanly to deterministic scores
    broken_judge = LLMJudge(provider="openai", model="gpt-4o-mini", transport_fn=lambda _: "not json")
    det = score_workflow_risk_and_confidence(ai_wf, topology["state_machines"][0], topology, records[:3])
    j_err = broken_judge.evaluate(ai_wf, det)
    assert j_err["status"] == "error"
    combined = combine_deterministic_and_judge(det, j_err)
    assert combined["scoring_mode"] == "deterministic_only"
    assert combined["risk_score"] == det["risk_score"]
