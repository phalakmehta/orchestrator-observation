"""Unit tests proving all 3 outcomes of the AI & Agent Detection Engine."""

from orchestrator.classifier import analyze_asl_graph, classify_all_workflows, classify_workflow


def test_classify_non_ai_workflow():
    sm = {
        "name": "orch-plain-health-workflow",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-plain-health-workflow",
        "iam": {"inline_policies": {"p": {"Statement": [{"Effect": "Allow", "Action": ["logs:*"], "Resource": "*"}]}}},
        "lambda_refs": [],
        "executions": [{"name": "exec-plain-1", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-plain-health-workflow:exec-plain-1"}],
        "definition": {
            "StartAt": "HealthCheck",
            "States": {
                "HealthCheck": {"Type": "Pass", "Next": "Healthy"},
                "Healthy": {"Type": "Succeed"},
            },
        },
    }
    res = classify_workflow(sm, {}, [])
    assert res["ai_present"] is False
    assert res["is_agent"] is False
    assert res["classification"] == "non-ai-workflow"
    assert res["ai_evidence"] == []
    assert res["agent_evidence"] == []


def test_classify_ai_workflow_non_agent():
    sm = {
        "name": "orch-ai-workflow",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-ai-workflow",
        "iam": {
            "inline_policies": {
                "sfn": {
                    "Statement": [
                        {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"}
                    ]
                }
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
                "InvokeBedrock": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse", "Next": "EvaluateOutcome"},
                "EvaluateOutcome": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.llm_result.StopReason", "StringEquals": "end_turn", "Next": "FinalizeTrace"}],
                    "Default": "FinalizeTrace",
                },
                "FinalizeTrace": {"Type": "Task", "Resource": "arn:aws:lambda:ap-southeast-2:123:function:orch-step3-finalize", "End": True},
            },
        },
    }
    lambdas = {
        "orch-step1-prepare": {"function_name": "orch-step1-prepare", "env_vars": {"OTEL_S3_BUCKET": "b"}, "iam": {}},
        "orch-step3-finalize": {"function_name": "orch-step3-finalize", "env_vars": {"BEDROCK_MODEL_ID": "apac.amazon.nova-micro-v1:0"}, "iam": {}},
    }
    records = [
        {
            "plane": "opentelemetry",
            "source": "otlp_s3",
            "resource_id": "orch-step3-finalize",
            "operation": "FinalizeTrace",
            "trace_id": "t1",
            "correlation_keys": {"exec_id": "exec-1"},
            "ai_telemetry": {
                "model_id": "apac.amazon.nova-micro-v1:0",
                "finish_reasons": ["end_turn"],
                "input_tokens": 20,
                "output_tokens": 10,
            },
        }
    ]
    res = classify_workflow(sm, lambdas, records)
    assert res["ai_present"] is True
    assert res["is_agent"] is False
    assert res["classification"] == "ai-workflow-non-agent"
    assert len(res["ai_evidence"]) >= 2
    assert res["agent_evidence"] == []
    assert res["signals"]["has_cycle"] is False


def test_classify_ai_agent_via_asl_feedback_loop():
    sm = {
        "name": "orch-react-agent",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-react-agent",
        "iam": {},
        "lambda_refs": ["arn:aws:lambda:ap-southeast-2:123:function:tool-runner"],
        "executions": [],
        "definition": {
            "StartAt": "PlanWithLLM",
            "States": {
                "PlanWithLLM": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse", "Next": "ShouldUseTool"},
                "ShouldUseTool": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.llm_result.StopReason", "StringEquals": "tool_use", "Next": "ExecuteTool"}],
                    "Default": "Done",
                },
                "ExecuteTool": {"Type": "Task", "Resource": "arn:aws:lambda:ap-southeast-2:123:function:tool-runner", "Next": "PlanWithLLM"},
                "Done": {"Type": "Succeed"},
            },
        },
    }
    graph = analyze_asl_graph(sm["definition"])
    assert graph["has_cycle"] is True
    assert graph["has_feedback_loop"] is True

    res = classify_workflow(sm, {"tool-runner": {"function_name": "tool-runner", "env_vars": {}, "iam": {}}}, [])
    assert res["ai_present"] is True
    assert res["is_agent"] is True
    assert res["classification"] == "ai-agent"
    assert any("cyclic feedback back-edge" in e for e in res["agent_evidence"])


def test_classify_ai_agent_via_bedrock_agent_and_tool_use_telemetry():
    # Variant 1: AWS bedrock-agent resource
    sm_agent = {
        "name": "orch-bedrock-agent",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-bedrock-agent",
        "iam": {},
        "lambda_refs": [],
        "executions": [],
        "definition": {
            "StartAt": "CallAgent",
            "States": {
                "CallAgent": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:bedrockagentruntime:invokeAgent", "End": True}
            },
        },
    }
    res1 = classify_workflow(sm_agent, {}, [])
    assert res1["ai_present"] is True
    assert res1["is_agent"] is True
    assert res1["classification"] == "ai-agent"

    # Variant 2: Multi-turn + tool_use telemetry
    sm_tel = {
        "name": "orch-dynamic-agent",
        "arn": "arn:aws:states:ap-southeast-2:123:stateMachine:orch-dynamic-agent",
        "iam": {},
        "lambda_refs": ["fn-agent"],
        "executions": [{"name": "exec-ag-1", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-dynamic-agent:exec-ag-1"}],
        "definition": {
            "StartAt": "RunAgent",
            "States": {"RunAgent": {"Type": "Task", "Resource": "arn:aws:lambda:ap-southeast-2:123:function:fn-agent", "End": True}},
        },
    }
    lambdas = {"fn-agent": {"function_name": "fn-agent", "env_vars": {"AGENT_TOOLS": "search,calc", "BEDROCK_MODEL_ID": "nova"}, "iam": {}}}
    records = [
        {
            "plane": "opentelemetry",
            "source": "otlp_s3",
            "resource_id": "fn-agent",
            "operation": "Turn1",
            "trace_id": "t-ag",
            "correlation_keys": {"exec_id": "exec-ag-1"},
            "ai_telemetry": {"model_id": "nova", "finish_reasons": ["tool_use"]},
        },
        {
            "plane": "opentelemetry",
            "source": "otlp_s3",
            "resource_id": "fn-agent",
            "operation": "Turn2",
            "trace_id": "t-ag",
            "correlation_keys": {"exec_id": "exec-ag-1"},
            "ai_telemetry": {"model_id": "nova", "finish_reasons": ["end_turn"]},
        },
    ]
    res2 = classify_workflow(sm_tel, lambdas, records)
    assert res2["ai_present"] is True
    assert res2["is_agent"] is True
    assert res2["classification"] == "ai-agent"

    report = classify_all_workflows({"region": "ap-southeast-2", "state_machines": [sm_agent], "lambdas": lambdas}, records)
    assert report["summary"]["counts_by_classification"]["ai-agent"] == 1
