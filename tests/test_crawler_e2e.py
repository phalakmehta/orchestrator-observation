"""Mocked end-to-end discovery, 3-plane crawl, and Lambda handler tests."""

import io
import json
from datetime import datetime, timezone

from orchestrator.crawler import run_crawl
from orchestrator.lambdas import api_trigger, step1_prepare, step3_finalize


class _FakeS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, **kwargs):
        self.objects[(Bucket, Key)] = Body
        return {"ETag": '"fake"'}

    def list_objects_v2(self, Bucket: str, Prefix: str = "", **kwargs):
        keys = [k for (b, k) in self.objects if b == Bucket and k.startswith(Prefix)]
        return {"Contents": [{"Key": k} for k in sorted(keys)], "IsTruncated": False}

    def get_object(self, Bucket: str, Key: str):
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}


class _FakeSFN:
    def __init__(self, sm_defs: dict[str, dict]):
        self.sm_defs = sm_defs
        self.started: list[dict] = []

    def list_state_machines(self, **kwargs):
        return {
            "stateMachines": [
                {"name": name, "stateMachineArn": info["arn"]}
                for name, info in self.sm_defs.items()
            ]
        }

    def describe_state_machine(self, stateMachineArn: str):
        for name, info in self.sm_defs.items():
            if info["arn"] == stateMachineArn:
                return info["describe"]
        raise KeyError(stateMachineArn)

    def list_executions(self, stateMachineArn: str, **kwargs):
        for info in self.sm_defs.values():
            if info["arn"] == stateMachineArn:
                return {"executions": info["executions"]}
        return {"executions": []}

    def start_execution(self, stateMachineArn: str, name: str, input: str):
        arn = stateMachineArn.replace(":stateMachine:", ":execution:") + f":{name}"
        self.started.append({"stateMachineArn": stateMachineArn, "name": name, "input": input, "executionArn": arn})
        return {"executionArn": arn}


class _FakeApiGw:
    def get_apis(self):
        return {"Items": [{"ApiId": "api-abc", "Name": "orch-workflow-api", "ProtocolType": "HTTP", "ApiEndpoint": "https://api-abc.execute-api.ap-southeast-2.amazonaws.com"}]}

    def get_stages(self, ApiId: str):
        return {"Items": [{"StageName": "$default", "AccessLogSettings": {"DestinationArn": "arn:aws:logs:ap-southeast-2:123:log-group:/aws/apigateway/orch-workflow-api"}}]}

    def get_integrations(self, ApiId: str):
        return {"Items": [{"IntegrationId": "int-1", "IntegrationUri": "arn:aws:apigateway:ap-southeast-2:lambda:path/2015-03-31/functions/arn:aws:lambda:ap-southeast-2:123:function:orch-api-trigger/invocations"}]}


class _FakeLambda:
    def __init__(self, fns: dict[str, dict]):
        self.fns = fns

    def get_function(self, FunctionName: str):
        short = FunctionName.split(":")[-1]
        return {"Configuration": self.fns[short]}


class _FakeIAM:
    def list_role_policies(self, RoleName: str):
        if "sfn-ai" in RoleName:
            return {"PolicyNames": ["ai-pol"]}
        return {"PolicyNames": []}

    def get_role_policy(self, RoleName: str, PolicyName: str):
        return {
            "PolicyDocument": {
                "Statement": [{"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"}]
            }
        }

    def list_attached_role_policies(self, RoleName: str):
        return {"AttachedPolicies": []}


class _FakeEC2:
    def describe_flow_logs(self, Filters=None):
        return {"FlowLogs": [{"FlowLogId": "fl-1", "LogGroupName": "/aws/vpc/orch-flow-logs", "TrafficType": "ALL", "FlowLogStatus": "ACTIVE", "MaxAggregationInterval": 60}]}

    def describe_vpc_endpoints(self, Filters=None):
        return {"VpcEndpoints": [{"VpcEndpointId": "vpce-s3-1", "ServiceName": "com.amazonaws.ap-southeast-2.s3", "VpcEndpointType": "Gateway", "State": "available"}]}


class _FakeRoute53Resolver:
    def list_resolver_query_log_config_associations(self, Filters=None):
        return {"ResolverQueryLogConfigAssociations": [{"ResolverQueryLogConfigId": "rqlc-1", "ResourceId": "vpc-discovered", "Status": "ACTIVE"}]}

    def get_resolver_query_log_config(self, ResolverQueryLogConfigId: str):
        return {"ResolverQueryLogConfig": {"Id": "rqlc-1", "Name": "orch-dns-query-log-cfg", "DestinationArn": "arn:aws:logs:ap-southeast-2:123:log-group:/aws/route53/orch-dns-query-logs"}}


class _FakeLogs:
    def __init__(self, groups: dict[str, list[dict]]):
        self.groups = groups

    def filter_log_events(self, logGroupName: str, **kwargs):
        return {"events": self.groups.get(logGroupName, [])}


class _FakeCloudTrail:
    def lookup_events(self, LookupAttributes=None, **kwargs):
        src = LookupAttributes[0]["AttributeValue"]
        if src == "bedrock-runtime.amazonaws.com":
            ct = {
                "eventID": "ct-br-1",
                "eventSource": "bedrock-runtime.amazonaws.com",
                "eventName": "Converse",
                "eventTime": "2026-12-08T09:20:02Z",
                "sourceIPAddress": "states.amazonaws.com",
                "userAgent": "states.amazonaws.com",
                "tlsDetails": {"tlsVersion": "TLSv1.3"},
                "requestParameters": {"modelId": "apac.amazon.nova-micro-v1:0"},
            }
            return {"Events": [{"EventId": "ct-br-1", "CloudTrailEvent": json.dumps(ct)}]}
        return {"Events": []}


class _FakeXRay:
    def get_trace_summaries(self, **kwargs):
        return {"TraceSummaries": [{"Id": "1-6755a1b2-abcdef0123456789abcdef01"}]}

    def batch_get_traces(self, TraceIds=None):
        doc = {
            "id": "1111222233334444",
            "name": "orch-ai-workflow",
            "trace_id": "1-6755a1b2-abcdef0123456789abcdef01",
            "start_time": 1733640000.0,
            "end_time": 1733640002.0,
            "origin": "AWS::StepFunctions::StateMachine",
            "aws": {"execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-test1"},
            "subsegments": [
                {
                    "id": "9999000011112222",
                    "name": "BedrockRuntime",
                    "start_time": 1733640000.5,
                    "end_time": 1733640001.2,
                    "namespace": "aws",
                    "aws": {"operation": "Converse", "region": "ap-southeast-2"},
                }
            ],
        }
        return {"Traces": [{"Id": "1-6755a1b2-abcdef0123456789abcdef01", "Segments": [{"Id": "s1", "Document": json.dumps(doc)}]}]}


class _FakeSession:
    def __init__(self, clients: dict[str, object]):
        self.region_name = "ap-southeast-2"
        self._clients = clients

    def client(self, name: str):
        return self._clients[name]


def test_lambda_handlers_and_mocked_e2e_crawl(monkeypatch, tmp_path):
    fake_s3 = _FakeS3()
    monkeypatch.setenv("OTEL_S3_BUCKET", "discovered-otel-bucket")
    monkeypatch.setenv("OTEL_S3_PREFIX", "otel-logs/orchestration")
    monkeypatch.setenv("BEDROCK_MODEL_ID", "apac.amazon.nova-micro-v1:0")
    monkeypatch.setenv("_X_AMZN_TRACE_ID", "Root=1-6755a1b2-abcdef0123456789abcdef01;Parent=1111222233334444;Sampled=1")

    monkeypatch.setattr(step1_prepare, "_s3", fake_s3)
    monkeypatch.setattr(step3_finalize, "_s3", fake_s3)

    prep_out = step1_prepare.lambda_handler({"exec_id": "exec-test1", "prompt": "  hello   world  "}, None)
    assert prep_out["prepared_prompt"] == "hello world"
    assert prep_out["trace_id"] == "6755a1b2abcdef0123456789abcdef01"

    fin_out = step3_finalize.lambda_handler(
        {
            "prepared": prep_out,
            "llm_result": {
                "StopReason": "end_turn",
                "Usage": {"InputTokens": 15, "OutputTokens": 9},
                "Metrics": {"LatencyMs": 220},
                "Output": {"Message": {"Content": [{"Text": "Observability unifies telemetry."}]}},
            },
        },
        None,
    )
    assert fin_out["stop_reason"] == "end_turn"
    assert fin_out["parent_span_id"] == prep_out["prepare_span_id"]

    # Also test api_trigger handler
    ai_arn = "arn:aws:states:ap-southeast-2:123:stateMachine:orch-ai-workflow"
    plain_arn = "arn:aws:states:ap-southeast-2:123:stateMachine:orch-plain-health-workflow"
    step1_arn = "arn:aws:lambda:ap-southeast-2:123:function:orch-step1-prepare"
    step3_arn = "arn:aws:lambda:ap-southeast-2:123:function:orch-step3-finalize"
    trig_arn = "arn:aws:lambda:ap-southeast-2:123:function:orch-api-trigger"

    fake_sfn = _FakeSFN(
        {
            "orch-ai-workflow": {
                "arn": ai_arn,
                "describe": {
                    "name": "orch-ai-workflow",
                    "stateMachineArn": ai_arn,
                    "type": "STANDARD",
                    "status": "ACTIVE",
                    "roleArn": "arn:aws:iam::123:role/orch-sfn-ai-role",
                    "tracingConfiguration": {"enabled": True},
                    "loggingConfiguration": {
                        "level": "ALL",
                        "destinations": [{"cloudWatchLogsLogGroup": {"logGroupArn": "arn:aws:logs:ap-southeast-2:123:log-group:/aws/vendedlogs/states/orch-ai-workflow:*"}}],
                    },
                    "definition": json.dumps(
                        {
                            "StartAt": "PreparePrompt",
                            "States": {
                                "PreparePrompt": {"Type": "Task", "Resource": step1_arn, "Next": "InvokeBedrock"},
                                "InvokeBedrock": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse", "Next": "EvaluateOutcome"},
                                "EvaluateOutcome": {"Type": "Choice", "Choices": [{"Variable": "$.llm_result.StopReason", "StringEquals": "end_turn", "Next": "FinalizeTrace"}], "Default": "FinalizeTrace"},
                                "FinalizeTrace": {"Type": "Task", "Resource": step3_arn, "End": True},
                            },
                        }
                    ),
                },
                "executions": [{"name": "exec-test1", "executionArn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-test1", "status": "SUCCEEDED", "startDate": datetime.now(timezone.utc)}],
            },
            "orch-plain-health-workflow": {
                "arn": plain_arn,
                "describe": {
                    "name": "orch-plain-health-workflow",
                    "stateMachineArn": plain_arn,
                    "type": "STANDARD",
                    "status": "ACTIVE",
                    "roleArn": "arn:aws:iam::123:role/orch-sfn-plain-role",
                    "tracingConfiguration": {"enabled": True},
                    "loggingConfiguration": {
                        "level": "ALL",
                        "destinations": [{"cloudWatchLogsLogGroup": {"logGroupArn": "arn:aws:logs:ap-southeast-2:123:log-group:/aws/vendedlogs/states/orch-plain-health-workflow:*"}}],
                    },
                    "definition": json.dumps(
                        {
                            "StartAt": "HealthCheck",
                            "States": {"HealthCheck": {"Type": "Pass", "Next": "Healthy"}, "Healthy": {"Type": "Succeed"}},
                        }
                    ),
                },
                "executions": [{"name": "exec-plain1", "executionArn": "arn:aws:states:ap-southeast-2:123:execution:orch-plain-health-workflow:exec-plain1", "status": "SUCCEEDED", "startDate": datetime.now(timezone.utc)}],
            },
        }
    )
    monkeypatch.setenv("STATE_MACHINE_ARN", ai_arn)
    monkeypatch.setattr(api_trigger, "_sfn", fake_sfn)
    trig_resp = api_trigger.lambda_handler({"body": json.dumps({"prompt": "test"}), "requestContext": {"requestId": "req-1"}}, None)
    assert trig_resp["statusCode"] == 202
    assert len(fake_sfn.started) == 1

    fake_fns = {
        "orch-step1-prepare": {
            "FunctionName": "orch-step1-prepare",
            "FunctionArn": step1_arn,
            "Runtime": "python3.12",
            "TracingConfig": {"Mode": "Active"},
            "VpcConfig": {"VpcId": "vpc-discovered", "SubnetIds": ["sub-1"], "SecurityGroupIds": ["sg-1"]},
            "Environment": {"Variables": {"OTEL_S3_BUCKET": "discovered-otel-bucket", "OTEL_S3_PREFIX": "otel-logs/orchestration"}},
            "Role": "arn:aws:iam::123:role/orch-lambda-vpc-role",
        },
        "orch-step3-finalize": {
            "FunctionName": "orch-step3-finalize",
            "FunctionArn": step3_arn,
            "Runtime": "python3.12",
            "TracingConfig": {"Mode": "Active"},
            "VpcConfig": {},
            "Environment": {"Variables": {"OTEL_S3_BUCKET": "discovered-otel-bucket", "OTEL_S3_PREFIX": "otel-logs/orchestration", "BEDROCK_MODEL_ID": "apac.amazon.nova-micro-v1:0"}},
            "Role": "arn:aws:iam::123:role/orch-lambda-basic-role",
        },
        "orch-api-trigger": {
            "FunctionName": "orch-api-trigger",
            "FunctionArn": trig_arn,
            "Runtime": "python3.12",
            "TracingConfig": {"Mode": "Active"},
            "VpcConfig": {},
            "Environment": {"Variables": {"STATE_MACHINE_ARN": ai_arn}},
            "Role": "arn:aws:iam::123:role/orch-lambda-basic-role",
        },
    }

    fake_logs = _FakeLogs(
        {
            "/aws/vpc/orch-flow-logs": [
                {"timestamp": 1733640000000, "logStreamName": "eni-1", "message": "2 123 eni-1 10.99.1.5 52.95.133.1 40000 443 6 10 3200 1733640000 1733640005 ACCEPT OK"}
            ],
            "/aws/route53/orch-dns-query-logs": [
                {"timestamp": 1733640000100, "logStreamName": "vpc-discovered", "message": json.dumps({"vpc_id": "vpc-discovered", "query_name": "bucket.s3.ap-southeast-2.amazonaws.com.", "query_type": "A", "rcode": "NOERROR", "srcaddr": "10.99.1.5", "transport": "UDP", "answers": [{"Rdata": "52.95.133.1"}]})}
            ],
            "/aws/apigateway/orch-workflow-api": [
                {"timestamp": 1733640000000, "message": json.dumps({"requestId": "req-1", "sourceIp": "1.2.3.4", "httpMethod": "POST", "routeKey": "POST /run", "status": "202", "responseLatency": "88", "userAgent": "pytest"})}
            ],
            "/aws/vendedlogs/states/orch-ai-workflow": [
                {"timestamp": 1733640001000, "message": json.dumps({"id": "2", "event_timestamp": 1733640001000, "type": "TaskSucceeded", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-test1", "details": {"name": "InvokeBedrock", "resource": "converse", "output": json.dumps({"llm_result": {"StopReason": "end_turn", "Usage": {"InputTokens": 15, "OutputTokens": 9}}})}})}
            ],
            "/aws/vendedlogs/states/orch-plain-health-workflow": [
                {"timestamp": 1733640001000, "message": json.dumps({"id": "1", "event_timestamp": 1733640001000, "type": "ExecutionSucceeded", "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-plain-health-workflow:exec-plain1", "details": {}})}
            ],
            "/aws/lambda/orch-step1-prepare": [
                {"timestamp": 1733640000500, "message": "REPORT RequestId: r-1\tDuration: 40.0 ms\tBilled Duration: 41 ms\tMemory Size: 256 MB\tMax Memory Used: 80 MB\tXRAY TraceId: 1-6755a1b2-abcdef0123456789abcdef01\tSegmentId: seg1\tSampled: true"}
            ],
        }
    )

    session = _FakeSession(
        {
            "stepfunctions": fake_sfn,
            "apigatewayv2": _FakeApiGw(),
            "lambda": _FakeLambda(fake_fns),
            "iam": _FakeIAM(),
            "ec2": _FakeEC2(),
            "route53resolver": _FakeRoute53Resolver(),
            "logs": fake_logs,
            "cloudtrail": _FakeCloudTrail(),
            "s3": fake_s3,
            "xray": _FakeXRay(),
        }
    )

    res = run_crawl(region="ap-southeast-2", lookback_minutes=60, session=session, outputs_dir=tmp_path)
    planes = {r["plane"] for r in res["unified_logs"]}
    assert planes == {"network", "cloudwatch", "opentelemetry"}
    assert any(r["source"] == "route53_dns_logs" for r in res["unified_logs"])
    assert res["crawler_trace_spans"] > 5

    wf_by_name = {w["workflow_name"]: w for w in res["classification_report"]["workflows"]}
    assert wf_by_name["orch-ai-workflow"]["classification"] == "ai-workflow-non-agent"
    assert wf_by_name["orch-ai-workflow"]["ai_present"] is True
    assert wf_by_name["orch-ai-workflow"]["is_agent"] is False

    assert wf_by_name["orch-plain-health-workflow"]["classification"] == "non-ai-workflow"
    assert wf_by_name["orch-plain-health-workflow"]["ai_present"] is False
    assert wf_by_name["orch-plain-health-workflow"]["is_agent"] is False

    assert (tmp_path / "topology.json").exists()
    assert (tmp_path / "unified_logs.json").exists()
    assert (tmp_path / "classification_report.json").exists()
    assert (tmp_path / "crawler_trace.json").exists()
