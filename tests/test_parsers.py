"""Unit tests for all 3-plane log and trace parsers."""

import json

from orchestrator.parsers import (
    parse_apigw_access_log,
    parse_cloudtrail_event,
    parse_lambda_log,
    parse_otlp_s3_payload,
    parse_route53_dns_query_log,
    parse_sfn_vended_log,
    parse_vpc_flow_log,
    parse_xray_trace,
)

REQUIRED_KEYS = {
    "plane",
    "source",
    "resource_id",
    "resource_type",
    "timestamp",
    "operation",
    "status",
    "duration_ms",
    "trace_id",
    "span_id",
    "parent_span_id",
    "correlation_keys",
    "network",
    "ai_telemetry",
    "detail",
}


def _assert_schema(rec: dict) -> None:
    assert set(rec.keys()) == REQUIRED_KEYS
    assert rec["plane"] in ("network", "cloudwatch", "opentelemetry")
    assert isinstance(rec["correlation_keys"], dict)


def test_parse_vpc_flow_log_tcp_and_nodata():
    header = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
    assert parse_vpc_flow_log(header, 1700000000000, "/aws/vpc/orch-flow-logs") is None

    tcp_line = "2 748862858542 eni-0abc123 10.99.1.42 52.95.133.12 49152 443 6 12 4800 1733640000 1733640010 ACCEPT OK"
    rec = parse_vpc_flow_log(tcp_line, 1733640010000, "/aws/vpc/orch-flow-logs", "eni-0abc123-all")
    assert rec is not None
    _assert_schema(rec)
    assert rec["plane"] == "network"
    assert rec["source"] == "vpc_flow_logs"
    assert rec["resource_id"] == "eni-0abc123"
    assert rec["network"]["protocol"] == "TCP"
    assert rec["network"]["dstport"] == 443
    assert rec["network"]["bytes"] == 4800
    assert rec["duration_ms"] == 10000.0

    nodata_line = "2 748862858542 eni-0abc123 - - - - - - - 1733640010 1733640070 - NODATA"
    rec_nd = parse_vpc_flow_log(nodata_line, 1733640070000, "/aws/vpc/orch-flow-logs")
    assert rec_nd is not None
    _assert_schema(rec_nd)
    assert rec_nd["status"] == "NODATA"
    assert rec_nd["network"]["packets"] is None


def test_parse_apigw_access_log():
    msg = json.dumps(
        {
            "requestId": "req-12345",
            "sourceIp": "203.0.113.10",
            "requestTime": "08/Dec/2026:09:20:00 +0000",
            "httpMethod": "POST",
            "routeKey": "POST /run",
            "status": "202",
            "protocol": "HTTP/1.1",
            "responseLatency": "142",
            "userAgent": "Python-urllib/3.12",
            "integrationStatus": "202",
        }
    )
    rec = parse_apigw_access_log(msg, 1733640000000, "api123", "/aws/apigateway/orch-workflow-api")
    assert rec is not None
    _assert_schema(rec)
    assert rec["plane"] == "network"
    assert rec["source"] == "apigw_access_logs"
    assert rec["duration_ms"] == 142.0
    assert rec["correlation_keys"]["request_id"] == "req-12345"
    assert rec["network"]["source_ip"] == "203.0.113.10"


def test_parse_cloudtrail_event_bedrock_and_sfn():
    ct_event = {
        "eventID": "ct-1",
        "eventSource": "bedrock-runtime.amazonaws.com",
        "eventName": "Converse",
        "eventTime": "2026-12-08T09:20:05Z",
        "sourceIPAddress": "states.amazonaws.com",
        "userAgent": "states.amazonaws.com",
        "tlsDetails": {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256"},
        "vpcEndpointId": "vpce-999",
        "requestParameters": {"modelId": "apac.amazon.nova-micro-v1:0"},
        "requestID": "req-ct-1",
    }
    rec = parse_cloudtrail_event({"EventId": "ct-1", "CloudTrailEvent": json.dumps(ct_event)})
    _assert_schema(rec)
    assert rec["plane"] == "network"
    assert rec["source"] == "cloudtrail"
    assert rec["network"]["tls_details"]["tlsVersion"] == "TLSv1.3"
    assert rec["network"]["vpc_endpoint_id"] == "vpce-999"
    assert rec["ai_telemetry"]["model_id"] == "apac.amazon.nova-micro-v1:0"


def test_parse_sfn_vended_log():
    msg = json.dumps(
        {
            "id": "5",
            "previous_event_id": "4",
            "event_timestamp": 1733640002000,
            "type": "TaskSucceeded",
            "execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-abc123",
            "details": {
                "name": "InvokeBedrock",
                "resourceType": "aws-sdk:bedrockruntime",
                "resource": "converse",
                "output": json.dumps(
                    {
                        "prepared": {
                            "exec_id": "exec-abc123",
                            "trace_id": "6755a1b2abcdef0123456789abcdef01",
                            "xray_trace_id": "Root=1-6755a1b2-abcdef0123456789abcdef01;Parent=1111222233334444;Sampled=1",
                        },
                        "llm_result": {
                            "StopReason": "end_turn",
                            "Usage": {"InputTokens": 24, "OutputTokens": 18},
                            "Metrics": {"LatencyMs": 310},
                        },
                    }
                ),
            },
        }
    )
    rec = parse_sfn_vended_log(msg, 1733640002000, "arn:aws:states:ap-southeast-2:123:stateMachine:orch-ai-workflow")
    assert rec is not None
    _assert_schema(rec)
    assert rec["plane"] == "cloudwatch"
    assert rec["source"] == "sfn_vended_logs"
    assert rec["correlation_keys"]["exec_id"] == "exec-abc123"
    assert rec["trace_id"] == "6755a1b2abcdef0123456789abcdef01"
    assert rec["ai_telemetry"]["stop_reason"] == "end_turn"
    assert rec["ai_telemetry"]["input_tokens"] == 24


def test_parse_lambda_log_report_and_json():
    report_line = (
        "REPORT RequestId: 11111111-2222-3333-4444-555555555555\t"
        "Duration: 152.34 ms\tBilled Duration: 153 ms\tMemory Size: 256 MB\tMax Memory Used: 92 MB\t"
        "Init Duration: 280.10 ms\tXRAY TraceId: 1-6755a1b2-abcdef0123456789abcdef01\t"
        "SegmentId: 9988776655443322\tSampled: true"
    )
    rec = parse_lambda_log(report_line, 1733640003000, "orch-step1-prepare")
    assert rec is not None
    _assert_schema(rec)
    assert rec["plane"] == "cloudwatch"
    assert rec["operation"] == "REPORT"
    assert rec["duration_ms"] == 152.34
    assert rec["trace_id"] == "6755a1b2abcdef0123456789abcdef01"
    assert rec["span_id"] == "9988776655443322"

    app_line = json.dumps(
        {
            "event": "step3_finalize_complete",
            "exec_id": "exec-abc123",
            "trace_id": "6755a1b2abcdef0123456789abcdef01",
            "span_id": "aaaa1111bbbb2222",
            "parent_span_id": "cccc3333dddd4444",
            "model_id": "apac.amazon.nova-micro-v1:0",
            "stop_reason": "end_turn",
            "input_tokens": 24,
            "output_tokens": 18,
            "latency_ms": 310,
            "status": "OK",
        }
    )
    rec2 = parse_lambda_log(app_line, 1733640004000, "orch-step3-finalize")
    assert rec2 is not None
    _assert_schema(rec2)
    assert rec2["ai_telemetry"]["model_id"] == "apac.amazon.nova-micro-v1:0"
    assert rec2["parent_span_id"] == "cccc3333dddd4444"


def test_parse_otlp_s3_payload():
    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "orch-step3-finalize"}}]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "orch.step3.finalize", "version": "1.0.0"},
                        "spans": [
                            {
                                "traceId": "6755a1b2abcdef0123456789abcdef01",
                                "spanId": "aaaa1111bbbb2222",
                                "parentSpanId": "cccc3333dddd4444",
                                "name": "FinalizeTrace",
                                "startTimeUnixNano": "1733640004000000000",
                                "endTimeUnixNano": "1733640004050000000",
                                "attributes": [
                                    {"key": "orchestration.exec_id", "value": {"stringValue": "exec-abc123"}},
                                    {"key": "aws.xray.trace_id", "value": {"stringValue": "Root=1-6755a1b2-abcdef0123456789abcdef01"}},
                                    {"key": "gen_ai.system", "value": {"stringValue": "aws.bedrock"}},
                                    {"key": "gen_ai.request.model", "value": {"stringValue": "apac.amazon.nova-micro-v1:0"}},
                                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "24"}},
                                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "18"}},
                                    {"key": "gen_ai.response.finish_reasons", "value": {"arrayValue": {"values": [{"stringValue": "end_turn"}]}}},
                                ],
                                "status": {"code": 1},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    recs = parse_otlp_s3_payload(payload, "s3://bucket/otel-logs/orchestration/exec-abc123-finalize.json")
    assert len(recs) == 1
    rec = recs[0]
    _assert_schema(rec)
    assert rec["plane"] == "opentelemetry"
    assert rec["source"] == "otlp_s3"
    assert rec["duration_ms"] == 50.0
    assert rec["parent_span_id"] == "cccc3333dddd4444"
    assert rec["ai_telemetry"]["input_tokens"] == 24
    assert rec["ai_telemetry"]["finish_reasons"] == ["end_turn"]


def test_parse_xray_trace_recursive():
    trace = {
        "Id": "1-6755a1b2-abcdef0123456789abcdef01",
        "Segments": [
            {
                "Id": "seg-1",
                "Document": json.dumps(
                    {
                        "id": "1111222233334444",
                        "name": "orch-ai-workflow",
                        "trace_id": "1-6755a1b2-abcdef0123456789abcdef01",
                        "start_time": 1733640000.0,
                        "end_time": 1733640001.5,
                        "origin": "AWS::StepFunctions::StateMachine",
                        "aws": {"execution_arn": "arn:aws:states:ap-southeast-2:123:execution:orch-ai-workflow:exec-abc123"},
                        "subsegments": [
                            {
                                "id": "5555666677778888",
                                "name": "BedrockRuntime",
                                "start_time": 1733640000.5,
                                "end_time": 1733640001.0,
                                "namespace": "aws",
                                "aws": {"operation": "Converse", "region": "ap-southeast-2"},
                            }
                        ],
                    }
                ),
            }
        ],
    }
    recs = parse_xray_trace(trace)
    assert len(recs) == 2
    for r in recs:
        _assert_schema(r)
        assert r["plane"] == "opentelemetry"
        assert r["source"] == "xray"
        assert r["trace_id"] == "6755a1b2abcdef0123456789abcdef01"
    root, child = recs
    assert root["parent_span_id"] is None
    assert child["parent_span_id"] == "1111222233334444"
    assert child["ai_telemetry"]["operation"] == "Converse"


def test_parse_route53_dns_query_log():
    s3_dns = json.dumps(
        {
            "version": "1.100000",
            "vpc_id": "vpc-08cd",
            "query_timestamp": "2026-12-08T12:40:00Z",
            "query_name": "orch-otel.s3.ap-southeast-2.amazonaws.com.",
            "query_type": "A",
            "rcode": "NOERROR",
            "answers": [{"Rdata": "3.5.166.82", "Type": "A"}],
            "srcaddr": "10.99.1.122",
            "srcport": "42310",
            "transport": "UDP",
            "srcids": {"instance": "eni-04f7b0"},
        }
    )
    rec = parse_route53_dns_query_log(s3_dns, 1733640000000, "/aws/route53/orch-dns-query-logs")
    assert rec is not None
    _assert_schema(rec)
    assert rec["plane"] == "network"
    assert rec["source"] == "route53_dns_logs"
    assert rec["network"]["query_name"] == "orch-otel.s3.ap-southeast-2.amazonaws.com"
    assert rec["ai_telemetry"] is None

    ext_ai_dns = json.dumps(
        {
            "vpc_id": "vpc-08cd",
            "query_timestamp": "2026-12-08T12:40:01Z",
            "query_name": "api.openai.com.",
            "query_type": "A",
            "rcode": "NOERROR",
            "answers": [{"Rdata": "104.18.7.192", "Type": "A"}],
            "srcaddr": "10.99.1.122",
            "srcport": "51000",
            "transport": "UDP",
        }
    )
    rec2 = parse_route53_dns_query_log(ext_ai_dns, 1733640001000, "/aws/route53/orch-dns-query-logs")
    assert rec2 is not None
    _assert_schema(rec2)
    assert rec2["ai_telemetry"]["provider"] == "openai"
    assert rec2["ai_telemetry"]["is_external_ai"] is True
