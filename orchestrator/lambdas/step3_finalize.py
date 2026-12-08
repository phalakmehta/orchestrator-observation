"""Step 3 non-VPC Lambda: extracts Bedrock Converse metrics and emits linked child OTLP span to S3."""

import json
import os
import secrets
import time
import uuid
import boto3

_s3 = None


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def _pick(d, *keys, default=None):
    if not isinstance(d, dict):
        return default
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def lambda_handler(event, context):
    start_ns = time.time_ns()
    event = event or {}
    prepared = event.get("prepared") or event
    llm_result = event.get("llm_result") or {}

    exec_id = str(prepared.get("exec_id") or event.get("exec_id") or f"exec-{uuid.uuid4().hex[:12]}")
    trace_id = str(prepared.get("trace_id") or uuid.uuid4().hex)
    parent_span_id = str(prepared.get("prepare_span_id") or "")
    xray_trace_id = os.environ.get("_X_AMZN_TRACE_ID", "") or str(prepared.get("xray_trace_id") or "")
    model_id = os.environ.get("BEDROCK_MODEL_ID", "apac.amazon.nova-micro-v1:0")

    usage = _pick(llm_result, "Usage", "usage", default={}) or {}
    metrics = _pick(llm_result, "Metrics", "metrics", default={}) or {}
    output = _pick(llm_result, "Output", "output", default={}) or {}
    message = _pick(output, "Message", "message", default={}) or {}
    content_list = _pick(message, "Content", "content", default=[]) or []

    response_text = ""
    if isinstance(content_list, list) and content_list:
        first = content_list[0]
        if isinstance(first, dict):
            response_text = str(_pick(first, "Text", "text", default=""))

    input_tokens = int(_pick(usage, "InputTokens", "inputTokens", default=0) or 0)
    output_tokens = int(_pick(usage, "OutputTokens", "outputTokens", default=0) or 0)
    latency_ms = float(_pick(metrics, "LatencyMs", "latencyMs", default=0.0) or 0.0)
    stop_reason = str(_pick(llm_result, "StopReason", "stopReason", default="unknown"))

    span_id = secrets.token_hex(8)
    bucket = os.environ["OTEL_S3_BUCKET"]
    prefix = os.environ.get("OTEL_S3_PREFIX", "otel-logs/orchestration").strip("/")
    s3_key = f"{prefix}/{exec_id}-finalize.json"

    end_ns = max(time.time_ns(), start_ns + 1_000_000)
    span_obj = {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "FinalizeTrace",
        "kind": 1,
        "startTimeUnixNano": str(start_ns),
        "endTimeUnixNano": str(end_ns),
        "attributes": [
            {"key": "orchestration.exec_id", "value": {"stringValue": exec_id}},
            {"key": "orchestration.step", "value": {"stringValue": "finalize"}},
            {"key": "aws.xray.trace_id", "value": {"stringValue": xray_trace_id}},
            {"key": "gen_ai.system", "value": {"stringValue": "aws.bedrock"}},
            {"key": "gen_ai.request.model", "value": {"stringValue": model_id}},
            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": str(input_tokens)}},
            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": str(output_tokens)}},
            {"key": "gen_ai.response.finish_reasons", "value": {"arrayValue": {"values": [{"stringValue": stop_reason}]}}},
            {"key": "aws.bedrock.latency_ms", "value": {"doubleValue": latency_ms}},
        ],
        "status": {"code": 1},
    }
    if parent_span_id:
        span_obj["parentSpanId"] = parent_span_id

    otlp_payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "orch-step3-finalize")}},
                        {"key": "cloud.provider", "value": {"stringValue": "aws"}},
                        {"key": "cloud.region", "value": {"stringValue": os.environ.get("AWS_REGION", "ap-southeast-2")}},
                        {"key": "faas.name", "value": {"stringValue": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "orch-step3-finalize")}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "orch.step3.finalize", "version": "1.0.0"},
                        "spans": [span_obj],
                    }
                ],
            }
        ]
    }

    _get_s3().put_object(
        Bucket=bucket,
        Key=s3_key,
        Body=json.dumps(otlp_payload).encode("utf-8"),
        ContentType="application/json",
    )

    summary = {
        "event": "step3_finalize_complete",
        "exec_id": exec_id,
        "trace_id": trace_id,
        "span_id": span_id,
        "parent_span_id": parent_span_id,
        "xray_trace_id": xray_trace_id,
        "model_id": model_id,
        "stop_reason": stop_reason,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "latency_ms": latency_ms,
        "response_preview": response_text[:200],
        "s3_key": s3_key,
        "status": "OK",
    }
    print(json.dumps(summary))
    return summary
