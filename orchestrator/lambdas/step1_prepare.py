"""Step 1 VPC-attached Lambda: validates prompt and emits OTLP span to S3 via VPC Endpoint."""

import json
import os
import re
import secrets
import socket
import time
import uuid
import boto3

_s3 = None


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def _xray_to_otel_trace_id(xray_header: str) -> str:
    """Convert AWS X-Ray trace header Root=1-<8hex>-<24hex> into a 32-hex OTel traceId."""
    match = re.search(r"Root=1-([0-9a-fA-F]{8})-([0-9a-fA-F]{24})", xray_header or "")
    if match:
        return (match.group(1) + match.group(2)).lower()
    return uuid.uuid4().hex


def lambda_handler(event, context):
    start_ns = time.time_ns()
    exec_id = str((event or {}).get("exec_id") or f"exec-{uuid.uuid4().hex[:12]}")
    raw_prompt = (event or {}).get("prompt", "")
    if not isinstance(raw_prompt, str):
        raise ValueError("prompt must be a string")
    prepared_prompt = " ".join(raw_prompt.split()).strip()
    if not prepared_prompt:
        prepared_prompt = "Explain in one sentence why unified telemetry across network, logs, and traces matters."

    xray_trace_id = os.environ.get("_X_AMZN_TRACE_ID", "")
    trace_id = _xray_to_otel_trace_id(xray_trace_id)
    span_id = secrets.token_hex(8)

    bucket = os.environ["OTEL_S3_BUCKET"]
    prefix = os.environ.get("OTEL_S3_PREFIX", "otel-logs/orchestration").strip("/")
    s3_key = f"{prefix}/{exec_id}-prepare.json"
    region = os.environ.get("AWS_REGION", "ap-southeast-2")
    s3_host = f"{bucket}.s3.{region}.amazonaws.com"
    try:
        socket.getaddrinfo(s3_host, 443)
    except OSError:
        pass

    end_ns = max(time.time_ns(), start_ns + 1_000_000)
    otlp_payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "orch-step1-prepare")}},
                        {"key": "cloud.provider", "value": {"stringValue": "aws"}},
                        {"key": "cloud.region", "value": {"stringValue": os.environ.get("AWS_REGION", "ap-southeast-2")}},
                        {"key": "faas.name", "value": {"stringValue": os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "orch-step1-prepare")}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "orch.step1.prepare", "version": "1.0.0"},
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "name": "PreparePrompt",
                                "kind": 1,
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(end_ns),
                                "attributes": [
                                    {"key": "orchestration.exec_id", "value": {"stringValue": exec_id}},
                                    {"key": "orchestration.step", "value": {"stringValue": "prepare"}},
                                    {"key": "aws.xray.trace_id", "value": {"stringValue": xray_trace_id}},
                                    {"key": "prompt.length", "value": {"intValue": str(len(prepared_prompt))}},
                                    {"key": "network.vpc_attached", "value": {"boolValue": True}},
                                ],
                                "status": {"code": 1},
                            }
                        ],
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

    print(
        json.dumps(
            {
                "event": "step1_prepare_complete",
                "exec_id": exec_id,
                "trace_id": trace_id,
                "span_id": span_id,
                "xray_trace_id": xray_trace_id,
                "s3_bucket": bucket,
                "s3_key": s3_key,
                "prompt_length": len(prepared_prompt),
                "status": "OK",
            }
        )
    )

    return {
        "exec_id": exec_id,
        "trace_id": trace_id,
        "prepare_span_id": span_id,
        "xray_trace_id": xray_trace_id,
        "prepared_prompt": prepared_prompt,
    }
