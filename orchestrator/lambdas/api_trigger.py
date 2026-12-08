"""HTTP API Gateway v2 trigger Lambda: starts Step Functions execution."""

import base64
import json
import os
import uuid
import boto3

_sfn = None


def _get_sfn():
    global _sfn
    if _sfn is None:
        _sfn = boto3.client("stepfunctions")
    return _sfn


def lambda_handler(event, context):
    event = event or {}
    body_raw = event.get("body") or "{}"
    if event.get("isBase64Encoded") and isinstance(body_raw, str):
        body_raw = base64.b64decode(body_raw).decode("utf-8", errors="replace")

    try:
        body = json.loads(body_raw) if isinstance(body_raw, str) else dict(body_raw)
    except json.JSONDecodeError:
        body = {}

    prompt = str(body.get("prompt") or "Summarize in one sentence how observability connects logs, metrics, and traces.")
    exec_id = f"exec-{uuid.uuid4().hex[:12]}"
    state_machine_arn = os.environ["STATE_MACHINE_ARN"]
    xray_trace_id = os.environ.get("_X_AMZN_TRACE_ID", "")
    request_id = ((event.get("requestContext") or {}).get("requestId")) or ""

    resp = _get_sfn().start_execution(
        stateMachineArn=state_machine_arn,
        name=exec_id,
        input=json.dumps({"exec_id": exec_id, "prompt": prompt}),
    )

    print(
        json.dumps(
            {
                "event": "api_trigger_started",
                "exec_id": exec_id,
                "execution_arn": resp["executionArn"],
                "state_machine_arn": state_machine_arn,
                "request_id": request_id,
                "xray_trace_id": xray_trace_id,
            }
        )
    )

    return {
        "statusCode": 202,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(
            {
                "exec_id": exec_id,
                "execution_arn": resp["executionArn"],
                "status": "STARTED",
            }
        ),
    }
