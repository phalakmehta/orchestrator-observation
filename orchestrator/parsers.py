"""Pure log & trace normalizers mapping all 3 AWS telemetry planes into one unified JSON schema."""

import json
import re
from datetime import datetime, timezone
from typing import Any

PROTOCOL_MAP = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "IPv6-ICMP",
}

_REPORT_RE = re.compile(
    r"REPORT RequestId:\s*(?P<request_id>[0-9a-fA-F-]+)\s+"
    r"Duration:\s*(?P<duration>[\d.]+)\s*ms\s+"
    r"Billed Duration:\s*(?P<billed>[\d.]+)\s*ms\s+"
    r"Memory Size:\s*(?P<mem_size>\d+)\s*MB\s+"
    r"Max Memory Used:\s*(?P<max_mem>\d+)\s*MB"
    r"(?:\s+Init Duration:\s*(?P<init_dur>[\d.]+)\s*ms)?"
    r"(?:\s+XRAY TraceId:\s*(?P<xray_trace_id>[^\s]+)\s+SegmentId:\s*(?P<segment_id>[^\s]+)\s+Sampled:\s*(?P<sampled>[^\s]+))?"
)
_REQ_ID_RE = re.compile(r"RequestId:\s*([0-9a-fA-F-]+)")
_XRAY_ID_RE = re.compile(r"(?:Root=)?(1-[0-9a-fA-F]{8}-[0-9a-fA-F]{24})")


def _ms_to_iso(ms: int | float | None) -> str:
    if ms is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(float(ms) / 1000.0, tz=timezone.utc).isoformat()


def _sec_to_iso(sec: int | float | None) -> str:
    if sec is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(float(sec), tz=timezone.utc).isoformat()


def _ns_to_iso(ns: int | str | None) -> str:
    if ns is None:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(int(ns) / 1_000_000_000.0, tz=timezone.utc).isoformat()


def xray_to_otel_trace_id(xray_trace_id: str | None) -> str | None:
    """Convert X-Ray 1-<8hex>-<24hex> (or Root=...) into 32-char lowercase hex OTel trace_id."""
    if not xray_trace_id:
        return None
    m = _XRAY_ID_RE.search(xray_trace_id)
    if not m:
        return None
    parts = m.group(1).split("-")
    return (parts[1] + parts[2]).lower()


def extract_xray_root(xray_header: str | None) -> str | None:
    if not xray_header:
        return None
    m = _XRAY_ID_RE.search(xray_header)
    return m.group(1) if m else None


def make_unified_record(
    *,
    plane: str,
    source: str,
    resource_id: str,
    resource_type: str,
    timestamp: str,
    operation: str,
    status: str,
    duration_ms: float | None = None,
    trace_id: str | None = None,
    span_id: str | None = None,
    parent_span_id: str | None = None,
    correlation_keys: dict[str, Any] | None = None,
    network: dict[str, Any] | None = None,
    ai_telemetry: dict[str, Any] | None = None,
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a record conforming strictly to the unified 3-plane schema."""
    base_corr = {
        "exec_id": None,
        "execution_arn": None,
        "request_id": None,
        "xray_trace_id": None,
        "otel_trace_id": None,
    }
    if correlation_keys:
        base_corr.update(correlation_keys)
    if trace_id and not base_corr["otel_trace_id"]:
        base_corr["otel_trace_id"] = trace_id

    return {
        "plane": plane,
        "source": source,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "timestamp": timestamp,
        "operation": operation,
        "status": status,
        "duration_ms": duration_ms,
        "trace_id": trace_id,
        "span_id": span_id,
        "parent_span_id": parent_span_id,
        "correlation_keys": base_corr,
        "network": network,
        "ai_telemetry": ai_telemetry,
        "detail": detail or {},
    }


def _safe_int(val: str) -> int | None:
    if val in ("-", "", None):
        return None
    try:
        return int(val)
    except ValueError:
        return None


def parse_vpc_flow_log(
    message: str,
    event_ts_ms: int | None,
    log_group: str,
    log_stream: str | None = None,
) -> dict[str, Any] | None:
    """Parse 14-field space-delimited VPC Flow Log record into unified schema."""
    line = (message or "").strip()
    if not line or line.startswith("version "):
        return None
    parts = line.split()
    if len(parts) < 14:
        return None

    (
        version,
        account_id,
        interface_id,
        srcaddr,
        dstaddr,
        srcport_s,
        dstport_s,
        proto_num,
        packets_s,
        bytes_s,
        start_s,
        end_s,
        action,
        log_status,
    ) = parts[:14]

    proto_name = PROTOCOL_MAP.get(proto_num, proto_num)
    srcport = _safe_int(srcport_s)
    dstport = _safe_int(dstport_s)
    packets = _safe_int(packets_s)
    byte_count = _safe_int(bytes_s)
    start_ts = _safe_int(start_s)
    end_ts = _safe_int(end_s)

    duration_ms = float((end_ts - start_ts) * 1000) if (start_ts is not None and end_ts is not None) else None
    ts_iso = _sec_to_iso(start_ts) if start_ts is not None else _ms_to_iso(event_ts_ms)
    op = f"{proto_name} {srcaddr}:{srcport_s} -> {dstaddr}:{dstport_s}" if log_status == "OK" else f"FLOW_{log_status}"
    status = action if action != "-" else log_status

    return make_unified_record(
        plane="network",
        source="vpc_flow_logs",
        resource_id=interface_id if interface_id != "-" else log_group,
        resource_type="aws:ec2:eni",
        timestamp=ts_iso,
        operation=op,
        status=status,
        duration_ms=duration_ms,
        network={
            "srcaddr": srcaddr,
            "dstaddr": dstaddr,
            "srcport": srcport,
            "dstport": dstport,
            "protocol": proto_name,
            "protocol_num": proto_num,
            "packets": packets,
            "bytes": byte_count,
            "action": action,
            "interface_id": interface_id,
            "log_status": log_status,
            "start": start_ts,
            "end": end_ts,
        },
        detail={
            "version": version,
            "account_id": account_id,
            "log_group": log_group,
            "log_stream": log_stream,
            "raw": line,
        },
    )


_AI_DNS_KEYWORDS: dict[str, tuple[str, bool]] = {
    "bedrock": ("aws.bedrock", False),
    "sagemaker": ("aws.sagemaker", False),
    "comprehend": ("aws.comprehend", False),
    "api.openai.com": ("openai", True),
    "api.anthropic.com": ("anthropic", True),
    "generativelanguage.googleapis.com": ("google.gemini", True),
    "aiplatform.googleapis.com": ("google.vertexai", True),
    "api.cohere.ai": ("cohere", True),
    "api-inference.huggingface.co": ("huggingface", True),
}


def parse_route53_dns_query_log(
    message: str,
    event_ts_ms: int | None,
    log_group: str,
    log_stream: str | None = None,
) -> dict[str, Any] | None:
    """Parse Route 53 Resolver VPC DNS query log JSON into unified network-plane record."""
    line = (message or "").strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    domain = str(data.get("query_name") or "").rstrip(".").lower()
    qtype = str(data.get("query_type") or "A")
    rcode = str(data.get("rcode") or "NOERROR")
    vpc_id = str(data.get("vpc_id") or "")
    srcaddr = data.get("srcaddr")
    srcport = _safe_int(str(data.get("srcport"))) if data.get("srcport") is not None else None
    transport = data.get("transport") or "UDP"
    answers = data.get("answers") or []
    resolved_ips = [a.get("Rdata") for a in answers if isinstance(a, dict) and a.get("Rdata")]
    srcids = data.get("srcids") if isinstance(data.get("srcids"), dict) else {}

    ai_telemetry = None
    for pattern, (provider, is_ext) in _AI_DNS_KEYWORDS.items():
        if pattern in domain:
            ai_telemetry = {
                "provider": provider,
                "domain": domain,
                "is_external_ai": is_ext,
                "operation": f"DNS_{qtype}",
            }
            break

    return make_unified_record(
        plane="network",
        source="route53_dns_logs",
        resource_id=vpc_id or log_group,
        resource_type="aws:route53resolver:queryLog",
        timestamp=str(data.get("query_timestamp") or _ms_to_iso(event_ts_ms)),
        operation=f"DNS_{qtype} {domain}",
        status=rcode,
        network={
            "srcaddr": srcaddr,
            "srcport": srcport,
            "protocol": transport,
            "query_name": domain,
            "query_type": qtype,
            "rcode": rcode,
            "resolved_ips": resolved_ips,
            "interface_id": srcids.get("instance"),
            "vpc_id": vpc_id,
        },
        ai_telemetry=ai_telemetry,
        detail={
            "log_group": log_group,
            "log_stream": log_stream,
            "srcids": srcids,
            "answers": answers,
        },
    )


def parse_apigw_access_log(
    message: str,
    event_ts_ms: int | None,
    api_id: str,
    log_group: str,
) -> dict[str, Any] | None:
    """Parse API Gateway v2 JSON HTTP access log into unified schema."""
    line = (message or "").strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    request_id = data.get("requestId")
    source_ip = data.get("sourceIp")
    http_method = data.get("httpMethod")
    route_key = data.get("routeKey")
    status = str(data.get("status", "unknown"))
    protocol = data.get("protocol")
    user_agent = data.get("userAgent")
    latency_raw = data.get("responseLatency")
    try:
        duration_ms = float(latency_raw) if latency_raw not in (None, "-", "") else None
    except (TypeError, ValueError):
        duration_ms = None

    return make_unified_record(
        plane="network",
        source="apigw_access_logs",
        resource_id=api_id or log_group,
        resource_type="aws:apigatewayv2:api",
        timestamp=_ms_to_iso(event_ts_ms),
        operation=str(route_key or f"{http_method or 'HTTP'} /"),
        status=status,
        duration_ms=duration_ms,
        correlation_keys={"request_id": request_id},
        network={
            "source_ip": source_ip,
            "user_agent": user_agent,
            "http_method": http_method,
            "route_key": route_key,
            "protocol": protocol,
            "integration_status": data.get("integrationStatus"),
        },
        detail={"log_group": log_group, "request_time": data.get("requestTime"), "raw": data},
    )


def parse_cloudtrail_event(event_summary: dict[str, Any]) -> dict[str, Any]:
    """Parse CloudTrail LookupEvents item into unified network-plane record."""
    ct_raw = event_summary.get("CloudTrailEvent") or "{}"
    ct = json.loads(ct_raw) if isinstance(ct_raw, str) else ct_raw

    event_source = ct.get("eventSource") or event_summary.get("EventSource") or "unknown"
    event_name = ct.get("eventName") or event_summary.get("EventName") or "unknown"
    event_time = ct.get("eventTime")
    if not event_time and event_summary.get("EventTime"):
        et = event_summary["EventTime"]
        event_time = et.astimezone(timezone.utc).isoformat() if hasattr(et, "astimezone") else str(et)
    if not event_time:
        event_time = datetime.now(timezone.utc).isoformat()

    req_params = ct.get("requestParameters") if isinstance(ct.get("requestParameters"), dict) else {}
    resp_elems = ct.get("responseElements") if isinstance(ct.get("responseElements"), dict) else {}

    exec_arn = resp_elems.get("executionArn") or req_params.get("executionArn")
    exec_id = req_params.get("name") or (exec_arn.split(":")[-1] if isinstance(exec_arn, str) and ":" in exec_arn else None)

    resources = event_summary.get("Resources") or []
    resource_id = (
        (resources[0].get("ResourceName") if resources and isinstance(resources[0], dict) else None)
        or req_params.get("stateMachineArn")
        or req_params.get("modelId")
        or event_source
    )

    ai_telemetry = None
    if "bedrock" in str(event_source).lower():
        ai_telemetry = {
            "provider": "aws.bedrock",
            "operation": event_name,
            "model_id": req_params.get("modelId"),
        }

    return make_unified_record(
        plane="network",
        source="cloudtrail",
        resource_id=str(resource_id),
        resource_type=f"aws:cloudtrail:{event_source}",
        timestamp=str(event_time),
        operation=f"{event_source}:{event_name}",
        status=ct.get("errorCode") or "SUCCESS",
        correlation_keys={
            "exec_id": exec_id,
            "execution_arn": exec_arn,
            "request_id": ct.get("requestID"),
        },
        network={
            "source_ip": ct.get("sourceIPAddress"),
            "user_agent": ct.get("userAgent"),
            "tls_details": ct.get("tlsDetails"),
            "vpc_endpoint_id": ct.get("vpcEndpointId"),
        },
        ai_telemetry=ai_telemetry,
        detail={
            "event_id": ct.get("eventID") or event_summary.get("EventId"),
            "event_source": event_source,
            "event_name": event_name,
            "aws_region": ct.get("awsRegion"),
            "error_code": ct.get("errorCode"),
            "error_message": ct.get("errorMessage"),
            "request_parameters": req_params,
            "response_elements": resp_elems,
        },
    )


def _try_parse_json(val: Any) -> Any:
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                return val
    return val


def parse_sfn_vended_log(
    message: str,
    event_ts_ms: int | None,
    state_machine_arn: str,
) -> dict[str, Any] | None:
    """Parse Step Functions vended execution log event into unified cloudwatch record."""
    line = (message or "").strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    ev_type = str(data.get("type") or "Unknown")
    exec_arn = data.get("execution_arn")
    exec_id = exec_arn.split(":")[-1] if isinstance(exec_arn, str) and ":" in exec_arn else None
    details = data.get("details") if isinstance(data.get("details"), dict) else {}
    state_name = details.get("name")
    resource_ref = details.get("resource") or ""

    inp = _try_parse_json(details.get("input"))
    out = _try_parse_json(details.get("output"))

    trace_id = None
    xray_trace_id = None
    span_id = None
    parent_span_id = None
    ai_telemetry = None

    for blob in (inp, out):
        if isinstance(blob, dict):
            exec_id = exec_id or blob.get("exec_id")
            if isinstance(blob.get("prepared"), dict):
                prep = blob["prepared"]
                trace_id = trace_id or prep.get("trace_id")
                xray_trace_id = xray_trace_id or extract_xray_root(prep.get("xray_trace_id"))
            trace_id = trace_id or blob.get("trace_id")
            xray_trace_id = xray_trace_id or extract_xray_root(blob.get("xray_trace_id"))
            span_id = span_id or blob.get("span_id") or blob.get("prepare_span_id")
            parent_span_id = parent_span_id or blob.get("parent_span_id")

            llm_res = blob.get("llm_result") if isinstance(blob.get("llm_result"), dict) else None
            if llm_res:
                usage = llm_res.get("Usage") or llm_res.get("usage") or {}
                metrics = llm_res.get("Metrics") or llm_res.get("metrics") or {}
                ai_telemetry = {
                    "provider": "aws.bedrock",
                    "model_id": blob.get("model_id"),
                    "stop_reason": llm_res.get("StopReason") or llm_res.get("stopReason"),
                    "input_tokens": usage.get("InputTokens") or usage.get("inputTokens"),
                    "output_tokens": usage.get("OutputTokens") or usage.get("outputTokens"),
                    "latency_ms": metrics.get("LatencyMs") or metrics.get("latencyMs"),
                }
            elif blob.get("model_id") or blob.get("stop_reason"):
                ai_telemetry = {
                    "provider": "aws.bedrock",
                    "model_id": blob.get("model_id"),
                    "stop_reason": blob.get("stop_reason"),
                    "input_tokens": blob.get("input_tokens"),
                    "output_tokens": blob.get("output_tokens"),
                    "latency_ms": blob.get("latency_ms"),
                }

    if "bedrock" in str(resource_ref).lower() and ai_telemetry is None:
        params = _try_parse_json(details.get("parameters"))
        model_id = params.get("ModelId") if isinstance(params, dict) else None
        ai_telemetry = {"provider": "aws.bedrock", "operation": resource_ref, "model_id": model_id}

    if not trace_id and xray_trace_id:
        trace_id = xray_to_otel_trace_id(xray_trace_id)

    ts_raw = data.get("event_timestamp")
    ts_iso = _ms_to_iso(int(ts_raw)) if ts_raw is not None else _ms_to_iso(event_ts_ms)
    op = f"{ev_type}:{state_name}" if state_name else ev_type
    status = "FAILED" if "Failed" in ev_type or "Aborted" in ev_type else "OK"

    return make_unified_record(
        plane="cloudwatch",
        source="sfn_vended_logs",
        resource_id=state_machine_arn or str(exec_arn or "unknown"),
        resource_type="aws:states:stateMachine",
        timestamp=ts_iso,
        operation=op,
        status=status,
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_span_id,
        correlation_keys={
            "exec_id": exec_id,
            "execution_arn": exec_arn,
            "xray_trace_id": xray_trace_id,
        },
        ai_telemetry=ai_telemetry,
        detail={
            "event_id": data.get("id"),
            "previous_event_id": data.get("previous_event_id"),
            "type": ev_type,
            "state_name": state_name,
            "resource": resource_ref,
            "resource_type": details.get("resource_type"),
        },
    )


def parse_lambda_log(
    message: str,
    event_ts_ms: int | None,
    function_name: str,
    log_stream: str | None = None,
) -> dict[str, Any] | None:
    """Parse Lambda REPORT lines and structured JSON app logs into unified cloudwatch records."""
    line = (message or "").strip()
    if not line:
        return None
    ts_iso = _ms_to_iso(event_ts_ms)

    m = _REPORT_RE.search(line)
    if m:
        xray_root = extract_xray_root(m.group("xray_trace_id"))
        otel_tid = xray_to_otel_trace_id(xray_root)
        return make_unified_record(
            plane="cloudwatch",
            source="lambda_logs",
            resource_id=function_name,
            resource_type="aws:lambda:function",
            timestamp=ts_iso,
            operation="REPORT",
            status="OK",
            duration_ms=float(m.group("duration")),
            trace_id=otel_tid,
            span_id=m.group("segment_id"),
            correlation_keys={
                "request_id": m.group("request_id"),
                "xray_trace_id": xray_root,
            },
            detail={
                "billed_duration_ms": float(m.group("billed")),
                "memory_size_mb": int(m.group("mem_size")),
                "max_memory_used_mb": int(m.group("max_mem")),
                "init_duration_ms": float(m.group("init_dur")) if m.group("init_dur") else None,
                "sampled": m.group("sampled"),
                "log_stream": log_stream,
            },
        )

    if line.startswith("{"):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            xray_root = extract_xray_root(data.get("xray_trace_id"))
            trace_id = data.get("trace_id") or xray_to_otel_trace_id(xray_root)
            ai_telemetry = None
            if data.get("model_id") or data.get("stop_reason"):
                ai_telemetry = {
                    "provider": "aws.bedrock",
                    "model_id": data.get("model_id"),
                    "stop_reason": data.get("stop_reason"),
                    "input_tokens": data.get("input_tokens"),
                    "output_tokens": data.get("output_tokens"),
                    "latency_ms": data.get("latency_ms"),
                }
            return make_unified_record(
                plane="cloudwatch",
                source="lambda_logs",
                resource_id=function_name,
                resource_type="aws:lambda:function",
                timestamp=ts_iso,
                operation=str(data.get("event") or "APP_LOG"),
                status=str(data.get("status") or "OK"),
                duration_ms=float(data["latency_ms"]) if data.get("latency_ms") is not None else None,
                trace_id=trace_id,
                span_id=data.get("span_id"),
                parent_span_id=data.get("parent_span_id"),
                correlation_keys={
                    "exec_id": data.get("exec_id"),
                    "execution_arn": data.get("execution_arn"),
                    "request_id": data.get("request_id"),
                    "xray_trace_id": xray_root,
                },
                ai_telemetry=ai_telemetry,
                detail={"log_stream": log_stream, **data},
            )

    req_match = _REQ_ID_RE.search(line)
    op = "START" if line.startswith("START ") else ("END" if line.startswith("END ") else "LOG")
    return make_unified_record(
        plane="cloudwatch",
        source="lambda_logs",
        resource_id=function_name,
        resource_type="aws:lambda:function",
        timestamp=ts_iso,
        operation=op,
        status="OK",
        correlation_keys={"request_id": req_match.group(1) if req_match else None},
        detail={"log_stream": log_stream, "message": line},
    )


def _decode_otlp_value(val_obj: dict[str, Any]) -> Any:
    if not isinstance(val_obj, dict):
        return val_obj
    if "stringValue" in val_obj:
        return val_obj["stringValue"]
    if "intValue" in val_obj:
        try:
            return int(val_obj["intValue"])
        except (TypeError, ValueError):
            return val_obj["intValue"]
    if "doubleValue" in val_obj:
        return float(val_obj["doubleValue"])
    if "boolValue" in val_obj:
        return bool(val_obj["boolValue"])
    if "arrayValue" in val_obj:
        vals = val_obj["arrayValue"].get("values", [])
        return [_decode_otlp_value(v) for v in vals]
    return val_obj


def _otlp_attrs_to_dict(attrs: list[dict[str, Any]] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in attrs or []:
        k = item.get("key")
        if k is not None:
            out[k] = _decode_otlp_value(item.get("value", {}))
    return out


def parse_otlp_s3_payload(payload: dict[str, Any], s3_uri: str) -> list[dict[str, Any]]:
    """Parse OTLP ResourceSpans JSON payload from S3 into unified opentelemetry records."""
    records: list[dict[str, Any]] = []
    for rs in payload.get("resourceSpans", []):
        res_attrs = _otlp_attrs_to_dict((rs.get("resource") or {}).get("attributes"))
        service_name = str(res_attrs.get("service.name") or s3_uri)
        for ss in rs.get("scopeSpans", []):
            scope = ss.get("scope") or {}
            for sp in ss.get("spans", []):
                attrs = _otlp_attrs_to_dict(sp.get("attributes"))
                start_ns = sp.get("startTimeUnixNano")
                end_ns = sp.get("endTimeUnixNano")
                duration_ms = (
                    (int(end_ns) - int(start_ns)) / 1_000_000.0
                    if start_ns is not None and end_ns is not None
                    else None
                )
                xray_root = extract_xray_root(attrs.get("aws.xray.trace_id"))

                gen_ai_keys = {k: v for k, v in attrs.items() if k.startswith("gen_ai.")}
                ai_telemetry = None
                if gen_ai_keys:
                    ai_telemetry = {
                        "provider": gen_ai_keys.get("gen_ai.system", "aws.bedrock"),
                        "model_id": gen_ai_keys.get("gen_ai.request.model"),
                        "input_tokens": gen_ai_keys.get("gen_ai.usage.input_tokens"),
                        "output_tokens": gen_ai_keys.get("gen_ai.usage.output_tokens"),
                        "finish_reasons": gen_ai_keys.get("gen_ai.response.finish_reasons"),
                        "latency_ms": attrs.get("aws.bedrock.latency_ms"),
                    }

                status_obj = sp.get("status") or {}
                code = status_obj.get("code", 1)
                status = "ERROR" if code == 2 else "OK"

                records.append(
                    make_unified_record(
                        plane="opentelemetry",
                        source="otlp_s3",
                        resource_id=service_name,
                        resource_type="otel:span",
                        timestamp=_ns_to_iso(start_ns),
                        operation=str(sp.get("name") or "span"),
                        status=status,
                        duration_ms=duration_ms,
                        trace_id=sp.get("traceId"),
                        span_id=sp.get("spanId"),
                        parent_span_id=sp.get("parentSpanId") or None,
                        correlation_keys={
                            "exec_id": attrs.get("orchestration.exec_id"),
                            "xray_trace_id": xray_root,
                            "otel_trace_id": sp.get("traceId"),
                        },
                        ai_telemetry=ai_telemetry,
                        detail={
                            "s3_uri": s3_uri,
                            "scope": scope,
                            "resource_attributes": res_attrs,
                            "attributes": attrs,
                        },
                    )
                )
    return records


def _walk_xray_node(
    node: dict[str, Any],
    xray_trace_id: str,
    otel_trace_id: str | None,
    parent_span_id: str | None,
    out: list[dict[str, Any]],
) -> None:
    span_id = node.get("id")
    effective_parent = node.get("parent_id") or parent_span_id
    start_s = node.get("start_time")
    end_s = node.get("end_time")
    duration_ms = (
        round((float(end_s) - float(start_s)) * 1000.0, 3)
        if start_s is not None and end_s is not None
        else None
    )

    if node.get("fault"):
        status = "FAULT"
    elif node.get("error"):
        status = "ERROR"
    elif node.get("throttle"):
        status = "THROTTLED"
    else:
        status = "OK"

    aws_meta = node.get("aws") if isinstance(node.get("aws"), dict) else {}
    http_meta = node.get("http") if isinstance(node.get("http"), dict) else {}
    name = str(node.get("name") or "xray-segment")
    origin = node.get("origin") or node.get("namespace") or "aws:xray"

    ai_telemetry = None
    aws_op = str(aws_meta.get("operation") or "")
    if "bedrock" in name.lower() or aws_op.lower() in ("converse", "invokemodel", "invokeagent"):
        ai_telemetry = {
            "provider": "aws.bedrock",
            "operation": aws_op or name,
            "model_id": aws_meta.get("model_id"),
            "region": aws_meta.get("region"),
        }

    net = None
    if http_meta:
        req = http_meta.get("request") or {}
        resp = http_meta.get("response") or {}
        net = {
            "http_method": req.get("method"),
            "url": req.get("url"),
            "client_ip": req.get("client_ip"),
            "http_status": resp.get("status"),
        }

    exec_arn = aws_meta.get("execution_arn")
    exec_id = exec_arn.split(":")[-1] if isinstance(exec_arn, str) and ":" in exec_arn else None

    out.append(
        make_unified_record(
            plane="opentelemetry",
            source="xray",
            resource_id=name,
            resource_type=str(origin),
            timestamp=_sec_to_iso(start_s),
            operation=f"{name}:{aws_op}" if aws_op else name,
            status=status,
            duration_ms=duration_ms,
            trace_id=otel_trace_id,
            span_id=span_id,
            parent_span_id=effective_parent,
            correlation_keys={
                "exec_id": exec_id,
                "execution_arn": exec_arn,
                "request_id": aws_meta.get("request_id"),
                "xray_trace_id": xray_trace_id,
                "otel_trace_id": otel_trace_id,
            },
            network=net,
            ai_telemetry=ai_telemetry,
            detail={
                "namespace": node.get("namespace"),
                "origin": node.get("origin"),
                "aws": aws_meta,
                "annotations": node.get("annotations"),
            },
        )
    )

    for sub in node.get("subsegments", []) or []:
        _walk_xray_node(sub, xray_trace_id, otel_trace_id, span_id, out)


def parse_xray_trace(trace: dict[str, Any]) -> list[dict[str, Any]]:
    """Recursively normalize an AWS X-Ray trace (Segments + Subsegments) into OTel-shaped records."""
    xray_trace_id = str(trace.get("Id") or "")
    otel_trace_id = xray_to_otel_trace_id(xray_trace_id)
    records: list[dict[str, Any]] = []
    for seg in trace.get("Segments", []) or []:
        doc_raw = seg.get("Document") or "{}"
        doc = json.loads(doc_raw) if isinstance(doc_raw, str) else doc_raw
        _walk_xray_node(doc, xray_trace_id, otel_trace_id, None, records)
    return records
