"""Read-only, zero-hardcoded-ID multi-plane AWS Orchestration Crawler with OTel self-tracing."""

import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Status, StatusCode

from orchestrator.classifier import classify_all_workflows
from orchestrator.judge import LLMJudge
from orchestrator.config import (
    CLASSIFICATION_REPORT_PATH,
    CRAWLER_TRACE_PATH,
    DEFAULT_REGION,
    OUTPUTS_DIR,
    TOPOLOGY_PATH,
    UNIFIED_LOGS_PATH,
)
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

_LAMBDA_ARN_RE = re.compile(r"(arn:aws:lambda:[^:/]+:\d+:function:[^:/\"']+)")


class JsonCollectingExporter(SpanExporter):
    """Collects OTel ReadableSpans in memory for JSON serialization."""

    def __init__(self) -> None:
        self.spans: list[dict[str, Any]] = []

    def export(self, spans: tuple[ReadableSpan, ...] | list[ReadableSpan]) -> SpanExportResult:
        for sp in spans:
            ctx = sp.get_span_context()
            parent = sp.parent
            self.spans.append(
                {
                    "name": sp.name,
                    "trace_id": format(ctx.trace_id, "032x"),
                    "span_id": format(ctx.span_id, "016x"),
                    "parent_span_id": format(parent.span_id, "016x") if parent else None,
                    "start_time_unix_nano": sp.start_time,
                    "end_time_unix_nano": sp.end_time,
                    "duration_ms": round((sp.end_time - sp.start_time) / 1_000_000.0, 3)
                    if sp.start_time and sp.end_time
                    else None,
                    "status": sp.status.status_code.name,
                    "attributes": dict(sp.attributes or {}),
                }
            )
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


def _traced_call(tracer, service: str, operation: str, fn, **kwargs):
    """Execute an AWS SDK call inside an OpenTelemetry child span."""
    with tracer.start_as_current_span(f"aws.{service}.{operation}") as span:
        span.set_attribute("rpc.system", "aws-api")
        span.set_attribute("rpc.service", service)
        span.set_attribute("rpc.method", operation)
        try:
            res = fn(**kwargs)
            span.set_status(Status(StatusCode.OK))
            return res
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)))
            raise


def _extract_log_group_from_arn(arn: str | None) -> str | None:
    if not arn:
        return None
    marker = ":log-group:"
    if marker not in arn:
        return arn
    name = arn.split(marker, 1)[1]
    if name.endswith(":*"):
        name = name[:-2]
    return name


def _extract_lambdas_from_asl(definition: dict[str, Any]) -> set[str]:
    """Recursively extract Lambda ARNs or function names referenced in an ASL definition."""
    found: set[str] = set()

    def walk_states(states: dict[str, Any] | None) -> None:
        for st in (states or {}).values():
            if not isinstance(st, dict):
                continue
            res = st.get("Resource") or ""
            if isinstance(res, str):
                if res.startswith("arn:aws:lambda:"):
                    found.add(res)
                elif "lambda:invoke" in res:
                    params = st.get("Parameters") or {}
                    fn = params.get("FunctionName")
                    if isinstance(fn, str) and not fn.startswith("$"):
                        found.add(fn)
            for branch in st.get("Branches", []) or []:
                if isinstance(branch, dict):
                    walk_states(branch.get("States"))
            for sub_key in ("ItemProcessor", "Iterator"):
                if isinstance(st.get(sub_key), dict):
                    walk_states(st[sub_key].get("States"))

    walk_states(definition.get("States"))
    return found


def _extract_lambda_from_apigw_uri(uri: str | None) -> str | None:
    if not uri:
        return None
    m = _LAMBDA_ARN_RE.search(uri)
    return m.group(1) if m else None


def _inspect_iam_role(tracer, iam, role_arn: str | None) -> dict[str, Any]:
    if not role_arn:
        return {}
    role_name = role_arn.split("/")[-1]
    info: dict[str, Any] = {
        "role_arn": role_arn,
        "role_name": role_name,
        "inline_policies": {},
        "attached_policies": [],
    }
    try:
        inline_names = _traced_call(
            tracer, "iam", "ListRolePolicies", iam.list_role_policies, RoleName=role_name
        ).get("PolicyNames", [])
        for pname in inline_names:
            doc = _traced_call(
                tracer,
                "iam",
                "GetRolePolicy",
                iam.get_role_policy,
                RoleName=role_name,
                PolicyName=pname,
            ).get("PolicyDocument")
            info["inline_policies"][pname] = doc

        attached = _traced_call(
            tracer,
            "iam",
            "ListAttachedRolePolicies",
            iam.list_attached_role_policies,
            RoleName=role_name,
        ).get("AttachedPolicies", [])
        info["attached_policies"] = [
            {"policy_name": p.get("PolicyName"), "policy_arn": p.get("PolicyArn")} for p in attached
        ]
    except ClientError as exc:
        info["error"] = str(exc)
    return info


def _filter_log_events(
    tracer,
    logs_client,
    log_group_name: str,
    start_time_ms: int,
) -> list[dict[str, Any]]:
    """Fetch all events from a CloudWatch Log Group within the lookback window."""
    events: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            kwargs: dict[str, Any] = {
                "logGroupName": log_group_name,
                "startTime": start_time_ms,
            }
            if next_token:
                kwargs["nextToken"] = next_token
            resp = _traced_call(
                tracer, "logs", "FilterLogEvents", logs_client.filter_log_events, **kwargs
            )
            events.extend(resp.get("events", []))
            next_token = resp.get("nextToken")
            if not next_token:
                break
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return events


def discover_topology(
    session: boto3.Session,
    tracer,
    lookback_minutes: int = 120,
) -> dict[str, Any]:
    """Dynamically discover Step Functions, API Gateway v2, Lambdas, IAM, and VPC network."""
    with tracer.start_as_current_span("discover_topology"):
        sfn = session.client("stepfunctions")
        apigw = session.client("apigatewayv2")
        lam = session.client("lambda")
        iam = session.client("iam")
        ec2 = session.client("ec2")

        topology: dict[str, Any] = {
            "region": session.region_name,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
            "state_machines": [],
            "api_gateways": [],
            "lambdas": {},
            "vpcs": {},
            "otel_s3_locations": [],
        }
        discovered_lambda_refs: set[str] = set()

        # 1. Step Functions discovery
        with tracer.start_as_current_span("discover_state_machines"):
            sm_summaries: list[dict[str, Any]] = []
            next_token: str | None = None
            while True:
                kw = {"nextToken": next_token} if next_token else {}
                resp = _traced_call(tracer, "stepfunctions", "ListStateMachines", sfn.list_state_machines, **kw)
                sm_summaries.extend(resp.get("stateMachines", []))
                next_token = resp.get("nextToken")
                if not next_token:
                    break

            for sm in sm_summaries:
                sm_arn = sm["stateMachineArn"]
                desc = _traced_call(
                    tracer,
                    "stepfunctions",
                    "DescribeStateMachine",
                    sfn.describe_state_machine,
                    stateMachineArn=sm_arn,
                )
                definition = json.loads(desc.get("definition") or "{}")
                execs_resp = _traced_call(
                    tracer,
                    "stepfunctions",
                    "ListExecutions",
                    sfn.list_executions,
                    stateMachineArn=sm_arn,
                    maxResults=25,
                )
                log_groups = []
                for dest in (desc.get("loggingConfiguration") or {}).get("destinations", []) or []:
                    lg_arn = (dest.get("cloudWatchLogsLogGroup") or {}).get("logGroupArn")
                    lg_name = _extract_log_group_from_arn(lg_arn)
                    if lg_name:
                        log_groups.append(lg_name)

                lambda_refs = sorted(_extract_lambdas_from_asl(definition))
                discovered_lambda_refs.update(lambda_refs)

                role_info = _inspect_iam_role(tracer, iam, desc.get("roleArn"))
                topology["state_machines"].append(
                    {
                        "name": desc.get("name"),
                        "arn": sm_arn,
                        "type": desc.get("type"),
                        "status": desc.get("status"),
                        "role_arn": desc.get("roleArn"),
                        "iam": role_info,
                        "xray_enabled": bool((desc.get("tracingConfiguration") or {}).get("enabled")),
                        "logging_level": (desc.get("loggingConfiguration") or {}).get("level"),
                        "log_groups": log_groups,
                        "lambda_refs": lambda_refs,
                        "definition": definition,
                        "executions": [
                            {
                                "name": ex.get("name"),
                                "execution_arn": ex.get("executionArn"),
                                "status": ex.get("status"),
                                "start_date": ex["startDate"].astimezone(timezone.utc).isoformat()
                                if hasattr(ex.get("startDate"), "astimezone")
                                else str(ex.get("startDate")),
                            }
                            for ex in execs_resp.get("executions", [])
                        ],
                    }
                )

        # 2. API Gateway v2 discovery
        with tracer.start_as_current_span("discover_api_gateways"):
            apis = _traced_call(tracer, "apigatewayv2", "GetApis", apigw.get_apis).get("Items", [])
            for api in apis:
                api_id = api["ApiId"]
                stages = _traced_call(
                    tracer, "apigatewayv2", "GetStages", apigw.get_stages, ApiId=api_id
                ).get("Items", [])
                integrations = _traced_call(
                    tracer, "apigatewayv2", "GetIntegrations", apigw.get_integrations, ApiId=api_id
                ).get("Items", [])

                access_log_groups = []
                for st in stages:
                    als = st.get("AccessLogSettings") or {}
                    lg_name = _extract_log_group_from_arn(als.get("DestinationArn"))
                    if lg_name:
                        access_log_groups.append(lg_name)

                integ_lambdas = []
                for integ in integrations:
                    l_arn = _extract_lambda_from_apigw_uri(integ.get("IntegrationUri"))
                    if l_arn:
                        integ_lambdas.append(l_arn)
                        discovered_lambda_refs.add(l_arn)

                topology["api_gateways"].append(
                    {
                        "api_id": api_id,
                        "name": api.get("Name"),
                        "protocol": api.get("ProtocolType"),
                        "endpoint": api.get("ApiEndpoint"),
                        "access_log_groups": access_log_groups,
                        "integration_lambdas": integ_lambdas,
                    }
                )

        # 3. Lambda discovery
        s3_locs: set[tuple[str, str]] = set()
        vpc_ids: set[str] = set()
        with tracer.start_as_current_span("discover_lambdas"):
            for ref in sorted(discovered_lambda_refs):
                try:
                    fn = _traced_call(tracer, "lambda", "GetFunction", lam.get_function, FunctionName=ref)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        continue
                    raise
                cfg = fn.get("Configuration") or {}
                fn_name = cfg.get("FunctionName") or ref
                env_vars = (cfg.get("Environment") or {}).get("Variables") or {}
                vpc_cfg = cfg.get("VpcConfig") or {}
                vpc_id = vpc_cfg.get("VpcId") or None
                if vpc_id:
                    vpc_ids.add(vpc_id)

                bucket = env_vars.get("OTEL_S3_BUCKET")
                prefix = env_vars.get("OTEL_S3_PREFIX", "")
                if bucket:
                    s3_locs.add((bucket, prefix))

                log_group = (cfg.get("LoggingConfig") or {}).get("LogGroup") or f"/aws/lambda/{fn_name}"
                role_info = _inspect_iam_role(tracer, iam, cfg.get("Role"))

                topology["lambdas"][fn_name] = {
                    "function_name": fn_name,
                    "function_arn": cfg.get("FunctionArn"),
                    "runtime": cfg.get("Runtime"),
                    "tracing_mode": (cfg.get("TracingConfig") or {}).get("Mode"),
                    "log_group": log_group,
                    "vpc_config": {
                        "vpc_id": vpc_id,
                        "subnet_ids": vpc_cfg.get("SubnetIds") or [],
                        "security_group_ids": vpc_cfg.get("SecurityGroupIds") or [],
                    },
                    "env_vars": env_vars,
                    "iam": role_info,
                }

        topology["otel_s3_locations"] = [
            {"bucket": b, "prefix": p} for b, p in sorted(s3_locs)
        ]

        # 4. VPC Flow Logs, VPC Endpoints & Route 53 DNS Query Logs from discovered VPCs
        with tracer.start_as_current_span("discover_network"):
            try:
                r53r = session.client("route53resolver")
            except KeyError:
                r53r = None

            for vpc_id in sorted(vpc_ids):
                fl_resp = _traced_call(
                    tracer,
                    "ec2",
                    "DescribeFlowLogs",
                    ec2.describe_flow_logs,
                    Filters=[{"Name": "resource-id", "Values": [vpc_id]}],
                )
                ep_resp = _traced_call(
                    tracer,
                    "ec2",
                    "DescribeVpcEndpoints",
                    ec2.describe_vpc_endpoints,
                    Filters=[{"Name": "vpc-id", "Values": [vpc_id]}],
                )
                dns_logs: list[dict[str, Any]] = []
                if r53r is not None:
                    try:
                        assocs = _traced_call(
                            tracer,
                            "route53resolver",
                            "ListResolverQueryLogConfigAssociations",
                            r53r.list_resolver_query_log_config_associations,
                            Filters=[{"Name": "ResourceId", "Values": [vpc_id]}],
                        ).get("ResolverQueryLogConfigAssociations", [])
                        for assoc in assocs:
                            cfg_id = assoc.get("ResolverQueryLogConfigId")
                            if not cfg_id:
                                continue
                            qcfg = _traced_call(
                                tracer,
                                "route53resolver",
                                "GetResolverQueryLogConfig",
                                r53r.get_resolver_query_log_config,
                                ResolverQueryLogConfigId=cfg_id,
                            ).get("ResolverQueryLogConfig", {})
                            lg_name = _extract_log_group_from_arn(qcfg.get("DestinationArn"))
                            dns_logs.append(
                                {
                                    "config_id": cfg_id,
                                    "name": qcfg.get("Name"),
                                    "log_group_name": lg_name,
                                    "status": assoc.get("Status"),
                                }
                            )
                    except ClientError:
                        pass

                topology["vpcs"][vpc_id] = {
                    "vpc_id": vpc_id,
                    "flow_logs": [
                        {
                            "flow_log_id": fl.get("FlowLogId"),
                            "log_group_name": fl.get("LogGroupName"),
                            "traffic_type": fl.get("TrafficType"),
                            "status": fl.get("FlowLogStatus"),
                            "max_aggregation_interval": fl.get("MaxAggregationInterval"),
                        }
                        for fl in fl_resp.get("FlowLogs", [])
                    ],
                    "dns_query_logs": dns_logs,
                    "vpc_endpoints": [
                        {
                            "vpc_endpoint_id": ep.get("VpcEndpointId"),
                            "service_name": ep.get("ServiceName"),
                            "type": ep.get("VpcEndpointType"),
                            "state": ep.get("State"),
                        }
                        for ep in ep_resp.get("VpcEndpoints", [])
                    ],
                }

        return topology


def _crawl_network_plane(
    session: boto3.Session,
    tracer,
    topology: dict[str, Any],
    start_dt: datetime,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    logs = session.client("logs")
    cloudtrail = session.client("cloudtrail")
    start_ms = int(start_dt.timestamp() * 1000)

    with tracer.start_as_current_span("crawl_plane_network"):
        # 1. VPC Flow Logs
        seen_vpc_lgs: set[str] = set()
        for vpc_info in topology.get("vpcs", {}).values():
            for fl in vpc_info.get("flow_logs", []):
                lg = fl.get("log_group_name")
                if not lg or lg in seen_vpc_lgs:
                    continue
                seen_vpc_lgs.add(lg)
                for ev in _filter_log_events(tracer, logs, lg, start_ms):
                    rec = parse_vpc_flow_log(ev.get("message", ""), ev.get("timestamp"), lg, ev.get("logStreamName"))
                    if rec:
                        records.append(rec)

        # 1b. Route 53 Resolver DNS Query Logs
        seen_dns_lgs: set[str] = set()
        for vpc_info in topology.get("vpcs", {}).values():
            for dq in vpc_info.get("dns_query_logs", []):
                lg = dq.get("log_group_name")
                if not lg or lg in seen_dns_lgs:
                    continue
                seen_dns_lgs.add(lg)
                for ev in _filter_log_events(tracer, logs, lg, start_ms):
                    rec = parse_route53_dns_query_log(ev.get("message", ""), ev.get("timestamp"), lg, ev.get("logStreamName"))
                    if rec:
                        records.append(rec)

        # 2. API Gateway v2 Access Logs
        for api in topology.get("api_gateways", []):
            api_id = api.get("api_id", "")
            for lg in api.get("access_log_groups", []):
                for ev in _filter_log_events(tracer, logs, lg, start_ms):
                    rec = parse_apigw_access_log(ev.get("message", ""), ev.get("timestamp"), api_id, lg)
                    if rec:
                        records.append(rec)

        # 3. CloudTrail network metadata (states.amazonaws.com & bedrock-runtime.amazonaws.com)
        for source in ("states.amazonaws.com", "bedrock-runtime.amazonaws.com"):
            try:
                next_token: str | None = None
                while True:
                    kw: dict[str, Any] = {
                        "LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": source}],
                        "StartTime": start_dt,
                        "MaxResults": 50,
                    }
                    if next_token:
                        kw["NextToken"] = next_token
                    resp = _traced_call(
                        tracer, "cloudtrail", "LookupEvents", cloudtrail.lookup_events, **kw
                    )
                    for item in resp.get("Events", []):
                        records.append(parse_cloudtrail_event(item))
                    next_token = resp.get("NextToken")
                    if not next_token:
                        break
            except ClientError:
                continue

    return records


def _crawl_cloudwatch_plane(
    session: boto3.Session,
    tracer,
    topology: dict[str, Any],
    start_dt: datetime,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    logs = session.client("logs")
    start_ms = int(start_dt.timestamp() * 1000)

    with tracer.start_as_current_span("crawl_plane_cloudwatch"):
        # 1. Step Functions vended execution logs
        for sm in topology.get("state_machines", []):
            sm_arn = sm.get("arn", "")
            for lg in sm.get("log_groups", []):
                for ev in _filter_log_events(tracer, logs, lg, start_ms):
                    rec = parse_sfn_vended_log(ev.get("message", ""), ev.get("timestamp"), sm_arn)
                    if rec:
                        records.append(rec)

        # 2. Lambda execution & REPORT logs
        for fn_name, fn_info in topology.get("lambdas", {}).items():
            lg = fn_info.get("log_group")
            if not lg:
                continue
            for ev in _filter_log_events(tracer, logs, lg, start_ms):
                rec = parse_lambda_log(ev.get("message", ""), ev.get("timestamp"), fn_name, ev.get("logStreamName"))
                if rec:
                    records.append(rec)

    return records


def _crawl_opentelemetry_plane(
    session: boto3.Session,
    tracer,
    topology: dict[str, Any],
    start_dt: datetime,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    s3 = session.client("s3")
    xray = session.client("xray")

    with tracer.start_as_current_span("crawl_plane_opentelemetry"):
        # 1. OTLP ResourceSpans JSON in S3
        for loc in topology.get("otel_s3_locations", []):
            bucket = loc["bucket"]
            prefix = loc.get("prefix", "")
            cont_token: str | None = None
            keys: list[str] = []
            while True:
                kw: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
                if cont_token:
                    kw["ContinuationToken"] = cont_token
                resp = _traced_call(tracer, "s3", "ListObjectsV2", s3.list_objects_v2, **kw)
                for obj in resp.get("Contents", []):
                    if obj["Key"].endswith(".json"):
                        keys.append(obj["Key"])
                if not resp.get("IsTruncated"):
                    break
                cont_token = resp.get("NextContinuationToken")

            for key in keys:
                obj = _traced_call(tracer, "s3", "GetObject", s3.get_object, Bucket=bucket, Key=key)
                body_text = obj["Body"].read().decode("utf-8")
                payload = json.loads(body_text)
                records.extend(parse_otlp_s3_payload(payload, f"s3://{bucket}/{key}"))

        # 2. AWS X-Ray Trace Summaries + BatchGetTraces -> OTel spans
        end_dt = datetime.now(timezone.utc)
        trace_ids: list[str] = []
        next_token: str | None = None
        while True:
            kw = {"StartTime": start_dt, "EndTime": end_dt}
            if next_token:
                kw["NextToken"] = next_token
            resp = _traced_call(tracer, "xray", "GetTraceSummaries", xray.get_trace_summaries, **kw)
            for summ in resp.get("TraceSummaries", []):
                if summ.get("Id"):
                    trace_ids.append(summ["Id"])
            next_token = resp.get("NextToken")
            if not next_token:
                break

        # BatchGetTraces accepts up to 5 TraceIds per call
        for i in range(0, len(trace_ids), 5):
            batch = trace_ids[i : i + 5]
            resp = _traced_call(
                tracer, "xray", "BatchGetTraces", xray.batch_get_traces, TraceIds=batch
            )
            for tr in resp.get("Traces", []):
                records.extend(parse_xray_trace(tr))

    return records


def run_crawl(
    region: str = DEFAULT_REGION,
    lookback_minutes: int = 120,
    session: boto3.Session | None = None,
    outputs_dir: Path | None = None,
    judge: LLMJudge | None = None,
) -> dict[str, Any]:
    """Execute full read-only discovery, 3-plane crawl, classification, and OTel self-tracing."""
    out_dir = outputs_dir or OUTPUTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    exporter = JsonCollectingExporter()
    provider = TracerProvider(resource=Resource.create({"service.name": "orchestration-crawler"}))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("orchestrator.crawler", "1.0.0")

    boto_sess = session or boto3.Session(region_name=region)
    start_dt = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)

    with tracer.start_as_current_span("crawler.run") as root_span:
        root_span.set_attribute("aws.region", boto_sess.region_name or region)
        root_span.set_attribute("crawler.lookback_minutes", lookback_minutes)

        topology = discover_topology(boto_sess, tracer, lookback_minutes=lookback_minutes)
        unified_records: list[dict[str, Any]] = []
        unified_records.extend(_crawl_network_plane(boto_sess, tracer, topology, start_dt))
        unified_records.extend(_crawl_cloudwatch_plane(boto_sess, tracer, topology, start_dt))
        unified_records.extend(_crawl_opentelemetry_plane(boto_sess, tracer, topology, start_dt))

        with tracer.start_as_current_span("classify_workflows"):
            classification_report = classify_all_workflows(topology, unified_records, judge=judge)

    provider.force_flush()

    (out_dir / TOPOLOGY_PATH.name).write_text(json.dumps(topology, indent=2), encoding="utf-8")
    (out_dir / UNIFIED_LOGS_PATH.name).write_text(json.dumps(unified_records, indent=2), encoding="utf-8")
    (out_dir / CLASSIFICATION_REPORT_PATH.name).write_text(
        json.dumps(classification_report, indent=2), encoding="utf-8"
    )
    (out_dir / CRAWLER_TRACE_PATH.name).write_text(
        json.dumps({"service": "orchestration-crawler", "spans": exporter.spans}, indent=2),
        encoding="utf-8",
    )

    return {
        "topology": topology,
        "unified_logs": unified_records,
        "classification_report": classification_report,
        "crawler_trace_spans": len(exporter.spans),
    }
