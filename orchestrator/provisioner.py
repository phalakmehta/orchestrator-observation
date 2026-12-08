"""AWS infrastructure provisioner and teardown for the orchestration observability stack."""

import io
import json
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from orchestrator.config import (
    APIGW_LOG_GROUP,
    APIGW_NAME,
    BEDROCK_MODEL_ID,
    DEFAULT_REGION,
    DNS_QUERY_LOG_CONFIG_NAME,
    DNS_QUERY_LOG_GROUP,
    LAMBDA_STEP1_NAME,
    LAMBDA_STEP3_NAME,
    LAMBDA_TRIGGER_NAME,
    MANIFEST_PATH,
    OTEL_S3_PREFIX,
    OUTPUTS_DIR,
    PROJECT_TAG_KEY,
    PROJECT_TAG_VALUE,
    ROLE_LAMBDA_BASIC_NAME,
    ROLE_LAMBDA_VPC_NAME,
    ROLE_SFN_AI_NAME,
    ROLE_SFN_PLAIN_NAME,
    ROLE_VPC_FLOW_LOGS_NAME,
    ROUTE_TABLE_NAME,
    SFN_AI_LOG_GROUP,
    SFN_AI_NAME,
    SFN_PLAIN_LOG_GROUP,
    SFN_PLAIN_NAME,
    SG_NAME,
    SUBNET_CIDR,
    SUBNET_NAME,
    VPC_CIDR,
    VPC_FLOW_LOG_GROUP,
    VPC_NAME,
)

LAMBDAS_DIR = Path(__file__).resolve().parent / "lambdas"


def _tags_ec2(name: str) -> list[dict[str, str]]:
    return [
        {"Key": "Name", "Value": name},
        {"Key": PROJECT_TAG_KEY, "Value": PROJECT_TAG_VALUE},
    ]


def _zip_lambda(filename: str) -> bytes:
    buf = io.BytesIO()
    src = LAMBDAS_DIR / filename
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(src, arcname=filename)
    return buf.getvalue()


def _ensure_s3_bucket(s3, bucket_name: str, region: str) -> bool:
    """Ensure S3 bucket exists. Returns True if newly created."""
    try:
        s3.head_bucket(Bucket=bucket_name)
        return False
    except ClientError:
        kwargs: dict[str, Any] = {"Bucket": bucket_name}
        if region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
        s3.create_bucket(**kwargs)
        s3.put_bucket_tagging(
            Bucket=bucket_name,
            Tagging={"TagSet": [{"Key": PROJECT_TAG_KEY, "Value": PROJECT_TAG_VALUE}]},
        )
        return True


def _ensure_log_group(logs, log_group_name: str, retention_days: int = 7) -> str:
    """Ensure CloudWatch Log Group exists and return its base ARN (without :*)."""
    try:
        logs.create_log_group(
            logGroupName=log_group_name,
            tags={PROJECT_TAG_KEY: PROJECT_TAG_VALUE},
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    try:
        logs.put_retention_policy(logGroupName=log_group_name, retentionInDays=retention_days)
    except ClientError:
        pass
    resp = logs.describe_log_groups(logGroupNamePrefix=log_group_name)
    for lg in resp.get("logGroups", []):
        if lg["logGroupName"] == log_group_name:
            arn = lg["arn"]
            return arn[:-2] if arn.endswith(":*") else arn
    raise RuntimeError(f"Unable to describe created log group: {log_group_name}")


def _ensure_role(
    iam,
    role_name: str,
    trust_service: str,
    managed_arns: list[str] | None = None,
    inline_policy_name: str | None = None,
    inline_policy_doc: dict[str, Any] | None = None,
) -> tuple[str, bool]:
    """Create or update an IAM role. Returns (role_arn, created_now)."""
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": trust_service},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    created = False
    try:
        resp = iam.get_role(RoleName=role_name)
        role_arn = resp["Role"]["Arn"]
        iam.update_assume_role_policy(
            RoleName=role_name,
            PolicyDocument=json.dumps(trust_policy),
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        resp = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Tags=[{"Key": PROJECT_TAG_KEY, "Value": PROJECT_TAG_VALUE}],
        )
        role_arn = resp["Role"]["Arn"]
        created = True

    for policy_arn in managed_arns or []:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)

    if inline_policy_name and inline_policy_doc:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=inline_policy_name,
            PolicyDocument=json.dumps(inline_policy_doc),
        )
    return role_arn, created


def _ensure_vpc_network(ec2, logs, r53r, flow_role_arn: str, region: str) -> dict[str, Any]:
    """Provision dedicated VPC, subnet, route table, S3 Gateway Endpoint, SG, and VPC Flow Logs."""
    vpcs = ec2.describe_vpcs(
        Filters=[
            {"Name": "tag:Name", "Values": [VPC_NAME]},
            {"Name": f"tag:{PROJECT_TAG_KEY}", "Values": [PROJECT_TAG_VALUE]},
        ]
    ).get("Vpcs", [])
    if vpcs:
        vpc_id = vpcs[0]["VpcId"]
    else:
        vpc_id = ec2.create_vpc(
            CidrBlock=VPC_CIDR,
            TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_ec2(VPC_NAME)}],
        )["Vpc"]["VpcId"]
        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    subnets = ec2.describe_subnets(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "tag:Name", "Values": [SUBNET_NAME]},
        ]
    ).get("Subnets", [])
    if subnets:
        subnet_id = subnets[0]["SubnetId"]
    else:
        azs = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        az = azs[0]["ZoneName"]
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=SUBNET_CIDR,
            AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_ec2(SUBNET_NAME)}],
        )["Subnet"]["SubnetId"]

    rts = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "tag:Name", "Values": [ROUTE_TABLE_NAME]},
        ]
    ).get("RouteTables", [])
    if rts:
        rt_id = rts[0]["RouteTableId"]
    else:
        rt_id = ec2.create_route_table(
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "route-table", "Tags": _tags_ec2(ROUTE_TABLE_NAME)}],
        )["RouteTable"]["RouteTableId"]
        ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)

    s3_service = f"com.amazonaws.{region}.s3"
    endpoints = ec2.describe_vpc_endpoints(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "service-name", "Values": [s3_service]},
        ]
    ).get("VpcEndpoints", [])
    active_eps = [ep for ep in endpoints if ep.get("State") not in ("deleted", "deleting")]
    if active_eps:
        vpce_id = active_eps[0]["VpcEndpointId"]
    else:
        vpce_id = ec2.create_vpc_endpoint(
            VpcEndpointType="Gateway",
            VpcId=vpc_id,
            ServiceName=s3_service,
            RouteTableIds=[rt_id],
            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _tags_ec2("orch-s3-endpoint")}],
        )["VpcEndpoint"]["VpcEndpointId"]

    sgs = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [SG_NAME]},
        ]
    ).get("SecurityGroups", [])
    if sgs:
        sg_id = sgs[0]["GroupId"]
    else:
        sg_id = ec2.create_security_group(
            GroupName=SG_NAME,
            Description="Security group for orch-step1-prepare VPC Lambda",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_ec2(SG_NAME)}],
        )["GroupId"]

    flow_log_group_arn = _ensure_log_group(logs, VPC_FLOW_LOG_GROUP)
    existing_fls = ec2.describe_flow_logs(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
    ).get("FlowLogs", [])
    if existing_fls:
        flow_log_id = existing_fls[0]["FlowLogId"]
    else:
        fl_resp = ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="cloud-watch-logs",
            LogGroupName=VPC_FLOW_LOG_GROUP,
            DeliverLogsPermissionArn=flow_role_arn,
            MaxAggregationInterval=60,
            TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _tags_ec2("orch-vpc-flow-log")}],
        )
        if fl_resp.get("Unsuccessful"):
            raise RuntimeError(f"Failed creating VPC Flow Logs: {fl_resp['Unsuccessful']}")
        flow_log_id = fl_resp["FlowLogIds"][0]

    # Route 53 Resolver DNS Query Logging on the VPC
    dns_lg_arn = _ensure_log_group(logs, DNS_QUERY_LOG_GROUP)
    qconfigs = r53r.list_resolver_query_log_configs(
        Filters=[{"Name": "Name", "Values": [DNS_QUERY_LOG_CONFIG_NAME]}]
    ).get("ResolverQueryLogConfigs", [])
    if qconfigs:
        dns_qlog_id = qconfigs[0]["Id"]
    else:
        dns_qlog_id = r53r.create_resolver_query_log_config(
            Name=DNS_QUERY_LOG_CONFIG_NAME,
            DestinationArn=dns_lg_arn,
            CreatorRequestId=f"orch-{vpc_id}-{int(time.time())}",
            Tags=[{"Key": PROJECT_TAG_KEY, "Value": PROJECT_TAG_VALUE}],
        )["ResolverQueryLogConfig"]["Id"]

    qassocs = r53r.list_resolver_query_log_config_associations(
        Filters=[
            {"Name": "ResourceId", "Values": [vpc_id]},
            {"Name": "ResolverQueryLogConfigId", "Values": [dns_qlog_id]},
        ]
    ).get("ResolverQueryLogConfigAssociations", [])
    if not any(a.get("Status") in ("ACTIVE", "CREATING") for a in qassocs):
        r53r.associate_resolver_query_log_config(
            ResolverQueryLogConfigId=dns_qlog_id,
            ResourceId=vpc_id,
        )

    return {
        "vpc_id": vpc_id,
        "subnet_id": subnet_id,
        "route_table_id": rt_id,
        "vpc_endpoint_id": vpce_id,
        "security_group_id": sg_id,
        "flow_log_id": flow_log_id,
        "flow_log_group": VPC_FLOW_LOG_GROUP,
        "flow_log_group_arn": flow_log_group_arn,
        "dns_query_log_config_id": dns_qlog_id,
        "dns_query_log_group": DNS_QUERY_LOG_GROUP,
    }


def _wait_lambda_active(lam, function_name: str, timeout_s: int = 180) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        cfg = lam.get_function_configuration(FunctionName=function_name)
        state = cfg.get("State", "Active")
        update_status = cfg.get("LastUpdateStatus", "Successful")
        if state == "Active" and update_status == "Successful":
            return cfg
        if state == "Failed" or update_status == "Failed":
            raise RuntimeError(f"Lambda {function_name} failed: {cfg.get('StateReason')} / {cfg.get('LastUpdateStatusReason')}")
        time.sleep(3)
    raise TimeoutError(f"Timed out waiting for Lambda {function_name} to become Active")


def _ensure_lambda(
    lam,
    logs,
    function_name: str,
    filename: str,
    role_arn: str,
    env_vars: dict[str, str],
    vpc_config: dict[str, Any] | None = None,
) -> str:
    """Create or update a Lambda function with Active X-Ray tracing."""
    handler = f"{filename[:-3]}.lambda_handler"
    zip_bytes = _zip_lambda(filename)
    _ensure_log_group(logs, f"/aws/lambda/{function_name}")

    try:
        lam.get_function(FunctionName=function_name)
        exists = True
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        exists = False

    if not exists:
        kwargs: dict[str, Any] = {
            "FunctionName": function_name,
            "Runtime": "python3.12",
            "Role": role_arn,
            "Handler": handler,
            "Code": {"ZipFile": zip_bytes},
            "Timeout": 30,
            "MemorySize": 256,
            "Environment": {"Variables": env_vars},
            "TracingConfig": {"Mode": "Active"},
            "Tags": {PROJECT_TAG_KEY: PROJECT_TAG_VALUE},
        }
        if vpc_config:
            kwargs["VpcConfig"] = vpc_config
        # Retry briefly if IAM role is still propagating
        for attempt in range(5):
            try:
                lam.create_function(**kwargs)
                break
            except ClientError as exc:
                msg = str(exc)
                if "cannot be assumed by Lambda" in msg and attempt < 4:
                    time.sleep(4)
                    continue
                raise
    else:
        lam.update_function_code(FunctionName=function_name, ZipFile=zip_bytes)
        _wait_lambda_active(lam, function_name)
        upd_kwargs: dict[str, Any] = {
            "FunctionName": function_name,
            "Role": role_arn,
            "Handler": handler,
            "Timeout": 30,
            "MemorySize": 256,
            "Environment": {"Variables": env_vars},
            "TracingConfig": {"Mode": "Active"},
        }
        if vpc_config:
            upd_kwargs["VpcConfig"] = vpc_config
        lam.update_function_configuration(**upd_kwargs)

    cfg = _wait_lambda_active(lam, function_name)
    return cfg["FunctionArn"]


def _build_ai_asl(step1_arn: str, step3_arn: str) -> dict[str, Any]:
    return {
        "Comment": "Deterministic AI orchestration workflow: PreparePrompt (VPC) -> Bedrock Converse -> Choice -> FinalizeTrace",
        "StartAt": "PreparePrompt",
        "States": {
            "PreparePrompt": {
                "Type": "Task",
                "Resource": step1_arn,
                "ResultPath": "$.prepared",
                "Next": "InvokeBedrock",
            },
            "InvokeBedrock": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:bedrockruntime:converse",
                "Parameters": {
                    "ModelId": BEDROCK_MODEL_ID,
                    "Messages": [
                        {
                            "Role": "user",
                            "Content": [
                                {
                                    "Text.$": "$.prepared.prepared_prompt",
                                }
                            ],
                        }
                    ],
                    "InferenceConfig": {
                        "MaxTokens": 128,
                        "Temperature": 0.2,
                    },
                },
                "ResultPath": "$.llm_result",
                "Next": "EvaluateOutcome",
            },
            "EvaluateOutcome": {
                "Type": "Choice",
                "Choices": [
                    {
                        "Variable": "$.llm_result.StopReason",
                        "StringEquals": "end_turn",
                        "Next": "FinalizeTrace",
                    }
                ],
                "Default": "FinalizeTrace",
            },
            "FinalizeTrace": {
                "Type": "Task",
                "Resource": step3_arn,
                "End": True,
            },
        },
    }


def _build_plain_asl() -> dict[str, Any]:
    return {
        "Comment": "Minimal non-AI control workflow for AI vs Non-AI contrast",
        "StartAt": "HealthCheck",
        "States": {
            "HealthCheck": {
                "Type": "Pass",
                "Result": {"status": "healthy", "service": SFN_PLAIN_NAME},
                "Next": "Healthy",
            },
            "Healthy": {
                "Type": "Succeed",
            },
        },
    }


def _ensure_state_machine(
    sfn,
    logs,
    name: str,
    definition: dict[str, Any],
    role_arn: str,
    log_group_name: str,
) -> str:
    lg_arn = _ensure_log_group(logs, log_group_name)
    logging_cfg = {
        "level": "ALL",
        "includeExecutionData": True,
        "destinations": [{"cloudWatchLogsLogGroup": {"logGroupArn": f"{lg_arn}:*"}}],
    }
    tracing_cfg = {"enabled": True}

    existing_arn = None
    paginator = sfn.get_paginator("list_state_machines")
    for page in paginator.paginate():
        for sm in page.get("stateMachines", []):
            if sm["name"] == name:
                existing_arn = sm["stateMachineArn"]
                break

    if existing_arn:
        sfn.update_state_machine(
            stateMachineArn=existing_arn,
            definition=json.dumps(definition),
            roleArn=role_arn,
            loggingConfiguration=logging_cfg,
            tracingConfiguration=tracing_cfg,
        )
        return existing_arn

    for attempt in range(6):
        try:
            resp = sfn.create_state_machine(
                name=name,
                definition=json.dumps(definition),
                roleArn=role_arn,
                type="STANDARD",
                loggingConfiguration=logging_cfg,
                tracingConfiguration=tracing_cfg,
                tags=[{"key": PROJECT_TAG_KEY, "value": PROJECT_TAG_VALUE}],
            )
            return resp["stateMachineArn"]
        except ClientError as exc:
            msg = str(exc)
            if ("cannot be assumed" in msg or "AccessDeniedException" in msg) and attempt < 5:
                time.sleep(4)
                continue
            raise
    raise RuntimeError(f"Failed creating state machine {name}")


def _ensure_apigw_v2(
    apigw,
    lam,
    logs,
    region: str,
    account_id: str,
    trigger_lambda_arn: str,
) -> dict[str, str]:
    """Create or reuse HTTP API Gateway v2 with POST /run and structured $default access logs."""
    lg_arn = _ensure_log_group(logs, APIGW_LOG_GROUP)

    apis = apigw.get_apis().get("Items", [])
    existing = next((a for a in apis if a.get("Name") == APIGW_NAME), None)
    if existing:
        api_id = existing["ApiId"]
        api_endpoint = existing["ApiEndpoint"]
    else:
        api = apigw.create_api(
            Name=APIGW_NAME,
            ProtocolType="HTTP",
            Tags={PROJECT_TAG_KEY: PROJECT_TAG_VALUE},
        )
        api_id = api["ApiId"]
        api_endpoint = api["ApiEndpoint"]

    integrations = apigw.get_integrations(ApiId=api_id).get("Items", [])
    integ = next((i for i in integrations if i.get("IntegrationUri") == trigger_lambda_arn), None)
    if integ:
        integration_id = integ["IntegrationId"]
    else:
        integration_id = apigw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationUri=trigger_lambda_arn,
            IntegrationMethod="POST",
            PayloadFormatVersion="2.0",
        )["IntegrationId"]

    routes = apigw.get_routes(ApiId=api_id).get("Items", [])
    if not any(r.get("RouteKey") == "POST /run" for r in routes):
        apigw.create_route(
            ApiId=api_id,
            RouteKey="POST /run",
            Target=f"integrations/{integration_id}",
        )

    try:
        lam.add_permission(
            FunctionName=LAMBDA_TRIGGER_NAME,
            StatementId=f"apigw-{api_id}-run",
            Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{region}:{account_id}:{api_id}/*/*/run",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise

    access_log_format = json.dumps(
        {
            "requestId": "$context.requestId",
            "sourceIp": "$context.identity.sourceIp",
            "requestTime": "$context.requestTime",
            "httpMethod": "$context.httpMethod",
            "routeKey": "$context.routeKey",
            "status": "$context.status",
            "protocol": "$context.protocol",
            "responseLatency": "$context.responseLatency",
            "userAgent": "$context.identity.userAgent",
            "integrationStatus": "$context.integrationStatus",
        }
    )
    access_log_settings = {
        "DestinationArn": lg_arn,
        "Format": access_log_format,
    }

    stages = apigw.get_stages(ApiId=api_id).get("Items", [])
    if any(s.get("StageName") == "$default" for s in stages):
        apigw.update_stage(
            ApiId=api_id,
            StageName="$default",
            AutoDeploy=True,
            AccessLogSettings=access_log_settings,
        )
    else:
        apigw.create_stage(
            ApiId=api_id,
            StageName="$default",
            AutoDeploy=True,
            AccessLogSettings=access_log_settings,
        )

    return {
        "api_id": api_id,
        "api_endpoint": api_endpoint,
        "log_group": APIGW_LOG_GROUP,
    }


def _post_with_retry(url: str, payload: dict[str, Any], timeout_s: int = 35) -> dict[str, Any]:
    """POST JSON to API Gateway v2 retrying 404/502/503 during edge propagation."""
    data = json.dumps(payload).encode("utf-8")
    deadline = time.time() + timeout_s
    last_err: Exception | None = None
    while time.time() < deadline:
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 502, 503):
                last_err = exc
                time.sleep(3)
                continue
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} from {url}: {body}") from exc
        except urllib.error.URLError as exc:
            last_err = exc
            time.sleep(3)
            continue
    raise RuntimeError(f"API Gateway route did not stabilize within {timeout_s}s: {last_err}")


def _poll_execution(sfn, execution_arn: str, timeout_s: int = 120) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        desc = sfn.describe_execution(executionArn=execution_arn)
        status = desc["status"]
        if status == "SUCCEEDED":
            return desc
        if status in ("FAILED", "TIMED_OUT", "ABORTED"):
            raise RuntimeError(
                f"Execution {execution_arn} ended with {status}: {desc.get('error')} - {desc.get('cause')}"
            )
        time.sleep(2)
    raise TimeoutError(f"Timed out polling execution {execution_arn}")


def setup(region: str = DEFAULT_REGION, wait_logs: int = 90) -> dict[str, Any]:
    """Provision the complete AWS stack, invoke workflows, wait for telemetry, and write manifest.json."""
    session = boto3.Session(region_name=region)
    sts = session.client("sts")
    account_id = sts.get_caller_identity()["Account"]

    iam = session.client("iam")
    ec2 = session.client("ec2")
    r53r = session.client("route53resolver")
    s3 = session.client("s3")
    logs = session.client("logs")
    lam = session.client("lambda")
    sfn = session.client("stepfunctions")
    apigw = session.client("apigatewayv2")

    bucket_name = f"orch-otel-{account_id}-{region}"
    created_bucket = _ensure_s3_bucket(s3, bucket_name, region)

    # IAM Roles
    flow_role_arn, c1 = _ensure_role(
        iam,
        ROLE_VPC_FLOW_LOGS_NAME,
        "vpc-flow-logs.amazonaws.com",
        inline_policy_name="orch-flow-logs-cw",
        inline_policy_doc={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "logs:CreateLogGroup",
                        "logs:CreateLogStream",
                        "logs:PutLogEvents",
                        "logs:DescribeLogGroups",
                        "logs:DescribeLogStreams",
                    ],
                    "Resource": "*",
                }
            ],
        },
    )
    s3_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
            }
        ],
    }
    lam_vpc_role_arn, c2 = _ensure_role(
        iam,
        ROLE_LAMBDA_VPC_NAME,
        "lambda.amazonaws.com",
        managed_arns=[
            "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
            "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess",
        ],
        inline_policy_name="orch-s3-otel-write",
        inline_policy_doc=s3_policy,
    )
    lam_basic_role_arn, c3 = _ensure_role(
        iam,
        ROLE_LAMBDA_BASIC_NAME,
        "lambda.amazonaws.com",
        managed_arns=[
            "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess",
        ],
        inline_policy_name="orch-s3-and-sfn",
        inline_policy_doc={
            "Version": "2012-10-17",
            "Statement": s3_policy["Statement"]
            + [
                {
                    "Effect": "Allow",
                    "Action": ["states:StartExecution"],
                    "Resource": f"arn:aws:states:{region}:{account_id}:stateMachine:orch-*",
                }
            ],
        },
    )
    sfn_ai_role_arn, c4 = _ensure_role(
        iam,
        ROLE_SFN_AI_NAME,
        "states.amazonaws.com",
        inline_policy_name="orch-sfn-ai-policy",
        inline_policy_doc={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["lambda:InvokeFunction"],
                    "Resource": [
                        f"arn:aws:lambda:{region}:{account_id}:function:{LAMBDA_STEP1_NAME}*",
                        f"arn:aws:lambda:{region}:{account_id}:function:{LAMBDA_STEP3_NAME}*",
                    ],
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "bedrock:InvokeModel",
                        "bedrock:InvokeModelWithResponseStream",
                        "bedrock:GetFoundationModel",
                        "bedrock:GetInferenceProfile",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "logs:CreateLogDelivery",
                        "logs:GetLogDelivery",
                        "logs:UpdateLogDelivery",
                        "logs:DeleteLogDelivery",
                        "logs:ListLogDeliveries",
                        "logs:PutResourcePolicy",
                        "logs:DescribeResourcePolicies",
                        "logs:DescribeLogGroups",
                        "logs:PutLogEvents",
                    ],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Action": [
                        "xray:PutTraceSegments",
                        "xray:PutTelemetryRecords",
                        "xray:GetSamplingRules",
                        "xray:GetSamplingTargets",
                    ],
                    "Resource": "*",
                },
            ],
        },
    )
    sfn_plain_role_arn, c5 = _ensure_role(
        iam,
        ROLE_SFN_PLAIN_NAME,
        "states.amazonaws.com",
        inline_policy_name="orch-sfn-plain-policy",
        inline_policy_doc={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "logs:CreateLogDelivery",
                        "logs:GetLogDelivery",
                        "logs:UpdateLogDelivery",
                        "logs:DeleteLogDelivery",
                        "logs:ListLogDeliveries",
                        "logs:PutResourcePolicy",
                        "logs:DescribeResourcePolicies",
                        "logs:DescribeLogGroups",
                        "logs:PutLogEvents",
                        "xray:PutTraceSegments",
                        "xray:PutTelemetryRecords",
                        "xray:GetSamplingRules",
                        "xray:GetSamplingTargets",
                    ],
                    "Resource": "*",
                }
            ],
        },
    )
    if any([c1, c2, c3, c4, c5]):
        time.sleep(10)

    # Network Layer
    net_info = _ensure_vpc_network(ec2, logs, r53r, flow_role_arn, region)

    # Lambdas
    step1_arn = _ensure_lambda(
        lam,
        logs,
        LAMBDA_STEP1_NAME,
        "step1_prepare.py",
        lam_vpc_role_arn,
        env_vars={"OTEL_S3_BUCKET": bucket_name, "OTEL_S3_PREFIX": OTEL_S3_PREFIX},
        vpc_config={
            "SubnetIds": [net_info["subnet_id"]],
            "SecurityGroupIds": [net_info["security_group_id"]],
        },
    )
    step3_arn = _ensure_lambda(
        lam,
        logs,
        LAMBDA_STEP3_NAME,
        "step3_finalize.py",
        lam_basic_role_arn,
        env_vars={
            "OTEL_S3_BUCKET": bucket_name,
            "OTEL_S3_PREFIX": OTEL_S3_PREFIX,
            "BEDROCK_MODEL_ID": BEDROCK_MODEL_ID,
        },
    )

    # Step Functions
    ai_sfn_arn = _ensure_state_machine(
        sfn,
        logs,
        SFN_AI_NAME,
        _build_ai_asl(step1_arn, step3_arn),
        sfn_ai_role_arn,
        SFN_AI_LOG_GROUP,
    )
    plain_sfn_arn = _ensure_state_machine(
        sfn,
        logs,
        SFN_PLAIN_NAME,
        _build_plain_asl(),
        sfn_plain_role_arn,
        SFN_PLAIN_LOG_GROUP,
    )

    # API Trigger Lambda + API Gateway v2
    trigger_arn = _ensure_lambda(
        lam,
        logs,
        LAMBDA_TRIGGER_NAME,
        "api_trigger.py",
        lam_basic_role_arn,
        env_vars={"STATE_MACHINE_ARN": ai_sfn_arn},
    )
    apigw_info = _ensure_apigw_v2(apigw, lam, logs, region, account_id, trigger_arn)

    # Invoke 2 AI workflow runs via HTTP API Gateway + 1 Plain workflow run
    run_url = f"{apigw_info['api_endpoint']}/run"
    prompts = [
        "Explain in one concise sentence how VPC Flow Logs, CloudWatch Logs, and OpenTelemetry complement each other.",
        "Give a one-sentence summary of the difference between a fixed AI pipeline and an autonomous AI agent.",
    ]
    ai_executions = []
    for p in prompts:
        trig = _post_with_retry(run_url, {"prompt": p}, timeout_s=40)
        desc = _poll_execution(sfn, trig["execution_arn"])
        ai_executions.append(
            {
                "exec_id": trig["exec_id"],
                "execution_arn": trig["execution_arn"],
                "status": desc["status"],
                "output": json.loads(desc.get("output") or "{}"),
            }
        )

    plain_resp = sfn.start_execution(
        stateMachineArn=plain_sfn_arn,
        input=json.dumps({"check": "health"}),
    )
    plain_desc = _poll_execution(sfn, plain_resp["executionArn"])

    if wait_logs > 0:
        time.sleep(wait_logs)

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "region": region,
        "account_id": account_id,
        "s3": {
            "bucket": bucket_name,
            "prefix": OTEL_S3_PREFIX,
            "created_bucket": created_bucket,
        },
        "network": net_info,
        "lambdas": {
            LAMBDA_STEP1_NAME: step1_arn,
            LAMBDA_STEP3_NAME: step3_arn,
            LAMBDA_TRIGGER_NAME: trigger_arn,
        },
        "state_machines": {
            SFN_AI_NAME: ai_sfn_arn,
            SFN_PLAIN_NAME: plain_sfn_arn,
        },
        "apigateway": apigw_info,
        "roles": [
            ROLE_VPC_FLOW_LOGS_NAME,
            ROLE_LAMBDA_VPC_NAME,
            ROLE_LAMBDA_BASIC_NAME,
            ROLE_SFN_AI_NAME,
            ROLE_SFN_PLAIN_NAME,
        ],
        "log_groups": [
            VPC_FLOW_LOG_GROUP,
            DNS_QUERY_LOG_GROUP,
            SFN_AI_LOG_GROUP,
            SFN_PLAIN_LOG_GROUP,
            APIGW_LOG_GROUP,
            f"/aws/lambda/{LAMBDA_STEP1_NAME}",
            f"/aws/lambda/{LAMBDA_STEP3_NAME}",
            f"/aws/lambda/{LAMBDA_TRIGGER_NAME}",
        ],
        "executions": {
            "ai_workflow": ai_executions,
            "plain_workflow": {
                "execution_arn": plain_resp["executionArn"],
                "status": plain_desc["status"],
            },
        },
    }
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def _delete_role(iam, role_name: str) -> None:
    try:
        attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
        for pol in attached:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=pol["PolicyArn"])
        inline = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        for pname in inline:
            iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _wait_vpc_enis_detached(ec2, vpc_id: str, timeout_s: int = 180) -> None:
    """Wait for Lambda Hyperplane ENIs in the VPC to detach and disappear."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        ).get("NetworkInterfaces", [])
        if not enis:
            return
        for eni in enis:
            if eni.get("Status") == "available" and not eni.get("RequesterManaged"):
                try:
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
                except ClientError:
                    pass
        time.sleep(5)
    raise TimeoutError(f"VPC {vpc_id} still has ENIs after {timeout_s}s")


def teardown(region: str = DEFAULT_REGION) -> dict[str, Any]:
    """Delete all provisioned AWS resources cleanly so ongoing cost is $0."""
    session = boto3.Session(region_name=region)
    sts = session.client("sts")
    account_id = sts.get_caller_identity()["Account"]

    iam = session.client("iam")
    ec2 = session.client("ec2")
    r53r = session.client("route53resolver")
    s3 = session.client("s3")
    logs = session.client("logs")
    lam = session.client("lambda")
    sfn = session.client("stepfunctions")
    apigw = session.client("apigatewayv2")

    manifest: dict[str, Any] = {}
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    deleted: dict[str, list[str]] = {
        "apigateway": [],
        "state_machines": [],
        "lambdas": [],
        "dns_query_logs": [],
        "flow_logs": [],
        "vpc_endpoints": [],
        "security_groups": [],
        "route_tables": [],
        "subnets": [],
        "vpcs": [],
        "log_groups": [],
        "roles": [],
        "s3_objects": [],
        "s3_buckets": [],
    }

    # 1. API Gateway v2
    api_ids = set()
    if manifest.get("apigateway", {}).get("api_id"):
        api_ids.add(manifest["apigateway"]["api_id"])
    for item in apigw.get_apis().get("Items", []):
        if item.get("Name") == APIGW_NAME:
            api_ids.add(item["ApiId"])
    for api_id in api_ids:
        try:
            apigw.delete_api(ApiId=api_id)
            deleted["apigateway"].append(api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    # 2. Step Functions
    sfn_arns = set(manifest.get("state_machines", {}).values())
    for page in sfn.get_paginator("list_state_machines").paginate():
        for sm in page.get("stateMachines", []):
            if sm["name"] in (SFN_AI_NAME, SFN_PLAIN_NAME):
                sfn_arns.add(sm["stateMachineArn"])
    for arn in sfn_arns:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
            deleted["state_machines"].append(arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise

    # 3. Lambdas (must be deleted BEFORE VPC ENIs can detach)
    for fn_name in (LAMBDA_STEP1_NAME, LAMBDA_STEP3_NAME, LAMBDA_TRIGGER_NAME):
        try:
            lam.delete_function(FunctionName=fn_name)
            deleted["lambdas"].append(fn_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    # 4. VPC & Network Resources
    vpc_ids = set()
    if manifest.get("network", {}).get("vpc_id"):
        vpc_ids.add(manifest["network"]["vpc_id"])
    for v in ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [VPC_NAME]}]).get("Vpcs", []):
        vpc_ids.add(v["VpcId"])

    for vpc_id in vpc_ids:
        _wait_vpc_enis_detached(ec2, vpc_id)

        # Disassociate Route 53 Resolver Query Log Configs before deleting VPC
        qassocs = r53r.list_resolver_query_log_config_associations(
            Filters=[{"Name": "ResourceId", "Values": [vpc_id]}]
        ).get("ResolverQueryLogConfigAssociations", [])
        for assoc in qassocs:
            if assoc.get("Status") not in ("DELETING",):
                try:
                    r53r.disassociate_resolver_query_log_config(
                        ResolverQueryLogConfigId=assoc["ResolverQueryLogConfigId"],
                        ResourceId=vpc_id,
                    )
                except ClientError:
                    pass
        if qassocs:
            deadline = time.time() + 60
            while time.time() < deadline:
                rem_a = r53r.list_resolver_query_log_config_associations(
                    Filters=[{"Name": "ResourceId", "Values": [vpc_id]}]
                ).get("ResolverQueryLogConfigAssociations", [])
                if not rem_a:
                    break
                time.sleep(3)

        fls = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc_id]}]).get("FlowLogs", [])
        fl_ids = [f["FlowLogId"] for f in fls]
        if fl_ids:
            ec2.delete_flow_logs(FlowLogIds=fl_ids)
            deleted["flow_logs"].extend(fl_ids)

        eps = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("VpcEndpoints", [])
        ep_ids = [e["VpcEndpointId"] for e in eps if e.get("State") not in ("deleted", "deleting")]
        if ep_ids:
            ec2.delete_vpc_endpoints(VpcEndpointIds=ep_ids)
            deleted["vpc_endpoints"].extend(ep_ids)
            deadline = time.time() + 60
            while time.time() < deadline:
                rem = ec2.describe_vpc_endpoints(VpcEndpointIds=ep_ids).get("VpcEndpoints", [])
                if all(r.get("State") == "deleted" for r in rem):
                    break
                time.sleep(3)

        for sg in ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("SecurityGroups", []):
            if sg.get("GroupName") != "default":
                ec2.delete_security_group(GroupId=sg["GroupId"])
                deleted["security_groups"].append(sg["GroupId"])

        for rt in ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("RouteTables", []):
            is_main = any(a.get("Main") for a in rt.get("Associations", []))
            if is_main:
                continue
            for assoc in rt.get("Associations", []):
                if assoc.get("RouteTableAssociationId"):
                    ec2.disassociate_route_table(AssociationId=assoc["RouteTableAssociationId"])
            ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            deleted["route_tables"].append(rt["RouteTableId"])

        for sub in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("Subnets", []):
            ec2.delete_subnet(SubnetId=sub["SubnetId"])
            deleted["subnets"].append(sub["SubnetId"])

        ec2.delete_vpc(VpcId=vpc_id)
        deleted["vpcs"].append(vpc_id)

    # Delete Route 53 Resolver Query Log Configs
    qconfigs = r53r.list_resolver_query_log_configs(
        Filters=[{"Name": "Name", "Values": [DNS_QUERY_LOG_CONFIG_NAME]}]
    ).get("ResolverQueryLogConfigs", [])
    for qc in qconfigs:
        try:
            r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=qc["Id"])
            deleted["dns_query_logs"].append(qc["Id"])
        except ClientError:
            pass

    # 5. CloudWatch Log Groups
    lg_names = set(
        manifest.get("log_groups")
        or [
            VPC_FLOW_LOG_GROUP,
            DNS_QUERY_LOG_GROUP,
            SFN_AI_LOG_GROUP,
            SFN_PLAIN_LOG_GROUP,
            APIGW_LOG_GROUP,
            f"/aws/lambda/{LAMBDA_STEP1_NAME}",
            f"/aws/lambda/{LAMBDA_STEP3_NAME}",
            f"/aws/lambda/{LAMBDA_TRIGGER_NAME}",
        ]
    )
    for lg in lg_names:
        try:
            logs.delete_log_group(logGroupName=lg)
            deleted["log_groups"].append(lg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    # 6. IAM Roles
    for rname in [
        ROLE_VPC_FLOW_LOGS_NAME,
        ROLE_LAMBDA_VPC_NAME,
        ROLE_LAMBDA_BASIC_NAME,
        ROLE_SFN_AI_NAME,
        ROLE_SFN_PLAIN_NAME,
    ]:
        _delete_role(iam, rname)
        deleted["roles"].append(rname)

    # 7. S3 prefix objects & bucket
    bucket_name = manifest.get("s3", {}).get("bucket") or f"orch-otel-{account_id}-{region}"
    prefix = manifest.get("s3", {}).get("prefix") or OTEL_S3_PREFIX
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name, Prefix=prefix):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket_name, Delete={"Objects": objs})
                deleted["s3_objects"].extend(o["Key"] for o in objs)
        remaining = s3.list_objects_v2(Bucket=bucket_name, MaxKeys=1).get("KeyCount", 0)
        if remaining == 0:
            s3.delete_bucket(Bucket=bucket_name)
            deleted["s3_buckets"].append(bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise

    if MANIFEST_PATH.exists():
        MANIFEST_PATH.unlink()

    return deleted
