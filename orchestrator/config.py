"""Shared configuration constants (naming conventions & defaults, zero hardcoded resource IDs)."""

from pathlib import Path

DEFAULT_REGION = "ap-southeast-2"
BEDROCK_MODEL_ID = "apac.amazon.nova-micro-v1:0"

# Resource naming conventions used by provisioner (crawler discovers dynamically via AWS APIs)
PROJECT_TAG_KEY = "Project"
PROJECT_TAG_VALUE = "aws-orch-observability"

VPC_CIDR = "10.99.0.0/16"
SUBNET_CIDR = "10.99.1.0/24"
VPC_NAME = "orch-vpc"
SUBNET_NAME = "orch-subnet"
ROUTE_TABLE_NAME = "orch-rt"
SG_NAME = "orch-lambda-sg"
VPC_FLOW_LOG_GROUP = "/aws/vpc/orch-flow-logs"
DNS_QUERY_LOG_GROUP = "/aws/route53/orch-dns-query-logs"
DNS_QUERY_LOG_CONFIG_NAME = "orch-dns-query-log-cfg"

LAMBDA_STEP1_NAME = "orch-step1-prepare"
LAMBDA_STEP3_NAME = "orch-step3-finalize"
LAMBDA_TRIGGER_NAME = "orch-api-trigger"

SFN_AI_NAME = "orch-ai-workflow"
SFN_PLAIN_NAME = "orch-plain-health-workflow"
SFN_AI_LOG_GROUP = "/aws/vendedlogs/states/orch-ai-workflow"
SFN_PLAIN_LOG_GROUP = "/aws/vendedlogs/states/orch-plain-health-workflow"

APIGW_NAME = "orch-workflow-api"
APIGW_LOG_GROUP = "/aws/apigateway/orch-workflow-api"

OTEL_S3_PREFIX = "otel-logs/orchestration"

ROLE_LAMBDA_VPC_NAME = "orch-lambda-vpc-role"
ROLE_LAMBDA_BASIC_NAME = "orch-lambda-basic-role"
ROLE_SFN_AI_NAME = "orch-sfn-ai-role"
ROLE_SFN_PLAIN_NAME = "orch-sfn-plain-role"
ROLE_VPC_FLOW_LOGS_NAME = "orch-vpc-flow-logs-role"

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = BASE_DIR / "outputs"
MANIFEST_PATH = OUTPUTS_DIR / "manifest.json"
TOPOLOGY_PATH = OUTPUTS_DIR / "topology.json"
UNIFIED_LOGS_PATH = OUTPUTS_DIR / "unified_logs.json"
CLASSIFICATION_REPORT_PATH = OUTPUTS_DIR / "classification_report.json"
CRAWLER_TRACE_PATH = OUTPUTS_DIR / "crawler_trace.json"
