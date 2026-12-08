# Project Context — AWS Orchestration Observability & AI Discovery

## Domain Vocabulary
- **Orchestration Component**: AWS Step Functions (`STANDARD` state machines) coordinating Lambda functions and native AWS SDK integrations (Amazon Bedrock).
- **Telemetry Planes (3)**:
  1. `network`: VPC Flow Logs (ENI-level L3/L4 traffic over S3 Gateway Endpoint), API Gateway v2 HTTP Access Logs, and CloudTrail network metadata (`sourceIPAddress`, `tlsDetails`, `vpcEndpointId`).
  2. `cloudwatch`: Step Functions vended execution/state-transition logs (`/aws/vendedlogs/states/*`) and Lambda execution/REPORT logs (`/aws/lambda/*`).
  3. `opentelemetry`: OTLP `ResourceSpans` JSON persisted to S3 (`gen_ai.*` semantic conventions) and AWS X-Ray trace segments/subsegments normalized into OTel span records, plus the crawler's own OTel self-trace.
- **Unified Log Schema**: Normalized JSON record format shared across all 3 planes (`plane`, `source`, `resource_id`, `resource_type`, `timestamp`, `operation`, `status`, `duration_ms`, `trace_id`, `span_id`, `parent_span_id`, `correlation_keys`, `network`, `ai_telemetry`, `detail`).
- **AI & Agent Detection Engine**: Explainable classifier combining static topology/IAM/env inspection and live telemetry (`gen_ai.*`, X-Ray, CloudTrail) to produce:
  - `ai_present` (`bool`)
  - `is_agent` (`bool`)
  - `classification`: `"ai-agent"` | `"ai-workflow-non-agent"` | `"non-ai-workflow"`
  - `ai_evidence`, `agent_evidence`, `decision_reason`.
