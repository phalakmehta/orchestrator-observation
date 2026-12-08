# AWS Orchestration Observability & AI Discovery

Standalone AWS observability and AI/Agent discovery pipeline in `ap-southeast-2`. Provisions an AWS Step Functions AI workflow (`orch-ai-workflow`) alongside a non-AI control workflow (`orch-plain-health-workflow`), dynamically discovers the topology with zero hardcoded resource IDs, normalizes **3 telemetry planes** into one unified JSON schema, and classifies each workflow as `ai-agent`, `ai-workflow-non-agent`, or `non-ai-workflow`.

## Live Orchestration Graph (`orch-ai-workflow`)

![AWS Step Functions Graph View — orch-ai-workflow](docs/images/step-functions-graph.png)

1. **`PreparePrompt`** (`orch-step1-prepare`, VPC-attached Lambda) — validates/normalizes prompt and writes an OTLP `ResourceSpans` JSON span to S3 via a free S3 Gateway VPC Endpoint (`vpce-0074db0e8aad6fb4b`).
2. **`InvokeBedrock`** (`bedrockruntime:converse`) — invokes `apac.amazon.nova-micro-v1:0` directly from Step Functions.
3. **`EvaluateOutcome`** (`Choice` state) — routes `$.llm_result.StopReason == "end_turn"` to finalization.
4. **`FinalizeTrace`** (`orch-step3-finalize`) — records Bedrock tokens/latency and writes a linked child OTLP span (`parentSpanId = prepare_span_id`) to S3.

## Telemetry Planes Normalized (`outputs/unified_logs.json`)

- **Network (`network`)**: VPC Flow Logs (`/aws/vpc/orch-flow-logs`), API Gateway v2 HTTP Access Logs (`/aws/apigateway/orch-workflow-api`), and CloudTrail network metadata.
- **CloudWatch (`cloudwatch`)**: Step Functions vended execution logs (`/aws/vendedlogs/states/*`) and Lambda execution/`REPORT` logs (`/aws/lambda/*`).
- **OpenTelemetry (`opentelemetry`)**: OTLP `ResourceSpans` JSON in S3 (`gen_ai.*` semantic conventions) and AWS X-Ray segments/subsegments normalized to OTel spans, plus the crawler's own self-trace (`outputs/crawler_trace.json`).

## Quickstart

```powershell
# Run offline unit & mocked E2E tests
python -m pytest -v

# Provision AWS stack, run workflows, wait for logs, and crawl
python cli.py run --region ap-southeast-2 --wait-logs 90

# Re-run read-only discovery, 3-plane crawl, and classification
python cli.py crawl --region ap-southeast-2 --lookback-minutes 120

# Clean up all AWS resources ($0 ongoing cost)
python cli.py teardown --region ap-southeast-2
```

For a full walkthrough grounded in live captured data, see [EXPLANATION_GUIDE.md](EXPLANATION_GUIDE.md).
