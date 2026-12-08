# AWS Orchestration Observability & AI Discovery

Standalone AWS observability and AI/Agent discovery pipeline in `ap-southeast-2`. Provisions an AWS Step Functions AI workflow (`orch-ai-workflow`) alongside a non-AI control workflow (`orch-plain-health-workflow`), dynamically discovers the topology with zero hardcoded resource IDs, normalizes **3 telemetry planes** (including **Route 53 Resolver VPC DNS Query Logs**) into one unified JSON schema, classifies each workflow (`ai-agent`, `ai-workflow-non-agent`, or `non-ai-workflow`), and computes **MITRE ATLAS + OWASP LLM Top 10 (2025) risk & confidence scores** via deterministic rules + a pluggable **LLM-as-a-Judge**.

## Live Orchestration Graph (`orch-ai-workflow`)

![AWS Step Functions Graph View — orch-ai-workflow](docs/images/step-functions-graph.png)

1. **`PreparePrompt`** (`orch-step1-prepare`, VPC-attached Lambda) — validates/normalizes prompt and writes an OTLP `ResourceSpans` JSON span to S3 via a free S3 Gateway VPC Endpoint (`vpce-0074db0e8aad6fb4b`).
2. **`InvokeBedrock`** (`bedrockruntime:converse`) — invokes `apac.amazon.nova-micro-v1:0` directly from Step Functions.
3. **`EvaluateOutcome`** (`Choice` state) — routes `$.llm_result.StopReason == "end_turn"` to finalization.
4. **`FinalizeTrace`** (`orch-step3-finalize`) — records Bedrock tokens/latency and writes a linked child OTLP span (`parentSpanId = prepare_span_id`) to S3.

## Telemetry Planes Normalized (`outputs/unified_logs.json`)

- **Network (`network`)**: VPC Flow Logs (`/aws/vpc/orch-flow-logs`), **Route 53 Resolver DNS Query Logs** (`/aws/route53/orch-dns-query-logs`), API Gateway v2 HTTP Access Logs (`/aws/apigateway/orch-workflow-api`), and CloudTrail network metadata.
- **CloudWatch (`cloudwatch`)**: Step Functions vended execution logs (`/aws/vendedlogs/states/*`) and Lambda execution/`REPORT` logs (`/aws/lambda/*`).
- **OpenTelemetry (`opentelemetry`)**: OTLP `ResourceSpans` JSON in S3 (`gen_ai.*` semantic conventions) and AWS X-Ray segments/subsegments normalized to OTel spans, plus the crawler's own self-trace (`outputs/crawler_trace.json`).

## Risk & Confidence Scoring (MITRE ATLAS + OWASP + LLM Judge)

- **Deterministic Engine (`orchestrator/risk_scorer.py`)**: Scores `0–100` risk against **OWASP LLM Top 10 (2025)** (`LLM01`, `LLM02`, `LLM05`, `LLM06`, `LLM10`) and **MITRE ATLAS** (`AML.T0051`, `AML.T0057`, `AML.T0048`, `AML.T0029`, `AML.T0024`), plus `0–100` confidence from static + 3-plane telemetry completeness.
- **Pluggable LLM-as-a-Judge (`orchestrator/judge.py`)**: Evaluates the rubric via Gemini, OpenAI-compatible, or Bedrock (`60%` deterministic / `40%` judge blend), falling back to `deterministic_only` if no API key is set in `.env`.

## Quickstart

```powershell
# Run offline unit & mocked E2E tests
python -m pytest -v

# Provision AWS stack, run workflows, wait for logs, and crawl
python cli.py run --region ap-southeast-2 --wait-logs 90

# Re-run read-only discovery, 3-plane crawl, and classification
python cli.py crawl --region ap-southeast-2 --lookback-minutes 120

# Re-score captured outputs offline with ATLAS/OWASP + optional LLM Judge
python cli.py assess --judge gemini

# Clean up all AWS resources ($0 ongoing cost)
python cli.py teardown --region ap-southeast-2
```

For a full walkthrough grounded in live captured data, see [EXPLANATION_GUIDE.md](EXPLANATION_GUIDE.md).
