# AWS Orchestration Observability & AI-Discovery — Co-Founder Walkthrough

This guide walks through the live AWS deployment in **`ap-southeast-2`** (account `748862858542`), grounded directly in the captured telemetry (`outputs/topology.json`, `outputs/unified_logs.json`, `outputs/classification_report.json`, and `outputs/crawler_trace.json`).

---

## Section 1: End-to-End Architecture & Sequence of Functions

Two Step Functions `STANDARD` workflows run side by side for **AI vs. Non-AI contrast**:
1. **`orch-ai-workflow`** (HTTP entrypoint -> VPC Lambda -> Bedrock Converse -> Choice -> Finalize Lambda)
2. **`orch-plain-health-workflow`** (2-step `Pass` -> `Succeed` baseline control)

```mermaid
flowchart TD
    Caller["Client POST /run"] --> APIGW["HTTP API Gateway v2 (orch-workflow-api, 0u7cg8wdwf)"]
    APIGW -->|"AWS_PROXY 2.0 + Access Logs"| Trigger["Lambda: orch-api-trigger"]
    Trigger -->|"states:StartExecution (exec-29250b54122e)"| SFN["Step Functions: orch-ai-workflow"]

    subgraph AI_Pipeline["orch-ai-workflow (STANDARD, X-Ray + Vended Logs ALL)"]
        S1["1. PreparePrompt -> Lambda: orch-step1-prepare (VPC 10.99.1.0/24)"]
        S2["2. InvokeBedrock -> bedrockruntime:converse (apac.amazon.nova-micro-v1:0)"]
        S3{"3. EvaluateOutcome (Choice: StopReason == end_turn)"}
        S4["4. FinalizeTrace -> Lambda: orch-step3-finalize"]
        S1 --> S2 --> S3 --> S4
    end

    SFN --> S1
    S1 -->|"HTTPS 443 via S3 Gateway Endpoint (vpce-0074db0e8aad6fb4b)"| S3B["S3: otel-logs/orchestration/<exec_id>-prepare.json"]
    S1 -.->|"ENI Flow Logs (10.99.1.122 -> 3.5.166.82:443)"| VFL["CloudWatch: /aws/vpc/orch-flow-logs"]
    S4 -->|"Child OTLP Span (parentSpanId = prepare_span_id)"| S3B2["S3: otel-logs/orchestration/<exec_id>-finalize.json"]
    SFN -.->|"Vended Execution Logs"| CW_SFN["CloudWatch: /aws/vendedlogs/states/orch-ai-workflow"]
    APIGW -.->|"JSON HTTP Access Logs"| CW_API["CloudWatch: /aws/apigateway/orch-workflow-api"]
    AI_Pipeline -.->|"Active X-Ray Segments & Subsegments"| XRay["AWS X-Ray Service"]

    Plain["Step Functions: orch-plain-health-workflow"] --> P1["HealthCheck (Pass) -> Healthy (Succeed)"]
```

### Runtime Sequence (`exec-29250b54122e`)
1. **`POST https://0u7cg8wdwf.execute-api.ap-southeast-2.amazonaws.com/run`** hits API Gateway v2 `$default` stage, which invokes `orch-api-trigger` and writes a JSON HTTP access log (`requestId: ID0W0hfyywMEKDQ=`, `status: 202`, `responseLatency: 1460` ms).
2. **`orch-api-trigger`** generates `exec_id = exec-29250b54122e`, calls `states:StartExecution` on `orch-ai-workflow`, and emits structured JSON + `REPORT` logs to `/aws/lambda/orch-api-trigger`.
3. **`PreparePrompt` (`orch-step1-prepare`, VPC-attached)** normalizes the prompt, converts `_X_AMZN_TRACE_ID` (`Root=1-6b17cdc4-5abb320c4d4fc8b07ba9e145;...`) into OTel `traceId` `6b17cdc45abb320c4d4fc8b07ba9e145`, generates root `spanId = eb7552621ae92453`, and writes `exec-29250b54122e-prepare.json` to S3 over the **free S3 Gateway VPC Endpoint (`vpce-0074db0e8aad6fb4b`)** — generating real VPC ENI flow records (`eni-04f7b08411d60bd85`, `10.99.1.122 -> 3.5.166.82:443`) at `$0` NAT Gateway cost.
4. **`InvokeBedrock`** calls `arn:aws:states:::aws-sdk:bedrockruntime:converse` directly from Step Functions with `ModelId: apac.amazon.nova-micro-v1:0`, receiving `StopReason: "end_turn"`, `InputTokens: 24`, `OutputTokens: 43`, `LatencyMs: 481`.
5. **`EvaluateOutcome`** (`Choice` state) verifies `$.llm_result.StopReason == "end_turn"` and routes deterministically to `FinalizeTrace`.
6. **`FinalizeTrace` (`orch-step3-finalize`)** reads the Bedrock metrics and writes a linked child OTLP `ResourceSpans` JSON (`spanId = da1489b758b17352`, `parentSpanId = eb7552621ae92453`) with `gen_ai.*` semantic attributes to S3.

---

## Section 2: Exact Source-to-Crawler Mapping Table

The crawler (`orchestrator/crawler.py`) contains **zero hardcoded resource IDs** and **never reads `outputs/manifest.json`**. It discovers all targets via read-only AWS APIs (`591` unified records across `3` planes, traced by `75` crawler self-trace spans in `outputs/crawler_trace.json`):

| Plane | Signal (Live Count) | How It Is Produced | Exact AWS Location (Discovered Dynamically) | Exact AWS APIs Used to Discover & Fetch | Key Fields Captured |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **network** (`470`) | `vpc_flow_logs` (`438`) | VPC ENI `eni-04f7b08411d60bd85` traffic when `orch-step1-prepare` writes to S3 over `vpce-0074db0e8aad6fb4b` (`MaxAggregationInterval=60`) | CloudWatch Log Group `/aws/vpc/orch-flow-logs` | `lambda:GetFunction` (`VpcConfig.VpcId`) -> `ec2:DescribeFlowLogs` -> `logs:FilterLogEvents` | `srcaddr`, `dstaddr`, `srcport`, `dstport`, `protocol` (`TCP`), `packets`, `bytes`, `action`, `interface_id` |
| **network** (`470`) | `route53_dns_logs` (`3`) | Route 53 Resolver VPC DNS queries when `orch-step1-prepare` resolves the S3 endpoint inside `vpc-08cd73c568da330af` | CloudWatch Log Group `/aws/route53/orch-dns-query-logs` | `route53resolver:ListResolverQueryLogConfigAssociations` + `GetResolverQueryLogConfig` -> `logs:FilterLogEvents` | `query_name`, `query_type` (`A`/`AAAA`), `rcode` (`NOERROR`), `resolved_ips`, `srcaddr`, `vpc_id` |
| **network** (`470`) | `apigw_access_logs` (`2`) | HTTP API Gateway v2 `$default` stage `AccessLogSettings` on `POST /run` | CloudWatch Log Group `/aws/apigateway/orch-workflow-api` | `apigatewayv2:GetApis` + `GetStages` (`AccessLogSettings.DestinationArn`) -> `logs:FilterLogEvents` | `requestId`, `sourceIp`, `httpMethod`, `routeKey`, `status`, `responseLatency`, `userAgent` |
| **network** (`470`) | `cloudtrail` (`27`) | AWS Control/API audit events for `states.amazonaws.com` (`StartExecution`, `DescribeExecution`, etc.) | AWS CloudTrail Event History (`ap-southeast-2`) | `cloudtrail:LookupEvents` (`EventSource`: `states.amazonaws.com`, `bedrock-runtime.amazonaws.com`) | `sourceIPAddress`, `userAgent`, `tlsDetails` (`TLSv1.3`), `vpcEndpointId`, `executionArn` |
| **cloudwatch** (`71`) | `sfn_vended_logs` (`44`) | Step Functions `LoggingConfiguration` (`level=ALL`, `includeExecutionData=True`) | `/aws/vendedlogs/states/orch-ai-workflow` & `/aws/vendedlogs/states/orch-plain-health-workflow` | `stepfunctions:ListStateMachines` + `DescribeStateMachine` -> `logs:FilterLogEvents` | `type` (`TaskStateExited`, etc.), `execution_arn`, `state_name`, `Usage` (`InputTokens`, `OutputTokens`), `StopReason` |
| **cloudwatch** (`71`) | `lambda_logs` (`27`) | Lambda runtime `REPORT` lines + structured JSON `print(...)` logs | `/aws/lambda/orch-api-trigger`, `/aws/lambda/orch-step1-prepare`, `/aws/lambda/orch-step3-finalize` | `lambda:GetFunction` (`LoggingConfig.LogGroup` / default) -> `logs:FilterLogEvents` | `RequestId`, `Duration`, `Max Memory Used`, `XRAY TraceId`, `exec_id`, `span_id`, `model_id` |
| **opentelemetry** (`50`) | `otlp_s3` (`8`) | `orch-step1-prepare` & `orch-step3-finalize` emit OTLP `ResourceSpans` JSON | `s3://orch-otel-748862858542-ap-southeast-2/otel-logs/orchestration/` | `lambda:GetFunction` (`Environment.Variables.OTEL_S3_BUCKET`/`OTEL_S3_PREFIX`) -> `s3:ListObjectsV2` + `GetObject` | `traceId`, `spanId`, `parentSpanId`, `gen_ai.request.model`, `gen_ai.usage.*`, `gen_ai.response.finish_reasons`, `aws.xray.trace_id` |
| **opentelemetry** (`50`) | `xray` (`42`) | Active X-Ray tracing on API GW/Lambdas/SFN + Bedrock Runtime SDK subsegments | AWS X-Ray Trace Store (`ap-southeast-2`) | `xray:GetTraceSummaries` + `xray:BatchGetTraces` (batches of 5) | `id`, `parent_id`, `origin`, `aws.operation` (`Converse`), `http.response.status` (`200`), `trace_id` |

---

## Section 3: Deep Dive into Each of the 3 Log Planes

Every parser in `orchestrator/parsers.py` normalizes raw events into one schema:
`{plane, source, resource_id, resource_type, timestamp, operation, status, duration_ms, trace_id, span_id, parent_span_id, correlation_keys, network, ai_telemetry, detail}`

### Plane 1: `network` (VPC Flow Logs + API Gateway Access Logs + CloudTrail)

**Real Raw VPC Flow Log Line (from `/aws/vpc/orch-flow-logs`):**
```text
2 748862858542 eni-04f7b08411d60bd85 10.99.1.122 3.5.166.82 17354 443 6 21 8809 1796722140 1796722200 ACCEPT OK
```
*(14 space-delimited fields: `10.99.1.122` is the Lambda ENI in subnet `subnet-0208455291ef6885b`; `3.5.166.82:443` is S3 reached via Gateway Endpoint `vpce-0074db0e8aad6fb4b`; protocol `6` -> `TCP`, `21` packets, `8809` bytes.)*

**Real Normalized Record (from `outputs/unified_logs.json`):**
```json
{
  "plane": "network",
  "source": "vpc_flow_logs",
  "resource_id": "eni-04f7b08411d60bd85",
  "resource_type": "aws:ec2:eni",
  "timestamp": "2026-12-08T09:29:00+00:00",
  "operation": "TCP 10.99.1.122:17354 -> 3.5.166.82:443",
  "status": "ACCEPT",
  "duration_ms": 60000.0,
  "trace_id": null,
  "span_id": null,
  "parent_span_id": null,
  "correlation_keys": {
    "exec_id": null,
    "execution_arn": null,
    "request_id": null,
    "xray_trace_id": null,
    "otel_trace_id": null
  },
  "network": {
    "srcaddr": "10.99.1.122",
    "dstaddr": "3.5.166.82",
    "srcport": 17354,
    "dstport": 443,
    "protocol": "TCP",
    "protocol_num": "6",
    "packets": 21,
    "bytes": 8809,
    "action": "ACCEPT",
    "interface_id": "eni-04f7b08411d60bd85",
    "log_status": "OK",
    "start": 1796722140,
    "end": 1796722200
  },
  "ai_telemetry": null
}
```

**Real API Gateway v2 Access Log Record (from `outputs/unified_logs.json`):**
```json
{
  "plane": "network",
  "source": "apigw_access_logs",
  "resource_id": "0u7cg8wdwf",
  "resource_type": "aws:apigatewayv2:api",
  "timestamp": "2026-12-08T09:28:36.749000+00:00",
  "operation": "POST /run",
  "status": "202",
  "duration_ms": 1460.0,
  "correlation_keys": {
    "request_id": "ID0W0hfyywMEKDQ="
  },
  "network": {
    "source_ip": "115.96.46.195",
    "user_agent": "Python-urllib/3.12",
    "http_method": "POST",
    "route_key": "POST /run",
    "protocol": "HTTP/1.1",
    "integration_status": "200"
  }
}
```

---

### Plane 2: `cloudwatch` (Step Functions Vended Logs + Lambda Logs)

**Real Step Functions Vended Log Normalized Record (`InvokeBedrock` exit, `outputs/unified_logs.json`):**
```json
{
  "plane": "cloudwatch",
  "source": "sfn_vended_logs",
  "resource_id": "arn:aws:states:ap-southeast-2:748862858542:stateMachine:orch-ai-workflow",
  "resource_type": "aws:states:stateMachine",
  "timestamp": "2026-12-08T09:28:40.659000+00:00",
  "operation": "TaskStateExited:InvokeBedrock",
  "status": "OK",
  "trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145",
  "correlation_keys": {
    "exec_id": "exec-29250b54122e",
    "execution_arn": "arn:aws:states:ap-southeast-2:748862858542:execution:orch-ai-workflow:exec-29250b54122e",
    "xray_trace_id": "1-6b17cdc4-5abb320c4d4fc8b07ba9e145",
    "otel_trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145"
  },
  "ai_telemetry": {
    "provider": "aws.bedrock",
    "model_id": null,
    "stop_reason": "end_turn",
    "input_tokens": 24,
    "output_tokens": 43,
    "latency_ms": 481
  },
  "detail": {
    "event_id": "11",
    "previous_event_id": "10",
    "type": "TaskStateExited",
    "state_name": "InvokeBedrock"
  }
}
```

**Real Lambda `REPORT` + Structured App Log Normalized Records (`outputs/unified_logs.json`):**
```json
{
  "plane": "cloudwatch",
  "source": "lambda_logs",
  "resource_id": "orch-api-trigger",
  "resource_type": "aws:lambda:function",
  "timestamp": "2026-12-08T09:28:38.219000+00:00",
  "operation": "REPORT",
  "status": "OK",
  "duration_ms": 1083.56,
  "trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145",
  "span_id": "605d80a44dd584a7",
  "correlation_keys": {
    "request_id": "48845370-f518-42f4-a0d4-fb10ca0dcb86",
    "xray_trace_id": "1-6b17cdc4-5abb320c4d4fc8b07ba9e145",
    "otel_trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145"
  },
  "detail": {
    "billed_duration_ms": 1336.0,
    "memory_size_mb": 256,
    "max_memory_used_mb": 87,
    "init_duration_ms": 251.52,
    "sampled": "true"
  }
}
```

---

### Plane 3: `opentelemetry` (OTLP `ResourceSpans` in S3 + Normalized AWS X-Ray Traces)

**Real OTLP S3 Child Span (`FinalizeTrace`, `outputs/unified_logs.json`):**
```json
{
  "plane": "opentelemetry",
  "source": "otlp_s3",
  "resource_id": "orch-step3-finalize",
  "resource_type": "otel:span",
  "timestamp": "2026-12-08T09:28:41.176906+00:00",
  "operation": "FinalizeTrace",
  "status": "OK",
  "duration_ms": 1.0,
  "trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145",
  "span_id": "da1489b758b17352",
  "parent_span_id": "eb7552621ae92453",
  "correlation_keys": {
    "exec_id": "exec-29250b54122e",
    "xray_trace_id": "1-6b17cdc4-5abb320c4d4fc8b07ba9e145",
    "otel_trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145"
  },
  "ai_telemetry": {
    "provider": "aws.bedrock",
    "model_id": "apac.amazon.nova-micro-v1:0",
    "input_tokens": 24,
    "output_tokens": 43,
    "finish_reasons": ["end_turn"],
    "latency_ms": 481.0
  },
  "detail": {
    "s3_uri": "s3://orch-otel-748862858542-ap-southeast-2/otel-logs/orchestration/exec-29250b54122e-finalize.json"
  }
}
```

**Real AWS X-Ray Bedrock Subsegment Normalized to OTel (`outputs/unified_logs.json`):**
```json
{
  "plane": "opentelemetry",
  "source": "xray",
  "resource_id": "BedrockRuntime",
  "resource_type": "aws",
  "timestamp": "2026-12-08T09:28:40.147000+00:00",
  "operation": "BedrockRuntime:Converse",
  "status": "OK",
  "duration_ms": 495.0,
  "trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145",
  "span_id": "215e72c4544b131e",
  "parent_span_id": "f96d8b4ffd26aca5",
  "correlation_keys": {
    "request_id": "745dda34-40f3-4c1e-b86b-8dbc291dd6d7",
    "xray_trace_id": "1-6b17cdc4-5abb320c4d4fc8b07ba9e145",
    "otel_trace_id": "6b17cdc45abb320c4d4fc8b07ba9e145"
  },
  "network": {
    "http_method": null,
    "url": null,
    "client_ip": null,
    "http_status": 200
  },
  "ai_telemetry": {
    "provider": "aws.bedrock",
    "operation": "Converse",
    "model_id": null,
    "region": "ap-southeast-2"
  }
}
```

---

## Section 4: Trace Correlation & Unified Schema

All 3 planes for execution **`exec-29250b54122e`** stitch together deterministically without any guesswork:

1. **X-Ray Root -> 32-Hex OTel `trace_id` Bridge**:
   - AWS injects `_X_AMZN_TRACE_ID = Root=1-6b17cdc4-5abb320c4d4fc8b07ba9e145;...` across `orch-api-trigger` -> Step Functions `orch-ai-workflow` -> `orch-step1-prepare` -> `BedrockRuntime:Converse` -> `orch-step3-finalize`.
   - Stripping `1-` and `-` from `1-6b17cdc4-5abb320c4d4fc8b07ba9e145` produces the exact 32-char OTel `trace_id`: **`6b17cdc45abb320c4d4fc8b07ba9e145`**.
2. **Parent-Child Span Stitching (`span_id` -> `parent_span_id`)**:
   - **OTLP S3 chain**: `PreparePrompt` (`span_id: eb7552621ae92453`) -> `FinalizeTrace` (`span_id: da1489b758b17352`, `parent_span_id: eb7552621ae92453`).
   - **X-Ray segment/subsegment chain**: `orch-api-trigger` (`632be87dd6e00524`) -> `orch-ai-workflow` (`1141db480379fa53`) -> `InvokeBedrock` (`f96d8b4ffd26aca5`) -> `BedrockRuntime:Converse` (`215e72c4544b131e`).
3. **Business & Request Correlation (`exec_id` & `request_id`)**:
   - `exec_id = exec-29250b54122e` ties `orch-api-trigger`, Step Functions `sfn_vended_logs`, `orch-step1-prepare`, `orch-step3-finalize`, and both OTLP S3 JSON files together.
   - `request_id` correlates `apigw_access_logs` (`ID0W0hfyywMEKDQ=`), CloudTrail (`0a4f3238-...`), Lambda `REPORT` (`48845370-f518-42f4-a0d4-fb10ca0dcb86`), and X-Ray Bedrock (`745dda34-40f3-4c1e-b86b-8dbc291dd6d7`).

---

## Section 5: How AI Presence & Agent vs. Non-Agent Classification Works

`orchestrator/classifier.py` evaluates **both static topology/IAM/env configuration and live observed telemetry**, producing two independent decisions:

### Step 1: `ai_present` (`true` / `false`)
Set to `true` if **any** static or runtime signal detects an AI/ML service (`bedrock`, `sagemaker`, `comprehend`, etc.):
- **ASL Resource**: `InvokeBedrock` uses `arn:aws:states:::aws-sdk:bedrockruntime:converse`.
- **IAM Permissions**: `orch-sfn-ai-role` grants `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, `bedrock:GetFoundationModel`, `bedrock:GetInferenceProfile`.
- **Lambda Env Vars**: `orch-step3-finalize` defines `BEDROCK_MODEL_ID=apac.amazon.nova-micro-v1:0`.
- **Live Telemetry**: SFN vended logs (`TaskStateExited:InvokeBedrock`), Lambda logs (`step3_finalize_complete`), OTLP S3 (`gen_ai.request.model=apac.amazon.nova-micro-v1:0`), and X-Ray (`BedrockRuntime:Converse`).

### Step 2: `is_agent` (`true` / `false`) & `classification`
Evaluated only when `ai_present == true`:
- **`"non-ai-workflow"`**: `ai_present == false`.
- **`"ai-workflow-non-agent"`**: `ai_present == true` with a **fixed, acyclic DAG** and no autonomous agent traits.
- **`"ai-agent"`**: `ai_present == true` AND at least one agentic control trait is present:
  1. AWS Agent resource/IAM (`bedrock-agent`, `bedrock-agentcore`, `bedrock:InvokeAgent`), OR
  2. **Cyclic feedback back-edge** in ASL (`Choice` / `Map` routing LLM output back to a tool/Task state in a ReAct loop), OR
  3. **Runtime agent markers** (`finish_reasons` containing `"tool_use"`, `AGENT_TOOLS`/`REACT_LOOP` env vars, or multiple LLM turns within a single `exec_id`).

### Live Classification, Risk & Confidence Results (`outputs/classification_report.json`)

| Workflow | `ai_present` | `is_agent` | `classification` | Risk Score | Confidence | Scoring Mode & Findings |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`orch-ai-workflow`** | `true` (15 signals) | `false` (`0` signals) | `ai-workflow-non-agent` | `42` (`medium`) | `100` | `hybrid_deterministic_plus_llm_judge` (`gemini-2.5-flash`); OWASP: `LLM01:2025`, `LLM06:2025`, `LLM02:2025`; ATLAS: `AML.T0051`, `AML.T0057`; Mitigated by `MaxTokens=128`, acyclic DAG, VPC + Route 53 DNS + S3 Gateway Endpoint. |
| **`orch-plain-health-workflow`** | `false` (`0` signals) | `false` (`0` signals) | `non-ai-workflow` | `0` (`low`) | `100` | `hybrid_deterministic_plus_llm_judge` (`gemini-2.5-flash`); 2-state `Pass -> Succeed` workflow with zero AI/ML integrations. |

---

## Section 6: Commands to Demo Live & Clean Up (`$0` Ongoing Spend)

```powershell
# 1. Run offline unit & mocked E2E tests (15 tests)
python -m pytest -v

# 2. Re-run read-only discovery & 3-plane crawl against the live AWS stack
python cli.py crawl --region ap-southeast-2 --lookback-minutes 120

# 3. Re-score captured outputs offline with ATLAS/OWASP + Gemini LLM Judge
python cli.py assess --judge gemini

# 4. Provision from scratch + invoke + wait 90s + crawl (full E2E)
python cli.py run --region ap-southeast-2 --wait-logs 90

# 5. Clean up ALL AWS resources (waits for VPC Lambda ENI detachment) -> $0 ongoing cost
python cli.py teardown --region ap-southeast-2
```
