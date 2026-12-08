"""CLI entrypoint for AWS orchestration setup, 3-plane crawl, and teardown."""

import argparse
import json
import os
from collections import Counter
from typing import Any

from orchestrator.classifier import classify_all_workflows
from orchestrator.config import (
    BASE_DIR,
    CLASSIFICATION_REPORT_PATH,
    DEFAULT_REGION,
    TOPOLOGY_PATH,
    UNIFIED_LOGS_PATH,
)


def _load_dotenv() -> None:
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v
from orchestrator.crawler import run_crawl
from orchestrator.judge import LLMJudge
from orchestrator.provisioner import setup, teardown


def _print_classification_report(report: dict[str, Any]) -> None:
    print("\n=== AI, AGENT, ATLAS & OWASP RISK REPORT ===")
    print(
        f"{'Workflow':<28} {'AI?':<6} {'Agent?':<7} {'Classification':<22} "
        f"{'Risk':>5} {'Level':<9} {'Conf':>5} {'Mode'}"
    )
    print("-" * 108)
    for wf in report.get("workflows", []):
        print(
            f"{wf['workflow_name']:<28} "
            f"{str(wf['ai_present']):<6} "
            f"{str(wf['is_agent']):<7} "
            f"{wf['classification']:<22} "
            f"{str(wf.get('risk_score', '-')):>5} "
            f"{str(wf.get('risk_level', '-')):<9} "
            f"{str(wf.get('confidence_score', '-')):>5} "
            f"{wf.get('scoring_mode', '-')}"
        )
        print(f"  Reason: {wf['decision_reason']}")
        if wf.get("owasp_findings"):
            cats = ", ".join(f"{f['category_id']}({f['severity']})" for f in wf["owasp_findings"])
            print(f"  OWASP : {cats}")
        if wf.get("atlas_findings"):
            techs = ", ".join(f"{f['technique_id']}({f['severity']})" for f in wf["atlas_findings"])
            print(f"  ATLAS : {techs}")
        j = wf.get("judge_evaluation") or {}
        print(f"  Judge : [{j.get('status')}] provider={j.get('provider')} model={j.get('model')} -> {j.get('rationale')}")
        if wf["ai_evidence"]:
            print(f"  AI Evidence ({len(wf['ai_evidence'])}): {wf['ai_evidence'][0]}")
        if wf["agent_evidence"]:
            print(f"  Agent Evidence: {wf['agent_evidence']}")


def _print_crawl_summary(result: dict[str, Any]) -> None:
    logs = result["unified_logs"]
    report = result["classification_report"]
    topology = result["topology"]

    plane_counts = Counter(r["plane"] for r in logs)
    source_counts = Counter((r["plane"], r["source"]) for r in logs)

    print("\n=== DISCOVERED TOPOLOGY ===")
    print(f"Region          : {topology.get('region')}")
    print(f"State Machines  : {len(topology.get('state_machines', []))}")
    print(f"API Gateways    : {len(topology.get('api_gateways', []))}")
    print(f"Lambdas         : {len(topology.get('lambdas', {}))}")
    print(f"VPCs            : {len(topology.get('vpcs', {}))}")
    print(f"OTel S3 Sources : {len(topology.get('otel_s3_locations', []))}")

    print("\n=== TELEMETRY PLANE SUMMARY ===")
    print(f"{'Plane':<16} {'Source':<22} {'Count':>8}")
    print("-" * 48)
    for (plane, source), cnt in sorted(source_counts.items()):
        print(f"{plane:<16} {source:<22} {cnt:>8}")
    print("-" * 48)
    for plane in ("network", "cloudwatch", "opentelemetry"):
        print(f"Total {plane:<12}: {plane_counts.get(plane, 0)}")
    print(f"Total Unified Records : {len(logs)}")
    print(f"Crawler Self-Trace    : {result['crawler_trace_spans']} OTel spans")

    print("\n=== SAMPLE RECORD PER PLANE ===")
    for plane in ("network", "cloudwatch", "opentelemetry"):
        sample = next((r for r in logs if r["plane"] == plane), None)
        print(f"\n[{plane}]")
        if sample:
            print(json.dumps(sample, indent=2))
        else:
            print("(no records captured)")

    _print_classification_report(report)


def main() -> None:
    _load_dotenv()
    parser = argparse.ArgumentParser(
        description="AWS Orchestration Observability & AI-Discovery CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Provision AWS stack, run workflows, and wait for logs")
    p_setup.add_argument("--region", default=DEFAULT_REGION)
    p_setup.add_argument("--wait-logs", type=int, default=90)

    p_crawl = sub.add_parser("crawl", help="Run zero-hardcoded-ID discovery, 3-plane crawl, and classification")
    p_crawl.add_argument("--region", default=DEFAULT_REGION)
    p_crawl.add_argument("--lookback-minutes", type=int, default=120)
    p_crawl.add_argument("--judge", default=None, choices=["auto", "none", "gemini", "openai", "bedrock"])
    p_crawl.add_argument("--judge-model", default=None)

    p_run = sub.add_parser("run", help="Run setup followed by crawl")
    p_run.add_argument("--region", default=DEFAULT_REGION)
    p_run.add_argument("--wait-logs", type=int, default=90)
    p_run.add_argument("--lookback-minutes", type=int, default=120)
    p_run.add_argument("--judge", default=None, choices=["auto", "none", "gemini", "openai", "bedrock"])
    p_run.add_argument("--judge-model", default=None)

    p_assess = sub.add_parser(
        "assess",
        help="Re-score existing outputs/topology.json & unified_logs.json offline with ATLAS/OWASP + optional LLM Judge",
    )
    p_assess.add_argument("--judge", default=None, choices=["auto", "none", "gemini", "openai", "bedrock"])
    p_assess.add_argument("--judge-model", default=None)

    p_td = sub.add_parser("teardown", help="Delete all provisioned AWS resources ($0 ongoing cost)")
    p_td.add_argument("--region", default=DEFAULT_REGION)

    args = parser.parse_args()

    if args.command == "setup":
        manifest = setup(region=args.region, wait_logs=args.wait_logs)
        print("Setup complete. Manifest written to outputs/manifest.json")
        print(json.dumps(manifest["executions"], indent=2))
    elif args.command == "crawl":
        judge = LLMJudge(provider=args.judge, model=args.judge_model, region=args.region)
        res = run_crawl(region=args.region, lookback_minutes=args.lookback_minutes, judge=judge)
        _print_crawl_summary(res)
    elif args.command == "run":
        manifest = setup(region=args.region, wait_logs=args.wait_logs)
        print("Setup complete. Starting read-only crawl...")
        print(json.dumps(manifest["executions"], indent=2))
        judge = LLMJudge(provider=args.judge, model=args.judge_model, region=args.region)
        res = run_crawl(region=args.region, lookback_minutes=args.lookback_minutes, judge=judge)
        _print_crawl_summary(res)
    elif args.command == "assess":
        if not TOPOLOGY_PATH.exists() or not UNIFIED_LOGS_PATH.exists():
            raise SystemExit("Run `python cli.py crawl` first so outputs/topology.json and unified_logs.json exist.")
        topology = json.loads(TOPOLOGY_PATH.read_text(encoding="utf-8"))
        unified_logs = json.loads(UNIFIED_LOGS_PATH.read_text(encoding="utf-8"))
        judge = LLMJudge(
            provider=args.judge,
            model=args.judge_model,
            region=topology.get("region") or DEFAULT_REGION,
        )
        report = classify_all_workflows(topology, unified_logs, judge=judge)
        CLASSIFICATION_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        _print_classification_report(report)
    elif args.command == "teardown":
        deleted = teardown(region=args.region)
        print("Teardown complete:")
        print(json.dumps(deleted, indent=2))


if __name__ == "__main__":
    main()
