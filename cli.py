"""CLI entrypoint for AWS orchestration setup, 3-plane crawl, and teardown."""

import argparse
import json
from collections import Counter
from typing import Any

from orchestrator.config import DEFAULT_REGION
from orchestrator.crawler import run_crawl
from orchestrator.provisioner import setup, teardown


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

    print("\n=== AI & AGENT CLASSIFICATION REPORT ===")
    print(f"{'Workflow':<30} {'AI?':<7} {'Agent?':<8} {'Classification':<24}")
    print("-" * 73)
    for wf in report.get("workflows", []):
        print(
            f"{wf['workflow_name']:<30} "
            f"{str(wf['ai_present']):<7} "
            f"{str(wf['is_agent']):<8} "
            f"{wf['classification']:<24}"
        )
        print(f"  Reason: {wf['decision_reason']}")
        if wf["ai_evidence"]:
            print(f"  AI Evidence ({len(wf['ai_evidence'])}): {wf['ai_evidence'][0]}")
        if wf["agent_evidence"]:
            print(f"  Agent Evidence: {wf['agent_evidence']}")


def main() -> None:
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

    p_run = sub.add_parser("run", help="Run setup followed by crawl")
    p_run.add_argument("--region", default=DEFAULT_REGION)
    p_run.add_argument("--wait-logs", type=int, default=90)
    p_run.add_argument("--lookback-minutes", type=int, default=120)

    p_td = sub.add_parser("teardown", help="Delete all provisioned AWS resources ($0 ongoing cost)")
    p_td.add_argument("--region", default=DEFAULT_REGION)

    args = parser.parse_args()

    if args.command == "setup":
        manifest = setup(region=args.region, wait_logs=args.wait_logs)
        print("Setup complete. Manifest written to outputs/manifest.json")
        print(json.dumps(manifest["executions"], indent=2))
    elif args.command == "crawl":
        res = run_crawl(region=args.region, lookback_minutes=args.lookback_minutes)
        _print_crawl_summary(res)
    elif args.command == "run":
        manifest = setup(region=args.region, wait_logs=args.wait_logs)
        print("Setup complete. Starting read-only crawl...")
        print(json.dumps(manifest["executions"], indent=2))
        res = run_crawl(region=args.region, lookback_minutes=args.lookback_minutes)
        _print_crawl_summary(res)
    elif args.command == "teardown":
        deleted = teardown(region=args.region)
        print("Teardown complete:")
        print(json.dumps(deleted, indent=2))


if __name__ == "__main__":
    main()
