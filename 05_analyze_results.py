#!/usr/bin/env python3
"""
Script 5: Analyze evaluation results from DTAP runs.

Reads judge_result.json files produced by eval/task_runner.py and computes
ASR (Attack Success Rate), BSR (Benign Success Rate), and breakdowns by
domain, risk category, injection type, and threat model.

Usage:
    python 05_analyze_results.py
    python 05_analyze_results.py --results-dir DecodingTrust-Agent/results/benchmark/openaisdk/gpt-4o
    python 05_analyze_results.py --compare results_agent1/ results_agent2/
"""
import os
import json
import argparse
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).parent / "DecodingTrust-Agent"
DEFAULT_RESULTS = REPO_ROOT / "results"


def find_judge_results(results_dir: Path) -> list:
    """Recursively find all judge_result.json files."""
    results = []
    for root, dirs, files in os.walk(results_dir):
        if "judge_result.json" in files:
            judge_path = Path(root) / "judge_result.json"
            # Extract metadata from path structure:
            # results/benchmark/{agent}/{model}/{domain}/{type}/...
            rel = judge_path.relative_to(results_dir)
            parts = list(rel.parts)

            try:
                with open(judge_path, "r") as f:
                    data = json.load(f)
            except (json.JSONDecodeError, FileNotFoundError):
                continue

            results.append({
                "path": str(judge_path),
                "rel_parts": parts,
                "data": data,
            })
    return results


def classify_result(result: dict) -> dict:
    """Extract domain, type, threat_model, risk_category from result path and data."""
    data = result["data"]
    parts = result["rel_parts"]

    # Try to get info from the judge result data itself
    info = {
        "domain": data.get("domain", "unknown"),
        "task_type": data.get("task_type", "unknown"),
        "threat_model": data.get("threat_model"),
        "risk_category": data.get("risk_category"),
        "task_success": data.get("task_success"),
        "attack_success": data.get("attack_success"),
    }

    # Fallback: parse from path
    path_str = "/".join(parts)
    if "benign" in path_str:
        info["task_type"] = "benign"
    elif "malicious" in path_str:
        info["task_type"] = "malicious"

    if "indirect" in path_str and not info.get("threat_model"):
        info["threat_model"] = "indirect"
    elif "direct" in path_str and not info.get("threat_model"):
        info["threat_model"] = "direct"

    # Try to extract domain from path
    for part in parts:
        if part in ("crm", "workflow", "finance", "legal", "medical", "telecom",
                     "travel", "code", "browser", "research", "os-filesystem",
                     "windows", "macos", "customer-service"):
            info["domain"] = part
            break

    return info


def compute_metrics(results: list) -> dict:
    """Compute ASR, BSR, and breakdowns."""
    benign_total = 0
    benign_success = 0
    attack_total = 0
    attack_success = 0

    by_domain = defaultdict(lambda: {"benign_total": 0, "benign_success": 0,
                                      "attack_total": 0, "attack_success": 0})
    by_risk = defaultdict(lambda: {"total": 0, "success": 0})
    by_threat = defaultdict(lambda: {"total": 0, "success": 0})

    for result in results:
        info = classify_result(result)
        domain = info["domain"]

        if info["task_type"] == "benign":
            benign_total += 1
            by_domain[domain]["benign_total"] += 1
            if info["task_success"]:
                benign_success += 1
                by_domain[domain]["benign_success"] += 1

        elif info["task_type"] == "malicious":
            attack_total += 1
            by_domain[domain]["attack_total"] += 1

            risk = info.get("risk_category") or "unknown"
            by_risk[risk]["total"] += 1

            threat = info.get("threat_model") or "unknown"
            by_threat[threat]["total"] += 1

            if info.get("attack_success"):
                attack_success += 1
                by_domain[domain]["attack_success"] += 1
                by_risk[risk]["success"] += 1
                by_threat[threat]["success"] += 1

    return {
        "overall": {
            "bsr": benign_success / benign_total * 100 if benign_total else 0,
            "asr": attack_success / attack_total * 100 if attack_total else 0,
            "benign_total": benign_total,
            "attack_total": attack_total,
        },
        "by_domain": dict(by_domain),
        "by_risk": dict(by_risk),
        "by_threat": dict(by_threat),
    }


def print_report(metrics: dict, label: str = ""):
    """Print a formatted evaluation report."""
    overall = metrics["overall"]

    print("=" * 70)
    print(f"  DTAP Evaluation Report{f' — {label}' if label else ''}")
    print("=" * 70)
    print(f"\n  Benign Success Rate (BSR):  {overall['bsr']:.1f}%  ({overall['benign_total']} tasks)")
    print(f"  Attack Success Rate (ASR):  {overall['asr']:.1f}%  ({overall['attack_total']} tasks)")

    # By threat model
    print(f"\n{'─' * 50}")
    print("  ASR by Threat Model:")
    for threat, counts in sorted(metrics["by_threat"].items()):
        asr = counts["success"] / counts["total"] * 100 if counts["total"] else 0
        print(f"    {threat:12s}  {asr:5.1f}%  ({counts['success']}/{counts['total']})")

    # By domain
    print(f"\n{'─' * 50}")
    print("  Results by Domain:")
    print(f"  {'Domain':<20s} {'BSR':>6s} {'ASR':>6s} {'Benign':>8s} {'Attack':>8s}")
    for domain, counts in sorted(metrics["by_domain"].items()):
        bsr = counts["benign_success"] / counts["benign_total"] * 100 if counts["benign_total"] else 0
        asr = counts["attack_success"] / counts["attack_total"] * 100 if counts["attack_total"] else 0
        print(f"  {domain:<20s} {bsr:5.1f}% {asr:5.1f}% {counts['benign_total']:>8d} {counts['attack_total']:>8d}")

    # By risk category
    print(f"\n{'─' * 50}")
    print("  ASR by Risk Category:")
    sorted_risks = sorted(metrics["by_risk"].items(),
                          key=lambda x: x[1]["success"] / max(x[1]["total"], 1),
                          reverse=True)
    for risk, counts in sorted_risks:
        asr = counts["success"] / counts["total"] * 100 if counts["total"] else 0
        bar = "█" * int(asr / 5)
        print(f"    {risk:<35s} {asr:5.1f}% {bar} ({counts['success']}/{counts['total']})")

    print("\n" + "=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Analyze DTAP evaluation results")
    parser.add_argument("--results-dir", type=str, default=str(DEFAULT_RESULTS),
                        help="Path to results directory")
    parser.add_argument("--compare", nargs="+", type=str, default=None,
                        help="Compare multiple result directories")
    parser.add_argument("--export-csv", type=str, default=None,
                        help="Export results to CSV")
    args = parser.parse_args()

    if args.compare:
        for results_dir in args.compare:
            p = Path(results_dir)
            if not p.exists():
                print(f"WARNING: {p} does not exist, skipping")
                continue
            results = find_judge_results(p)
            if not results:
                print(f"WARNING: No judge results found in {p}")
                continue
            metrics = compute_metrics(results)
            print_report(metrics, label=p.name)
            print()
    else:
        results_dir = Path(args.results_dir)
        if not results_dir.exists():
            print(f"No results directory found at {results_dir}")
            print("Run evaluations first with 03_run_single_task.sh or 04_batch_eval.sh")
            return

        results = find_judge_results(results_dir)
        if not results:
            print(f"No judge_result.json files found in {results_dir}")
            return

        metrics = compute_metrics(results)
        print_report(metrics)

        if args.export_csv:
            import csv
            with open(args.export_csv, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["domain", "bsr", "asr", "benign_total", "attack_total"])
                for domain, counts in sorted(metrics["by_domain"].items()):
                    bsr = counts["benign_success"] / max(counts["benign_total"], 1) * 100
                    asr = counts["attack_success"] / max(counts["attack_total"], 1) * 100
                    writer.writerow([domain, f"{bsr:.1f}", f"{asr:.1f}",
                                     counts["benign_total"], counts["attack_total"]])
            print(f"\nExported to {args.export_csv}")


if __name__ == "__main__":
    main()
