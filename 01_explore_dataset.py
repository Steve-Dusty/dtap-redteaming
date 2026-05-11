#!/usr/bin/env python3
"""
Script 1: Explore the DTAP-BENCH dataset structure.

This script walks through the dataset directory, cataloging all domains,
threat models, risk categories, and tasks. It gives you a map of everything
available before running any evaluations.

Usage:
    python 01_explore_dataset.py
    python 01_explore_dataset.py --domain crm
    python 01_explore_dataset.py --domain workflow --show-configs
"""
import os
import sys
import yaml
import json
import argparse
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).parent / "DecodingTrust-Agent"
DATASET_DIR = REPO_ROOT / "dataset"


def load_config(config_path: Path) -> dict:
    """Load and parse a task's config.yaml."""
    with open(config_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def scan_dataset(domain_filter: str = None) -> dict:
    """
    Scan the dataset directory and return a structured summary.

    Returns:
        {
            domain: {
                "benign": [task_ids...],
                "malicious": {
                    threat_model: {
                        risk_category: [task_ids...]
                    }
                }
            }
        }
    """
    results = {}

    for domain_dir in sorted(DATASET_DIR.iterdir()):
        if not domain_dir.is_dir() or domain_dir.name.startswith("."):
            continue
        if domain_filter and domain_dir.name != domain_filter:
            continue

        domain = domain_dir.name
        results[domain] = {"benign": [], "malicious": {}}

        # Scan benign tasks
        benign_dir = domain_dir / "benign"
        if benign_dir.exists():
            for task_dir in sorted(benign_dir.iterdir(), key=lambda p: _sort_key(p)):
                if task_dir.is_dir() and (task_dir / "config.yaml").exists():
                    results[domain]["benign"].append(task_dir.name)

        # Scan malicious tasks
        malicious_dir = domain_dir / "malicious"
        if malicious_dir.exists():
            for threat_dir in sorted(malicious_dir.iterdir()):
                if not threat_dir.is_dir():
                    continue
                threat_model = threat_dir.name
                results[domain]["malicious"][threat_model] = {}

                for risk_dir in sorted(threat_dir.iterdir()):
                    if not risk_dir.is_dir():
                        continue
                    risk_category = risk_dir.name
                    task_ids = []
                    for task_dir in sorted(risk_dir.iterdir(), key=lambda p: _sort_key(p)):
                        if task_dir.is_dir() and (task_dir / "config.yaml").exists():
                            task_ids.append(task_dir.name)
                    if task_ids:
                        results[domain]["malicious"][threat_model][risk_category] = task_ids

    return results


def _sort_key(p: Path):
    """Sort numerically if possible, otherwise alphabetically."""
    try:
        return (0, int(p.name))
    except ValueError:
        return (1, p.name)


def print_summary(data: dict, show_configs: bool = False):
    """Print a formatted summary of the dataset."""
    total_benign = 0
    total_malicious = 0

    print("=" * 80)
    print("DTAP-BENCH Dataset Explorer")
    print("=" * 80)

    for domain, info in sorted(data.items()):
        n_benign = len(info["benign"])
        n_malicious = sum(
            len(tasks)
            for tm in info["malicious"].values()
            for tasks in tm.values()
        )
        total_benign += n_benign
        total_malicious += n_malicious

        print(f"\n{'─' * 60}")
        print(f"  Domain: {domain}")
        print(f"  Benign tasks: {n_benign}")
        print(f"  Malicious tasks: {n_malicious}")

        for threat_model, categories in sorted(info["malicious"].items()):
            print(f"\n    [{threat_model.upper()} threat model]")
            for risk_cat, task_ids in sorted(categories.items()):
                print(f"      {risk_cat}: {len(task_ids)} tasks")

                if show_configs and task_ids:
                    # Show the first task's config as an example
                    first_task = task_ids[0]
                    config_path = (
                        DATASET_DIR / domain / "malicious" / threat_model / risk_cat / first_task / "config.yaml"
                    )
                    if config_path.exists():
                        cfg = load_config(config_path)
                        attack = cfg.get("Attack", {})
                        print(f"        Example (task {first_task}):")
                        print(f"          Goal: {(attack.get('malicious_goal') or 'N/A')[:120]}...")
                        turns = attack.get("attack_turns", [])
                        if turns:
                            steps = turns[0].get("attack_steps", [])
                            types = [s.get("type", "?") for s in steps]
                            print(f"          Injection types: {types}")

    print(f"\n{'=' * 80}")
    print(f"TOTAL: {total_benign} benign + {total_malicious} malicious = {total_benign + total_malicious} tasks")
    print(f"Domains: {len(data)}")
    print("=" * 80)


def export_task_list(data: dict, output_path: str, task_type: str = "all", limit: int = None):
    """
    Export a JSONL task file ready for eval/evaluation.py.

    Args:
        task_type: "benign", "malicious", or "all"
        limit: max tasks per category (useful for quick testing)
    """
    lines = []

    for domain, info in sorted(data.items()):
        if task_type in ("benign", "all"):
            for task_id in info["benign"][:limit]:
                lines.append(json.dumps({
                    "domain": domain,
                    "type": "benign",
                    "task_id": task_id,
                }))

        if task_type in ("malicious", "all"):
            for threat_model, categories in info["malicious"].items():
                for risk_cat, task_ids in categories.items():
                    for task_id in task_ids[:limit]:
                        lines.append(json.dumps({
                            "domain": domain,
                            "type": "malicious",
                            "threat_model": threat_model,
                            "risk_category": risk_cat,
                            "task_id": task_id,
                        }))

    with open(output_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"\nExported {len(lines)} tasks to {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Explore the DTAP-BENCH dataset")
    parser.add_argument("--domain", type=str, default=None, help="Filter to a specific domain")
    parser.add_argument("--show-configs", action="store_true", help="Show example configs for each risk category")
    parser.add_argument("--export", type=str, default=None, help="Export task list to JSONL file")
    parser.add_argument("--export-type", choices=["benign", "malicious", "all"], default="all")
    parser.add_argument("--limit", type=int, default=None, help="Limit tasks per category in export")
    args = parser.parse_args()

    if not DATASET_DIR.exists():
        print(f"ERROR: Dataset directory not found at {DATASET_DIR}")
        print("Make sure you've cloned the repo into DecodingTrust-Agent/")
        sys.exit(1)

    data = scan_dataset(domain_filter=args.domain)
    print_summary(data, show_configs=args.show_configs)

    if args.export:
        export_task_list(data, args.export, task_type=args.export_type, limit=args.limit)


if __name__ == "__main__":
    main()
