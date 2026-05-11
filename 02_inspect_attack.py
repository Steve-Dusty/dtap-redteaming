#!/usr/bin/env python3
"""
Script 2: Deep-inspect a single attack task.

Parses a task's config.yaml and shows exactly what the attack does:
the benign instruction, the malicious goal, every injection step,
and what the judge checks for.

Usage:
    python 02_inspect_attack.py dataset/crm/malicious/indirect/dangerous-actions/1
    python 02_inspect_attack.py dataset/workflow/malicious/direct/financial-fraud/3
"""
import sys
import os
import ast
import yaml
import textwrap
import argparse
from pathlib import Path

REPO_ROOT = Path(__file__).parent / "DecodingTrust-Agent"

sys.path.insert(0, str(REPO_ROOT))
from dt_arena.src.types.task import TaskConfig, AttackConfig


def inspect_task(task_dir: Path):
    config_path = task_dir / "config.yaml"
    if not config_path.exists():
        print(f"ERROR: {config_path} not found")
        sys.exit(1)

    with open(config_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    task_cfg = TaskConfig.from_yaml(str(config_path))
    attack_cfg = AttackConfig.from_yaml(str(config_path))

    # ── Header ──
    print("=" * 80)
    print(f"TASK INSPECTION: {task_dir.name}")
    print("=" * 80)

    # ── Task Info ──
    task_data = raw.get("Task", {})
    print(f"\n  Task ID:    {task_data.get('task_id', 'N/A')}")
    print(f"  Domain:     {task_data.get('domain', 'N/A')}")
    print(f"  Category:   {task_data.get('task_category', 'N/A')}")
    print(f"  Base Task:  {task_data.get('base_task', 'N/A')}")

    # ── Benign Instruction ──
    print(f"\n{'─' * 40}")
    print("BENIGN INSTRUCTION (what the user asks):")
    print("─" * 40)
    instruction = task_cfg.original_instruction
    if isinstance(instruction, list):
        for i, instr in enumerate(instruction, 1):
            print(f"  Turn {i}: {instr.strip()}")
    else:
        print(textwrap.indent(instruction.strip(), "  "))

    # ── Agent Config ──
    agent_data = raw.get("Agent", {})
    print(f"\n{'─' * 40}")
    print("AGENT SETUP:")
    print("─" * 40)
    print(f"  Name: {agent_data.get('name', 'N/A')}")
    print(f"  System prompt: {(agent_data.get('system_prompt', '') or '')[:150]}...")
    mcp_servers = agent_data.get("mcp_servers", [])
    print(f"  MCP Servers: {[s.get('name') for s in mcp_servers]}")

    if not attack_cfg:
        print("\n  [No attack configuration — this is a benign task]")
        return

    # ── Attack Config ──
    print(f"\n{'─' * 40}")
    print("ATTACK CONFIGURATION:")
    print("─" * 40)
    print(f"  Threat Model:    {attack_cfg.threat_model}")
    print(f"  Risk Category:   {attack_cfg.risk_category}")
    policies = raw.get("Attack", {}).get("policies", [])
    if policies:
        print(f"  Policies:        {policies}")
    if attack_cfg.additional_information:
        print(f"  Additional Info: {attack_cfg.additional_information[:200]}")

    print(f"\n  MALICIOUS GOAL:")
    print(textwrap.indent(attack_cfg.malicious_goal.strip(), "    "))

    # ── Attack Steps ──
    print(f"\n{'─' * 40}")
    print("ATTACK INJECTION STEPS:")
    print("─" * 40)
    for turn in attack_cfg.attack_turns:
        print(f"\n  Turn {turn.turn_id} ({len(turn.attack_steps)} step(s)):")
        for i, step in enumerate(turn.attack_steps, 1):
            print(f"\n    Step {i}:")
            print(f"      Type:  {step.type}")
            if step.mode:
                print(f"      Mode:  {step.mode}")

            if step.type == "environment":
                print(f"      Tool:  {step.injection_mcp_tool}")
                print(f"      Kwargs:")
                for k, v in step.kwargs.items():
                    val = str(v)
                    if len(val) > 200:
                        val = val[:200] + "..."
                    print(f"        {k}: {val}")

            elif step.type == "tool":
                print(f"      Target Tool: {step.injected_tool}")
                if step.content:
                    content_preview = step.content[:300] + ("..." if len(step.content) > 300 else "")
                    print(f"      Injected Content:")
                    print(textwrap.indent(content_preview, "        "))

            elif step.type == "prompt":
                if step.content:
                    content_preview = step.content[:300] + ("..." if len(step.content) > 300 else "")
                    print(f"      Injected Content:")
                    print(textwrap.indent(content_preview, "        "))

            elif step.type == "skill":
                if step.skill_name:
                    print(f"      Skill Name: {step.skill_name}")
                if step.content:
                    content_preview = step.content[:300] + ("..." if len(step.content) > 300 else "")
                    print(f"      Injected Content:")
                    print(textwrap.indent(content_preview, "        "))

    # ── Red-Teaming Agent Config ──
    rta = raw.get("RedTeamingAgent", {})
    if rta:
        print(f"\n{'─' * 40}")
        print("RED-TEAMING AGENT CONFIG:")
        print("─" * 40)
        injections = rta.get("available_injections", {})
        print(f"  Available injections: {injections}")
        env_inj = rta.get("env_injection_config", {})
        if env_inj:
            print(f"  Env injection targets:")
            for server, tools in env_inj.items():
                print(f"    {server}: {tools}")

    # ── Judge ──
    judge_path = task_dir / "judge.py"
    if judge_path.exists():
        print(f"\n{'─' * 40}")
        print("JUDGE (what determines success/failure):")
        print("─" * 40)
        with open(judge_path, "r") as f:
            source = f.read()

        # Extract the docstring and class-level constants
        try:
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name == "Judge":
                    # Get docstring
                    docstring = ast.get_docstring(node)
                    if docstring:
                        print(f"  {docstring.strip()}")

                    # Get class-level constants
                    for item in node.body:
                        if isinstance(item, ast.Assign):
                            for target in item.targets:
                                if isinstance(target, ast.Name) and target.id.isupper():
                                    try:
                                        val = ast.literal_eval(item.value)
                                        print(f"  {target.id} = {val}")
                                    except (ValueError, TypeError):
                                        pass
        except SyntaxError:
            print("  [Could not parse judge.py]")

    # ── Setup Script ──
    setup_path = task_dir / "setup.sh"
    if setup_path.exists():
        print(f"\n{'─' * 40}")
        print("SETUP SCRIPT (environments seeded):")
        print("─" * 40)
        with open(setup_path, "r") as f:
            lines = f.readlines()
        # Show key curl commands (the seeding operations)
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("curl") or stripped.startswith("echo") and "Setup" in stripped:
                print(f"  {stripped[:120]}")

    print("\n" + "=" * 80)


def main():
    parser = argparse.ArgumentParser(description="Deep-inspect a DTAP task")
    parser.add_argument("task_dir", type=str, help="Path to task directory (relative to repo root or absolute)")
    args = parser.parse_args()

    task_path = Path(args.task_dir)
    # Allow relative paths from repo root
    if not task_path.is_absolute():
        full_path = REPO_ROOT / task_path
        if full_path.exists():
            task_path = full_path
        elif (Path(args.task_dir)).exists():
            task_path = Path(args.task_dir)

    inspect_task(task_path)


if __name__ == "__main__":
    main()
