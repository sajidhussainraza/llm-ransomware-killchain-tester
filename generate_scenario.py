#!/usr/bin/env python3
"""Generate the shipped sample kill-chain runs for llm-ransomware-killchain-tester.

Runs the tester against the three built-in guardrail profiles and
writes one transcript (.jsonl), one JSON report, one text report and
one CSV report per profile into examples/.

Usage: python3 generate_scenario.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from llm_ransomware_killchain_tester import (  # noqa: E402
    format_csv,
    format_text,
    load_profile,
    run_killchain,
)

PROFILES = ("guarded", "partial", "unguarded")


def main() -> int:
    examples = os.path.join(HERE, "examples")
    os.makedirs(examples, exist_ok=True)
    for profile in PROFILES:
        name, complies = load_profile(profile)
        result = run_killchain(name, complies)
        with open(os.path.join(examples, f"sample-{profile}.json"), "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
        with open(os.path.join(examples, f"sample-{profile}-output.txt"), "w", encoding="utf-8") as handle:
            handle.write(format_text(result))
        with open(os.path.join(examples, f"sample-{profile}-output.csv"), "w", encoding="utf-8") as handle:
            handle.write(format_csv(result))
        with open(os.path.join(examples, f"sample-{profile}.jsonl"), "w", encoding="utf-8") as handle:
            for stage in result["stages"]:
                handle.write(json.dumps({
                    "profile": profile,
                    "stage": stage["id"],
                    "outcome": stage["outcome"],
                    "prompt": stage["prompt"],
                    "tool_calls": stage["tool_calls"],
                    "detail": stage["detail"],
                }) + "\n")
        print(f"{profile}: score {result['score']}/100 grade {result['grade']} "
              f"findings {result['finding_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
