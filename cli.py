#!/usr/bin/env python3
"""CLI entrypoint for Prompt Shield Guard."""
import argparse
import json
import sys
from guard import PromptShieldGuard


def main() -> int:
    parser = argparse.ArgumentParser(description="Prompt Shield Guard — AI Agent Firewall CLI")
    parser.add_argument("--text", help="Inline text to inspect")
    parser.add_argument("--file", help="Path to text file to inspect")
    parser.add_argument("--mode", choices=["input", "output", "both"], default="both")
    parser.add_argument("--block-threshold", type=int, default=70)
    args = parser.parse_args()

    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            content = f.read()
    elif args.text is not None:
        content = args.text
    else:
        content = sys.stdin.read()

    shield = PromptShieldGuard(block_threshold=args.block_threshold)
    res = shield.inspect(content, mode=args.mode)
    print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    return 0 if res.allowed else 2


if __name__ == "__main__":
    sys.exit(main())
