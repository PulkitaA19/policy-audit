import argparse
import json
import os
import sys
import yaml

from rules import check_iam_policy, check_compose
from fixer import get_verified_fix


def scan_file(filepath):
    ext = os.path.splitext(filepath)[1].lower()

    with open(filepath, "r", encoding="utf-8") as f:
        if ext == ".json":
            data = json.load(f)
            return check_iam_policy(data, filepath)
        elif ext in (".yml", ".yaml"):
            data = yaml.safe_load(f) or {}
            return check_compose(data, filepath)
        else:
            print(f"Skipping unsupported file type: {filepath}", file=sys.stderr)
            return []


def collect_results(violations, with_fixes=False):
    results = []
    for v in violations:
        entry = dict(v)
        if with_fixes:
            entry["fix"] = get_verified_fix(v)
        results.append(entry)
    return results


def print_text_report(results):
    for item in results:
        print(f"[{item['rule_id']}] {item['file']} ({item['target']}): {item['message']}")
        print("--- offending fragment ---")
        print(item["fragment"])
        print("--------------------------")

        if "fix" in item:
            fix = item["fix"]
            print(f"--- suggested fix (read-only) {fix['status']} ---")
            if not fix["verified"]:
                print(f"Reason: {fix['reason']}")
            print(fix["patch"])
            print("---------------------------------")

        print()

    print(f"Scan failed: {len(results)} violation(s) found.")


def print_markdown_report(results):
    print("## PolicyAudit Security Report\n")
    print(f"Found **{len(results)} violation(s)**.\n")
    print("| Rule | File | Target | Issue |")
    print("| :--- | :--- | :--- | :--- |")
    for item in results:
        print(f"| `{item['rule_id']}` | `{item['file']}` | `{item['target']}` | {item['message']} |")

    print("\n### Details\n")
    for item in results:
        lang = "json" if item["rule_id"].startswith("IAM-") else "yaml"
        print(f"#### `{item['rule_id']}` — `{item['file']}` (`{item['target']}`)")
        print(f"{item['message']}\n")
        print("**Offending fragment:**")
        print(f"```{lang}\n{item['fragment']}\n```\n")

        if "fix" in item:
            fix = item["fix"]
            print(f"**Suggested fix (read-only) — {fix['status']}:**")
            if not fix["verified"]:
                print(f"> Reason: {fix['reason']}\n")
            print(f"```{lang}\n{fix['patch']}\n```\n")


def main():
    parser = argparse.ArgumentParser(
        description="Scan IAM JSON policies and docker-compose files for risky settings."
    )
    parser.add_argument("files", nargs="+", help="Paths to JSON or YAML files to scan")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Ask Amazon Bedrock to propose a least-privilege fix for each violation (read-only).",
    )
    parser.add_argument(
        "--format",
        choices=["text", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    args = parser.parse_args()

    all_violations = []
    for path in args.files:
        if not os.path.isfile(path):
            print(f"File not found: {path}", file=sys.stderr)
            sys.exit(2)
        all_violations.extend(scan_file(path))

    if all_violations:
        results = collect_results(all_violations, with_fixes=args.fix)
        if args.format == "markdown":
            print_markdown_report(results)
        else:
            print_text_report(results)
        sys.exit(1)

    if args.format == "markdown":
        print("## PolicyAudit Security Report\n\nScan passed: **0 violations** found.")
    else:
        print("Scan passed: 0 violations found.")
    sys.exit(0)


if __name__ == "__main__":
    main()