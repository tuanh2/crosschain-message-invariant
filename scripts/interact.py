"""CLI utility for interacting with CrossChainMessageInvariant."""
import argparse
import subprocess
import sys


def run_cli(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except subprocess.CalledProcessError as e:
        print(e.stderr or e.stdout)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="CrossChainMessageInvariant CLI")
    parser.add_argument("--contract", "-c", required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("overview")
    p_get = sub.add_parser("get-pair")
    p_get.add_argument("--ref", required=True)
    p_safe = sub.add_parser("is-safe")
    p_safe.add_argument("--ref", required=True)
    p_safe.add_argument("--commitment", required=True)

    args = parser.parse_args()
    if args.action == "overview":
        print("Owner:", run_cli(["genlayer", "call", args.contract, "get_owner"]))
        print("Total Pairs:", run_cli(["genlayer", "call", args.contract, "get_total_pairs"]))
    elif args.action == "get-pair":
        print(run_cli(["genlayer", "call", args.contract, "get_pair", "--args", args.ref]))
    elif args.action == "is-safe":
        print(run_cli(["genlayer", "call", args.contract, "is_bridge_pair_safe", "--args", args.ref, args.commitment]))


if __name__ == "__main__":
    main()
