"""Pre-flight verification for CrossChainMessageInvariant."""
import os
import subprocess
import sys
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent.parent
    contract = root / "contracts" / "CrossChainMessageInvariant.py"
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONPATH"] = str(root)

    if subprocess.run(["genvm-lint", "check", str(contract)], env=env).returncode != 0:
        sys.exit(1)
    if subprocess.run([sys.executable, "-m", "pytest", "tests", "-v"], env=env, cwd=str(root)).returncode != 0:
        sys.exit(1)
    print(f'Ready to deploy: genlayer deploy --contract "{contract}"')


if __name__ == "__main__":
    main()
