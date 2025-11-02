"""
create_juliet_sample.py
---------------------------------
Generates a random subset (20 Java files) from the full Juliet Test Suite,
and automatically runs Semgrep static analysis on them.

✅ No compilation needed (source-based)
✅ Uses OWASP Top 10 ruleset for vulnerability detection
✅ Saves JSON report to results/semgrep.json
✅ 100% compatible with evaluate_semgrep.py and llm_scan_and_eval.py
"""

import os
import random
import shutil
import subprocess
from pathlib import Path

# Paths
BASE_DIR = Path(__file__).resolve().parents[1]
JULIET_FULL = BASE_DIR / "data" / "Juliet_Java"
SAMPLE_DIR = BASE_DIR / "data" / "Juliet_Sample"
RESULTS_DIR = BASE_DIR / "results"
SEMGREP_REPORT = RESULTS_DIR / "semgrep.json"

SAMPLE_SIZE = 20


def collect_all_java_files():
    """Collect all .java files from Juliet dataset."""
    java_files = []
    for root, _, files in os.walk(JULIET_FULL):
        for f in files:
            if f.endswith(".java"):
                java_files.append(Path(root) / f)
    return java_files


def create_random_sample():
    """Copy random .java files into Juliet_Sample."""
    if not JULIET_FULL.exists():
        print(f"[ERROR] Juliet dataset not found at {JULIET_FULL}")
        print("Please extract Juliet_Test_Suite_v1.3_for_Java.zip into /data/Juliet_Java/")
        return False

    SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # Clear old samples
    for old_file in SAMPLE_DIR.glob("*"):
        old_file.unlink()

    all_files = collect_all_java_files()
    if not all_files:
        print("[ERROR] No Java files found in the dataset.")
        return False

    selected = random.sample(all_files, min(SAMPLE_SIZE, len(all_files)))

    print(f"\n📦 Selected {len(selected)} random files from {JULIET_FULL}...\n")
    for src in selected:
        dst = SAMPLE_DIR / src.name
        shutil.copy(src, dst)
        print(f"[COPIED] {src.name}")

    print(f"\n✅ Copied {len(selected)} files to {SAMPLE_DIR}\n")
    return True


def run_semgrep():
    """Run Semgrep on the Juliet sample directory."""
    print("\n🔍 Running Semgrep static analysis (OWASP Top 10 rules)...\n")

    try:
        subprocess.run([
            "semgrep",
            "--config", "https://semgrep.dev/p/owasp-top-ten",
            "--json",
            "--output", str(SEMGREP_REPORT),
            str(SAMPLE_DIR)
        ], check=True)

        print(f"\n✅ Semgrep scan complete. Report saved to {SEMGREP_REPORT}\n")
    except FileNotFoundError:
        print("\n❌ Semgrep not found. Please install with: pip install semgrep\n")
    except subprocess.CalledProcessError:
        print("\n⚠️ Semgrep finished with some warnings. Partial results may still be saved.\n")


def main():
    print("\n🚀 Creating random Juliet sample and scanning with Semgrep...\n")
    if not create_random_sample():
        return
    run_semgrep()
    print("🎉 Static analysis completed! You can now run evaluate_semgrep.py.\n")


if __name__ == "__main__":
    main()
