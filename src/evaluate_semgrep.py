"""
evaluate_semgrep.py
---------------------------------
Evaluates Semgrep scan results against Juliet ground truth
and computes Precision, Recall, F1-score.
Now includes rule→CWE mapping for better alignment with Juliet dataset.
"""

import json, re
from collections import defaultdict
from sklearn.metrics import precision_score, recall_score, f1_score
from pathlib import Path

# --- Paths ---
BASE_DIR = Path(__file__).resolve().parents[1]
REPORT = BASE_DIR / "results" / "semgrep.json"
SAMPLE_DIR = BASE_DIR / "data" / "Juliet_Sample"

# --- Load report ---
with open(REPORT, encoding="utf-8") as f:
    data = json.load(f)

# --- Mapping from Semgrep rule IDs → CWE numbers ---
RULE_TO_CWE = {
    "sql": "CWE89",          # SQL Injection
    "command": "CWE78",      # OS Command Injection
    "path": "CWE22",         # Path Traversal
    "ldap": "CWE90",         # LDAP Injection
    "xss": "CWE79",          # Cross-Site Scripting
    "cookie": "CWE315",      # Plaintext Cookie Storage
    "null": "CWE476",        # Null Pointer Dereference
    "memory": "CWE789",      # Memory Allocation Issues
    "reflection": "CWE470",  # Unsafe Reflection
    "log": "CWE534",         # Info Exposure via Log
    "loop": "CWE606",        # Unchecked Loop Condition
    "integer": "CWE190",     # Integer Overflow
    "underflow": "CWE191",   # Integer Underflow
    "resource": "CWE400",    # Resource Exhaustion
}

# --- Extract detections ---
findings = defaultdict(set)
for res in data.get("results", []):
    fname = Path(res["path"]).name
    rule_id = res.get("check_id", "").lower()
    msg = res.get("extra", {}).get("message", "").lower()

    # Find matching CWE keywords
    mapped_cwes = [cwe for key, cwe in RULE_TO_CWE.items() if key in rule_id or key in msg]
    if mapped_cwes:
        for cwe in mapped_cwes:
            findings[fname].add(cwe)

# --- Ground truth from filename ---
ground_truth = {}
for fname in SAMPLE_DIR.glob("*.java"):
    m = re.search(r"(CWE\d+)", fname.name)
    ground_truth[fname.name] = m.group(1) if m else None

# --- Compare predictions vs truth ---
y_true, y_pred = [], []
for fname, gt_cwe in ground_truth.items():
    pred_cwes = findings.get(fname, set())
    if gt_cwe:
        y_true.append(1)
        y_pred.append(1 if any(gt_cwe in c for c in pred_cwes) else 0)
    else:
        y_true.append(0)
        y_pred.append(1 if pred_cwes else 0)

# --- Compute metrics ---
precision = precision_score(y_true, y_pred, zero_division=0)
recall = recall_score(y_true, y_pred, zero_division=0)
f1 = f1_score(y_true, y_pred, zero_division=0)

# --- Display results ---
print("\n=== Semgrep Evaluation (Mapped to CWE) ===")
print(f"Precision: {precision:.3f}")
print(f"Recall:    {recall:.3f}")
print(f"F1-score:  {f1:.3f}\n")

print("Detected vulnerabilities by file:\n")
for fname, cwes in findings.items():
    gt = ground_truth.get(fname, "-")
    print(f"{fname:70} GT:{gt or '-':8}  PRED:{list(cwes)}")
