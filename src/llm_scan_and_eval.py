"""
llm_scan_and_eval_gemini_v25_localkey.py
-----------------------------------------
Hybrid Vulnerability Scanner using Google's Gemini 2.5 API

✅ Uses gemini-2.5-flash / gemini-2.5-pro / gemini-pro-latest
✅ Reads Java files from data/Juliet_Sample/
✅ Sends each file for vulnerability analysis
✅ Outputs results to results/gemini_results_v25.json
✅ Computes Precision / Recall / F1-score
✅ Stores Gemini API key locally for offline runs
"""

import os
import re
import json
import time
from tqdm import tqdm
from pathlib import Path
from sklearn.metrics import precision_score, recall_score, f1_score
import google.generativeai as genai
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Get API Key from .env
API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

if not API_KEY:
    raise RuntimeError("Gemini API key missing! Please set GEMINI_API_KEY in .env file.")

# Configure Gemini client
genai.configure(api_key=API_KEY)

# Auto-select available Gemini model
PREFERRED_MODELS = [
    "models/gemini-2.5-flash",
    "models/gemini-2.5-pro",
    "models/gemini-pro-latest",
]

available = [
    m.name for m in genai.list_models()
    if "generateContent" in m.supported_generation_methods
]
MODEL = next((m for m in PREFERRED_MODELS if m in available), available[0])
print(f"[INFO] Using Gemini model: {MODEL}")

model = genai.GenerativeModel(model_name=MODEL)

# 🧭 Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_DIR = BASE_DIR / "data" / "Juliet_Sample"
RESULTS_DIR = BASE_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_FILE = RESULTS_DIR / "gemini_results_v25.json"


# ------------------------
# PROMPT TEMPLATE
# ------------------------

PROMPT_TEMPLATE = """
You are a professional secure-code auditor.
Analyze the following Java source file and return STRICT JSON ONLY in this format:

{{
  "filename": "<filename>",
  "vulnerable": true|false,
  "cwe": "CWE123" or null,
  "confidence": 0.0–1.0,
  "explanation": "<short explanation>",
  "locations": [ {{ "line": <int>, "code": "<short snippet>" }} ]
}}

Steps:
1. Identify user-controllable inputs.
2. Identify dangerous sinks (exec, SQL, format strings, etc.).
3. Check if input is validated.
4. Decide whether it's vulnerable and map to the nearest CWE.
5. Return only valid JSON (no Markdown, no commentary).

File name: {filename}

---- CODE START ----
{code}
---- CODE END ----
"""


# ------------------------
# HELPERS
# ------------------------

def ground_truth_from_filename(fname: str):
    """Infer ground-truth CWE from Juliet filename."""
    match = re.search(r"(CWE\d+)", fname)
    if not match:
        return None
    cwe = match.group(1)
    if re.search(r"(?i)good", fname):  # skip benign examples
        return None
    return cwe


def analyze_with_gemini(fname: str, code: str):
    """Send a file to Gemini and parse the JSON response."""
    prompt = PROMPT_TEMPLATE.format(filename=fname, code=code[:4000])  # truncate long code
    for attempt in range(3):
        try:
            response = model.generate_content(prompt)
            text = response.text.strip()

            # Extract JSON portion
            start, end = text.find("{"), text.rfind("}") + 1
            candidate = text[start:end] if start >= 0 and end > start else text
            return json.loads(candidate)
        except Exception as e:
            print(f"[WARN] Attempt {attempt+1} failed for {fname}: {e}")
            time.sleep(2)

    return {
        "filename": fname,
        "vulnerable": False,
        "cwe": None,
        "confidence": 0.0,
        "explanation": "Gemini request failed or invalid JSON.",
        "locations": []
    }


# ------------------------
# MAIN PIPELINE
# ------------------------

def main():
    print(f"\n📂 Scanning folder: {SAMPLE_DIR}\n")

    if not SAMPLE_DIR.exists():
        raise FileNotFoundError(f"Sample directory not found: {SAMPLE_DIR}")
    
    files = [f for f in os.listdir(SAMPLE_DIR) if f.endswith(".java")]
    if not files:
        raise RuntimeError(f"No .java files found in {SAMPLE_DIR}")

    results = {}
    for fname in tqdm(files, desc="Scanning with Gemini"):
        fpath = SAMPLE_DIR / fname
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read()
        results[fname] = analyze_with_gemini(fname, code)
        time.sleep(0.5)

    # Save results
    with open(RESULTS_FILE, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=2)

    # Compute metrics
    y_true, y_pred = [], []
    details = []
    for fname, res in results.items():
        gt_cwe = ground_truth_from_filename(fname)
        gt_label = 1 if gt_cwe else 0
        pred_label = 1 if res.get("vulnerable") else 0
        y_true.append(gt_label)
        y_pred.append(pred_label)
        details.append((fname, gt_cwe, res.get("cwe"), res.get("vulnerable"), res.get("confidence")))

    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)

    print("\n=== Gemini 2.5 Vulnerability Detection Summary ===")
    print(f"Precision: {precision:.3f}")
    print(f"Recall:    {recall:.3f}")
    print(f"F1-score:  {f1:.3f}\n")

    print("Detected vulnerabilities:\n")
    for d in details:
        print(f"{d[0]:65}  GT:{d[1] or '-':8}  PRED:{d[2] or '-':8}  VULN:{d[3]}  CONF:{d[4]}")

    print(f"\n✅ Results saved to {RESULTS_FILE}\n")


if __name__ == "__main__":
    main()
