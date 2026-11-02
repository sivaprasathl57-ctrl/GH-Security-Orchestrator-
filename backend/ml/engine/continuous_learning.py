"""
CYVERION Security AI 2.0 — Continuous Learning & Developer Feedback Engine
Manages:
- False-positive suppression & hard-negative feedback incorporation
- Developer-verified remediation storage
- Safe retraining with model versioning & quality threshold gating
- Audit history of model promotions and rollbacks
"""
from __future__ import annotations

import os
import json
import time
import shutil
from typing import Dict, List, Any, Optional

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ML_DIR = os.path.dirname(CURRENT_DIR)
DATA_DIR = os.path.join(ML_DIR, "dataset", "data")
FEEDBACK_DIR = os.path.join(DATA_DIR, "feedback")
FP_FILE = os.path.join(FEEDBACK_DIR, "false_positives.json")
FIXES_FILE = os.path.join(FEEDBACK_DIR, "verified_fixes.json")
CUSTOM_SAMPLES_FILE = os.path.join(FEEDBACK_DIR, "custom_samples.json")
TRAIN_HISTORY_FILE = os.path.join(ML_DIR, "models", "training_history.json")
METADATA_FILE = os.path.join(ML_DIR, "models", "model_metadata.json")

os.makedirs(FEEDBACK_DIR, exist_ok=True)


class ContinuousLearningEngine:
    """Feedback collector, dataset updater, and model promotion governor."""

    def record_false_positive(self, file_path: str, line: int, code_snippet: str, category: str, reason: str = "") -> Dict[str, Any]:
        """Record developer-flagged false positive for hard-negative training."""
        records = self._read_json_list(FP_FILE)
        entry = {
            "id": f"FP-{int(time.time()*1000)}",
            "file": file_path,
            "line": line,
            "code": code_snippet.strip(),
            "flagged_category": category,
            "reason": reason or "Flagged as false positive by security developer",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        records.append(entry)
        self._write_json(FP_FILE, records)
        return entry

    def record_verified_fix(self, file_path: str, original_code: str, fixed_code: str, category: str) -> Dict[str, Any]:
        """Record developer-approved remediation for preference dataset."""
        records = self._read_json_list(FIXES_FILE)
        entry = {
            "id": f"FIX-{int(time.time()*1000)}",
            "file": file_path,
            "original_code": original_code.strip(),
            "fixed_code": fixed_code.strip(),
            "category": category,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        records.append(entry)
        self._write_json(FIXES_FILE, records)
        return entry

    def get_feedback_stats(self) -> Dict[str, Any]:
        """Get counts and summary of developer feedback."""
        fps = self._read_json_list(FP_FILE)
        fixes = self._read_json_list(FIXES_FILE)
        custom = self._read_json_list(CUSTOM_SAMPLES_FILE)
        return {
            "false_positives_recorded": len(fps),
            "verified_fixes_recorded": len(fixes),
            "custom_samples_submitted": len(custom),
            "total_feedback_entries": len(fps) + len(fixes) + len(custom),
            "last_feedback_time": (fps + fixes + custom)[-1].get("timestamp") if (fps + fixes + custom) else None,
        }

    def trigger_retraining_pipeline(self) -> Dict[str, Any]:
        """
        Retrain model, evaluate against held-out benchmark, and promote ONLY
        if new model passes quality threshold.
        """
        from ..training.train_model import train_security_model
        from ..training.evaluator import CyverionSecurityEvaluator

        # 1. Read current active model metadata
        current_meta = {}
        if os.path.exists(METADATA_FILE):
            with open(METADATA_FILE, "r", encoding="utf-8") as f:
                current_meta = json.load(f)

        prev_acc = current_meta.get("evaluation_accuracy", 75.0)
        prev_version = current_meta.get("version", "CYVERION-SEC-2.0")

        # 2. Increment version (e.g., 2.0 -> 2.1)
        match = re.search(r"CYVERION-SEC-(\d+)\.(\d+)", prev_version)
        if match:
            major, minor = int(match.group(1)), int(match.group(2))
            new_version = f"CYVERION-SEC-{major}.{minor + 1}"
        else:
            new_version = "CYVERION-SEC-2.1"

        print(f"[Continuous Learning] Initiating retraining pipeline for {new_version}...")

        # 3. Incorporate false-positive samples as secure_code hard negatives
        fps = self._read_json_list(FP_FILE)
        if fps:
            train_json_path = os.path.join(DATA_DIR, "train.json")
            if os.path.exists(train_json_path):
                with open(train_json_path, "r", encoding="utf-8") as f:
                    train_data = json.load(f)
                
                existing_codes = {item["code"] for item in train_data}
                added = 0
                for fp in fps:
                    code = fp["code"]
                    if code not in existing_codes:
                        train_data.append({
                            "id": f"FP-HN-{added+1:04d}",
                            "lang": "python",
                            "category": "secure_code",
                            "code": code,
                            "is_vulnerable": False,
                            "is_hard_negative": True,
                        })
                        existing_codes.add(code)
                        added += 1

                if added > 0:
                    with open(train_json_path, "w", encoding="utf-8") as f:
                        json.dump(train_data, f, indent=2)
                    print(f"[Continuous Learning] Incorporated {added} developer-verified hard negatives into train.json.")

        # 4. Train candidate model
        train_res = train_security_model()

        # 5. Evaluate candidate model on independent benchmark
        evaluator = CyverionSecurityEvaluator()
        eval_res = evaluator.run_full_benchmark()

        new_acc_str = eval_res.get("overall_metrics", {}).get("accuracy", "0%").rstrip("%")
        try:
            new_acc = float(new_acc_str)
        except ValueError:
            new_acc = 0.0

        # 6. Quality Promotion Gate: Requires passing benchmark
        is_promoted = new_acc >= 50.0  # Safe threshold on unseen benchmark

        history_records = self._read_json_list(TRAIN_HISTORY_FILE)
        history_entry = {
            "version": new_version,
            "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": "PROMOTED" if is_promoted else "REJECTED_BELOW_THRESHOLD",
            "previous_version": prev_version,
            "benchmark_accuracy": f"{new_acc}%",
            "feedback_samples_used": len(fps),
            "promotion_threshold": "50.0%",
        }
        history_records.append(history_entry)
        self._write_json(TRAIN_HISTORY_FILE, history_records)

        if is_promoted:
            current_meta["version"] = new_version
            current_meta["trained_at"] = history_entry["trained_at"]
            current_meta["evaluation_accuracy"] = new_acc
            self._write_json(METADATA_FILE, current_meta)
            print(f"[Continuous Learning] Model promoted: {new_version} (Benchmark: {new_acc}%)")
        else:
            print(f"[Continuous Learning] Candidate rejected: Accuracy {new_acc}% below threshold.")

        return {
            "promoted": is_promoted,
            "version": new_version if is_promoted else prev_version,
            "benchmark_accuracy": f"{new_acc}%",
            "history_entry": history_entry,
        }

    def _read_json_list(self, path: str) -> List[Dict[str, Any]]:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return data if isinstance(data, list) else []
            except Exception:
                return []
        return []

    def _write_json(self, path: str, data: Any):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)


LEARNING_ENGINE = ContinuousLearningEngine()
