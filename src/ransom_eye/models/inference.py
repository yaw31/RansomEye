"""Live inference with the frozen Phase 3 models (D-006, D-007).

Models are loaded only after their SHA-256 matches the frozen manifest (joblib
files are pickles: never load an unverified file). Window admission mirrors
dataset preparation: structurally absent entropy or write I/O is passed as
NaN, while a measurement failure blocks the prediction (D-002).
"""
from dataclasses import dataclass
import json
import math
from pathlib import Path

from ransom_eye.dataset.run_manifest import file_sha256
from ransom_eye.features import protocol
from ransom_eye.features.window_builder import FEATURE_NAMES

NAN_ALLOWED = ("mean_sampled_entropy", "max_process_write_io_increase")
ENTROPY_OK = ("SUCCESS", "PARTIAL", "NO_SAMPLES")


def admission_reasons(record):
    """Reasons a window cannot be scored; empty means admissible (same rule as prepare)."""
    reasons = []
    if record.get("window_ready") is not True:
        reasons.append("INCOMPLETE_HISTORY")
    if record.get("entropy_status") not in ENTROPY_OK:
        reasons.append(f"ENTROPY_STATUS_{record.get('entropy_status') or 'MISSING'}")
    if record.get("process_io_status") != "SUCCESS":
        reasons.append(f"PROCESS_IO_STATUS_{record.get('process_io_status') or 'MISSING'}")
    for key in ("process_io_poll_count", "process_io_valid_deltas"):
        if type(record.get(key)) is not int or record[key] <= 0:
            reasons.append(f"NO_{key.upper()}")
    if record.get("process_io_unavailable_measurements") != 0:
        reasons.append("NONZERO_PROCESS_IO_UNAVAILABLE_MEASUREMENTS")
    if record.get("entropy_status") == "SUCCESS" and not record.get("entropy_sample_count"):
        reasons.append("NO_ENTROPY_SAMPLE_COUNT")
    for name in FEATURE_NAMES:
        value = record.get(name)
        if value is None and name in NAN_ALLOWED:
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            reasons.append(f"INVALID_OR_MISSING_FEATURE_{name}")
        elif name == "mean_sampled_entropy" and value > 8:
            reasons.append("INVALID_OR_MISSING_FEATURE_mean_sampled_entropy")
    return reasons


@dataclass(frozen=True)
class ModelBundle:
    rf: object
    xgboost: object
    weights: dict
    features: tuple
    version: str
    manifest_sha256: str
    collection_protocol: str = protocol.LEGACY  # how its features must be measured (D-023)

    @classmethod
    def load(cls, model_dir, variant="main"):
        import joblib
        model_dir = Path(model_dir)
        manifest_path = model_dir / "model_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        spec = manifest["variants"][variant]
        if tuple(spec["features"]) != FEATURE_NAMES:
            raise ValueError("Live inference requires the six-feature schema in collector order")
        estimators = {}
        for model in ("rf", "xgboost"):
            name = f"{variant}_{model}.joblib"
            if file_sha256(model_dir / name) != manifest["model_files_sha256"][name]:
                raise ValueError(f"Model file does not match the frozen manifest: {name}")
            estimators[model] = joblib.load(model_dir / name)
        # Thread-pool start-up dominated single-window latency in Phase 3;
        # the thread count does not change predictions.
        estimators["rf"].n_jobs = 1
        manifest_sha256 = file_sha256(manifest_path)
        origin = "retrained" if manifest.get("schema") == "ransomeye-retrained-models/1" else "phase3"  # D-022
        return cls(estimators["rf"], estimators["xgboost"], dict(spec["ensemble_weights"]),
                   tuple(spec["features"]), f"{origin}-{variant}-{manifest_sha256[:12]}", manifest_sha256,
                   protocol.of_configuration(manifest))

    def warm_up(self):
        """One throw-away prediction before the monitor watches files (D-061); scores are unchanged.

        The first predict_proba does one-time library set-up: scikit-learn asks narwhals whether the input is a
        dataframe, and narwhals searches its plugins by reading every installed package's entry_points.txt. Done
        during the first scored window, those reads updated the files' last-access times, which the Windows watcher
        reports as modifications: 9 "modified" files and a false Suspicious alert after a monitor start (VM, 8 Nov).
        """
        import numpy as np
        vector = np.zeros((1, len(self.features)))
        self.rf.predict_proba(vector)
        self.xgboost.predict_proba(vector)

    def evaluate(self, record):
        """Model evidence dict for one window record; never raises on bad input."""
        import numpy as np
        reasons = admission_reasons(record)
        diagnostics = {"schema": "ransomeye-live-inference/1", "manifest_sha256": self.manifest_sha256,
                       "input_status": "INADMISSIBLE" if reasons else "ADMISSIBLE", "reason_codes": reasons,
                       "nan_features": [n for n in NAN_ALLOWED if record.get(n) is None],
                       "inference_attempted": not reasons}
        if reasons:
            return {"status": "UNAVAILABLE", "rf_probability": None, "xgboost_probability": None,
                    "ensemble_probability": None, "version": self.version, "diagnostics": diagnostics}
        vector = np.asarray([[math.nan if record[n] is None else float(record[n]) for n in self.features]])
        rf = float(self.rf.predict_proba(vector)[0, 1])
        xgb = float(self.xgboost.predict_proba(vector)[0, 1])
        ensemble = self.weights["rf"] * rf + self.weights["xgboost"] * xgb
        return {"status": "AVAILABLE", "rf_probability": rf, "xgboost_probability": xgb,
                "ensemble_probability": min(1.0, max(0.0, ensemble)), "version": self.version,
                "diagnostics": diagnostics}
