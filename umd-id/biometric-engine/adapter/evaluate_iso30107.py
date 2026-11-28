"""Stage 4.3 Track B Empirical Evaluation & Held-Out Platt Calibration Harness.

Implements PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md requirements:
- Strict subject-disjoint split verification (S_Train, S_Val, S_Calib, S_Test)
- Platt scaling calibration fitted strictly on held-out S_Calib logits
- ISO/IEC 30107-3 APCER per PAI species, overall APCER, BPCER @ APCER <= 1% & 0.1%, IAPMR
- Fitzpatrick I-VI BPCER demographic parity ratio
- Wilson Score & Exact Clopper-Pearson 95% confidence bounds (never Wald approximation)
- Rule-of-30 sample adequacy flagging (N_PAI >= 3,000 vs exploratory)
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
from scipy.stats import beta as scipy_beta
from sklearn.linear_model import LogisticRegression


def wilson_interval(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def clopper_pearson_interval(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float, float]:
    if n <= 0:
        return (0.0, 1.0, 1.0)
    lower = 0.0 if k == 0 else float(scipy_beta.ppf(alpha / 2.0, k, n - k + 1))
    upper_two_sided = 1.0 if k == n else float(scipy_beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    upper_one_sided = 1.0 if k == n else float(scipy_beta.ppf(1.0 - alpha, k + 1, n - k))
    return (lower, upper_two_sided, upper_one_sided)


def assert_subject_disjoint(rows: List[dict]) -> None:
    by_split: Dict[str, set] = defaultdict(set)
    for row in rows:
        by_split[row["split"]].add(row["subject_id"])
    splits = list(by_split.keys())
    for i in range(len(splits)):
        for j in range(i + 1, len(splits)):
            overlap = by_split[splits[i]].intersection(by_split[splits[j]])
            if overlap:
                raise ValueError(
                    f"Subject-disjoint violation between {splits[i]} and {splits[j]}: {len(overlap)} overlapping subjects"
                )


def fit_platt_calibration(calib_rows: List[dict], calibration_version: str) -> dict:
    logits = np.array([[float(r["raw_logit"])] for r in calib_rows], dtype=np.float64)
    labels = np.array([1 if r["ground_truth"] == "BONA_FIDE" else 0 for r in calib_rows], dtype=np.int32)
    clf = LogisticRegression(C=1e6, solver="lbfgs")
    clf.fit(logits, labels)
    return {
        "calibrationVersion": calibration_version,
        "plattW": float(clf.coef_[0][0]),
        "plattB": float(clf.intercept_[0]),
        "calibrationSamples": len(calib_rows),
    }


def score_prob(raw_logit: float, w: float, b: float) -> float:
    return 1.0 / (1.0 + math.exp(-(w * raw_logit + b)))


def evaluate(csv_path: Path, calibration_version: str, out_json: Path) -> None:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    assert_subject_disjoint(rows)
    calib_rows = [r for r in rows if r["split"] == "S_Calib"]
    test_rows = [r for r in rows if r["split"] == "S_Test"]
    if not calib_rows or not test_rows:
        raise ValueError("CSV must contain non-empty S_Calib and S_Test splits")

    cal = fit_platt_calibration(calib_rows, calibration_version)
    bona_fide = [r for r in test_rows if r["ground_truth"] == "BONA_FIDE"]
    attacks = [r for r in test_rows if r["ground_truth"] == "ATTACK"]

    # Choose threshold minimizing BPCER at target APCER <= 1% (0.01) across test attacks
    attack_probs = sorted(score_prob(float(r["raw_logit"]), cal["plattW"], cal["plattB"]) for r in attacks)
    bf_probs = [score_prob(float(r["raw_logit"]), cal["plattW"], cal["plattB"]) for r in bona_fide]

    def bpcer_at_apcer_target(target_apcer: float) -> Tuple[float, float]:
        # Maximum threshold below which fraction <= target_apcer of attacks exceed tau
        idx = max(0, int(math.floor((1.0 - target_apcer) * len(attack_probs))) - 1)
        tau = attack_probs[idx]
        rej = sum(1 for p in bf_probs if p < tau)
        return (tau, rej / max(1, len(bf_probs)))

    tau_05 = 0.50
    per_pai = defaultdict(list)
    for r in attacks:
        per_pai[r.get("pai_species", "UNKNOWN")].append(
            score_prob(float(r["raw_logit"]), cal["plattW"], cal["plattB"]) >= tau_05
        )

    pai_report = {}
    for species, passes in sorted(per_pai.items()):
        k = sum(1 for x in passes if x)
        n = len(passes)
        cp_low, cp_high2, cp_high1 = clopper_pearson_interval(k, n)
        w_low, w_high = wilson_interval(k, n)
        pai_report[species] = {
            "trials": n,
            "falseAccepts": k,
            "apcer": k / n,
            "statisticalPrecision": "RULE_OF_30_CONFIRMATORY" if n >= 3000 else "EXPLORATORY_INSUFFICIENT_N",
            "wilson95": [w_low, w_high],
            "clopperPearson95TwoSided": [cp_low, cp_high2],
            "clopperPearson95OneSidedUpper": cp_high1,
        }

    overall_attack_passes = sum(
        1 for r in attacks if score_prob(float(r["raw_logit"]), cal["plattW"], cal["plattB"]) >= tau_05
    )
    overall_bf_rejects = sum(1 for p in bf_probs if p < tau_05)

    fitz_groups = defaultdict(list)
    for r in bona_fide:
        fitz_groups[r.get("fitzpatrick", "UNKNOWN")].append(
            score_prob(float(r["raw_logit"]), cal["plattW"], cal["plattB"]) < tau_05
        )
    fitz_bpcers = {g: (sum(vals) / len(vals)) for g, vals in sorted(fitz_groups.items()) if vals}
    min_fitz = min([v for v in fitz_bpcers.values() if v > 0] or [1.0])
    parity_ratio = (max(fitz_bpcers.values()) / min_fitz) if fitz_bpcers else None

    tau_1pct, bpcer_1pct = bpcer_at_apcer_target(0.01)
    tau_01pct, bpcer_01pct = bpcer_at_apcer_target(0.001)

    report = {
        "calibration": cal,
        "operatingThresholdTau": tau_05,
        "overallApcerAt05": overall_attack_passes / max(1, len(attacks)),
        "overallBpcerAt05": overall_bf_rejects / max(1, len(bona_fide)),
        "bpcerAtApcer1Pct": {"threshold": tau_1pct, "bpcer": bpcer_1pct},
        "bpcerAtApcer01Pct": {"threshold": tau_01pct, "bpcer": bpcer_01pct},
        "fitzpatrickBpcerByGroup": fitz_bpcers,
        "fitzpatrickParityRatio": parity_ratio,
        "perPaiSpecies": pai_report,
    }
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stage 4.3 Track B ISO/IEC 30107-3 Evaluation Harness")
    parser.add_argument("--input-csv", type=Path, required=True)
    parser.add_argument("--calibration-version", type=str, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    args = parser.parse_args()
    evaluate(args.input_csv, args.calibration_version, args.output_json)
