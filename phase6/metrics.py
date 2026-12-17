"""Statistical Evaluation, Calibration (Brier / ECE), Profiling & SQLite Persistence."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import tracemalloc
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Optional, Sequence

from core.policy_guard import utc_now_iso
from phase6.config import BENCHMARK_TARGETS

try:
    import psutil  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    psutil = None

try:
    import numpy as np  # type: ignore[import-untyped]
    from sklearn.calibration import calibration_curve as _sk_cal_curve  # type: ignore[import-untyped]
    from sklearn.metrics import brier_score_loss as _sk_brier  # type: ignore[import-untyped]
    HAS_SKLEARN = True
except ImportError:  # pragma: no cover
    np = None
    _sk_cal_curve = None
    _sk_brier = None
    HAS_SKLEARN = False


@dataclass(frozen=True)
class ClassificationMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    fnr: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "fpr": round(self.fpr, 4),
            "fnr": round(self.fnr, 4),
        }


def compute_classification_metrics(
    y_true: Sequence[int | bool],
    y_pred: Sequence[int | bool],
) -> ClassificationMetrics:
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have equal length")
    tp = fp = tn = fn = 0
    for yt, yp in zip(y_true, y_pred):
        t = bool(yt)
        p = bool(yp)
        if t and p:
            tp += 1
        elif (not t) and p:
            fp += 1
        elif (not t) and (not p):
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    return ClassificationMetrics(
        tp=tp, fp=fp, tn=tn, fn=fn,
        precision=precision, recall=recall, f1=f1, fpr=fpr, fnr=fnr,
    )


def compute_brier_score(probs: Sequence[float], y_true: Sequence[int | bool]) -> float:
    """Compute Brier score = (1/N) * sum((p_i - y_i)^2) using scikit-learn when available."""
    if not probs or len(probs) != len(y_true):
        raise ValueError("probs and y_true must be non-empty and equal length")
    p_clean = [max(0.0, min(1.0, float(p))) for p in probs]
    y_clean = [1 if bool(y) else 0 for y in y_true]
    if HAS_SKLEARN and _sk_brier is not None:
        return round(float(_sk_brier(y_clean, p_clean)), 6)
    val = sum((p - y) ** 2 for p, y in zip(p_clean, y_clean)) / len(p_clean)
    return round(float(val), 6)


def compute_calibration_curve(
    probs: Sequence[float],
    y_true: Sequence[int | bool],
    *,
    n_bins: int = 5,
) -> dict[str, Any]:
    """Compute calibration curve bins and Expected Calibration Error (ECE)."""
    if not probs or len(probs) != len(y_true):
        return {"bins": [], "ece": 0.0, "backend": "none"}

    p_clean = [max(0.0, min(1.0, float(p))) for p in probs]
    y_clean = [1 if bool(y) else 0 for y in y_true]

    bins_out: list[dict[str, Any]] = []
    edges = [i / n_bins for i in range(n_bins + 1)]
    ece = 0.0
    n_total = len(p_clean)

    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        idxs = [
            i for i, p in enumerate(p_clean)
            if (lo <= p <= hi if b == n_bins - 1 else lo <= p < hi)
        ]
        if not idxs:
            continue
        mean_pred = sum(p_clean[i] for i in idxs) / len(idxs)
        frac_pos = sum(y_clean[i] for i in idxs) / len(idxs)
        ece += (len(idxs) / n_total) * abs(frac_pos - mean_pred)
        bins_out.append({
            "bin_range": [round(lo, 2), round(hi, 2)],
            "count": len(idxs),
            "mean_predicted_prob": round(mean_pred, 4),
            "empirical_positive_rate": round(frac_pos, 4),
        })

    backend = "pure_python"
    if HAS_SKLEARN and _sk_cal_curve is not None and np is not None:
        try:
            frac_sk, mean_sk = _sk_cal_curve(
                np.asarray(y_clean), np.asarray(p_clean), n_bins=n_bins, strategy="uniform"
            )
            backend = "scikit-learn"
            sk_points = [
                {"mean_predicted_prob": round(float(mp), 4), "empirical_positive_rate": round(float(fp), 4)}
                for fp, mp in zip(frac_sk, mean_sk)
            ]
            return {"bins": bins_out, "sklearn_curve": sk_points, "ece": round(ece, 4), "backend": backend}
        except Exception:
            pass

    return {"bins": bins_out, "ece": round(ece, 4), "backend": backend}


def evaluate_target(metric_name: str, value: float) -> Optional[bool]:
    spec = BENCHMARK_TARGETS.get(metric_name)
    if not spec:
        return None
    op = str(spec["op"])
    tgt = float(spec["target"])
    if op == ">=":
        return value >= tgt
    if op == "<=":
        return value <= tgt
    if op == "<":
        return value < tgt
    if op == ">":
        return value > tgt
    return None


def current_rss_mb() -> float:
    if psutil is not None:
        try:
            return round(psutil.Process().memory_info().rss / (1024.0 * 1024.0), 2)
        except Exception:
            pass
    if tracemalloc.is_tracing():
        _cur, peak = tracemalloc.get_traced_memory()
        return round(peak / (1024.0 * 1024.0), 2)
    return 0.0


@dataclass
class ProfileSnapshot:
    wall_clock_sec: float = 0.0
    start_ram_mb: float = 0.0
    peak_ram_mb: float = 0.0
    profiler_backend: str = "psutil" if psutil is not None else "tracemalloc"


@contextmanager
def profile_execution() -> Iterator[ProfileSnapshot]:
    snap = ProfileSnapshot()
    started_trace = False
    if psutil is None and not tracemalloc.is_tracing():
        tracemalloc.start()
        started_trace = True
    snap.start_ram_mb = current_rss_mb()
    t0 = time.perf_counter()
    try:
        yield snap
    finally:
        snap.wall_clock_sec = round(time.perf_counter() - t0, 4)
        end_mb = current_rss_mb()
        snap.peak_ram_mb = round(max(snap.start_ram_mb, end_mb), 2)
        if started_trace:
            tracemalloc.stop()


def make_eval_run_id(eval_mode: str, dataset_version: str, salt: str = "") -> str:
    stamp = utc_now_iso()
    digest = hashlib.sha256(f"{eval_mode}:{dataset_version}:{stamp}:{salt}".encode("utf-8")).hexdigest()[:14]
    return f"eval_{digest}"


def make_eval_metric_id(eval_run_id: str, module: str, metric_name: str) -> str:
    digest = hashlib.sha256(f"{eval_run_id}:{module}:{metric_name}".encode("utf-8")).hexdigest()[:16]
    return f"em_{digest}"


def persist_eval_run(
    conn: sqlite3.Connection,
    *,
    eval_mode: str,
    dataset_version: str,
    model_config: dict[str, Any],
    wall_clock_sec: float,
    peak_ram_mb: float,
    metrics: Sequence[dict[str, Any]],
    run_id: Optional[str] = None,
) -> str:
    """Persist an evaluation run and its metrics into `eval_runs` and `eval_metrics`."""
    rid = run_id or make_eval_run_id(eval_mode, dataset_version, str(len(metrics)))
    now = utc_now_iso()
    conn.execute(
        """
        INSERT OR REPLACE INTO eval_runs (
            id, eval_mode, dataset_version, model_config_json,
            wall_clock_sec, peak_ram_mb, executed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (rid, eval_mode, dataset_version, json.dumps(model_config), float(wall_clock_sec), float(peak_ram_mb), now),
    )
    for m in metrics:
        mid = make_eval_metric_id(rid, m["module"], m["metric_name"])
        conn.execute(
            """
            INSERT OR REPLACE INTO eval_metrics (
                id, eval_run_id, module, metric_name, metric_value, baseline_value, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mid,
                rid,
                m["module"],
                m["metric_name"],
                round(float(m["metric_value"]), 6),
                round(float(m["baseline_value"]), 6) if m.get("baseline_value") is not None else None,
                m.get("notes"),
            ),
        )
    conn.commit()
    return rid
