"""Bundled zero-dependency deterministic Civil & Physical AI Evaluation Harness (v3.1).

Evaluates Vision-Language Models (VLMs) and AEC Reasoning Agents on:
  - Track A (`qaqc_causal_closure`): Before-defect -> post-remediation closure & defect taxonomy
  - Track B (`cad_rfi_reasoning`):   Constructability RFI root-cause & quantitative spec-delta recall
"""
from __future__ import annotations

import importlib.resources
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_OPEN_TASKS_PATH = Path(__file__).resolve().parent / "data" / "benchmark_tasks_open.jsonl"


def _parse_jsonl_text(raw_text: str, source_name: str = "benchmark_tasks_open.jsonl") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for lineno, raw in enumerate(raw_text.splitlines(), start=1):
        s = raw.strip()
        if not s:
            continue
        try:
            rows.append(json.loads(s))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON at {source_name}:{lineno}: {exc}") from exc
    return rows


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return _parse_jsonl_text(path.read_text(encoding="utf-8"), path.name)


def load_open_tasks(track: str | None = None) -> list[dict[str, Any]]:
    if DEFAULT_OPEN_TASKS_PATH.is_file():
        tasks = load_jsonl(DEFAULT_OPEN_TASKS_PATH)
    else:
        raw_text = importlib.resources.files("sitepulse_scrub.data").joinpath("benchmark_tasks_open.jsonl").read_text(encoding="utf-8")
        tasks = _parse_jsonl_text(raw_text)
    if track:
        return [t for t in tasks if t.get("track") == track]
    return tasks


def _normalize_token(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def score_qaqc_task(task: dict[str, Any], pred: dict[str, Any] | None) -> dict[str, Any]:
    gt = task["ground_truth"]
    if not pred:
        return {
            "task_id": task["task_id"],
            "track": "qaqc_causal_closure",
            "answered": False,
            "closure_correct": False,
            "trade_correct": False,
            "defect_f1": 0.0,
            "spec_recall": 0.0,
            "composite_score": 0.0,
        }

    closure_correct = bool(pred.get("remediation_passed")) == bool(gt["remediation_passed"])
    trade_correct = _normalize_token(str(pred.get("trade", ""))) == _normalize_token(gt["trade"])

    gt_classes = {_normalize_token(c) for c in gt.get("defect_classes", []) if c}
    pred_classes = {_normalize_token(c) for c in pred.get("defect_classes", []) if c}
    if not gt_classes and not pred_classes:
        defect_f1 = 1.0
    elif not gt_classes or not pred_classes:
        defect_f1 = 0.0
    else:
        tp = len(gt_classes & pred_classes)
        prec = tp / len(pred_classes)
        rec = tp / len(gt_classes)
        defect_f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    reasoning_norm = (str(pred.get("reasoning_en", "")) + " " + str(pred.get("reasoning_zh", ""))).lower()
    req_concepts = gt.get("required_concepts", [])
    matched_concepts = sum(
        1 for group in req_concepts if any(a.lower() in reasoning_norm for a in (group if isinstance(group, list) else [group]))
    )
    spec_recall = (matched_concepts / len(req_concepts)) if req_concepts else 1.0

    hallucination_penalty = 0.25 if re.search(r"\b2[1-5]\.\d{3,}\b|@|\b09\d{8}\b", reasoning_norm) else 0.0
    composite = max(
        0.0,
        0.35 * float(closure_correct)
        + 0.20 * float(trade_correct)
        + 0.25 * defect_f1
        + 0.20 * spec_recall
        - hallucination_penalty,
    )
    return {
        "task_id": task["task_id"],
        "track": "qaqc_causal_closure",
        "answered": True,
        "closure_correct": closure_correct,
        "trade_correct": trade_correct,
        "defect_f1": round(defect_f1, 4),
        "spec_recall": round(spec_recall, 4),
        "hallucination_penalty": hallucination_penalty,
        "composite_score": round(composite, 4),
    }


def score_cad_rfi_task(task: dict[str, Any], pred: dict[str, Any] | None) -> dict[str, Any]:
    gt = task["ground_truth"]
    if not pred:
        return {
            "task_id": task["task_id"],
            "track": "cad_rfi_reasoning",
            "answered": False,
            "discipline_correct": False,
            "root_cause_recall": 0.0,
            "spec_delta_recall": 0.0,
            "numeric_spec_exact": 0.0,
            "composite_score": 0.0,
        }

    disc_correct = _normalize_token(str(pred.get("discipline", ""))) == _normalize_token(gt["discipline"])
    cause_txt = (str(pred.get("root_cause_en", "")) + " " + str(pred.get("root_cause_zh", ""))).lower()
    change_txt = (str(pred.get("design_change_en", "")) + " " + str(pred.get("design_change_zh", ""))).lower()
    combined = cause_txt + " " + change_txt

    def group_recall(groups: list[Any], haystack: str) -> float:
        if not groups:
            return 1.0
        hits = sum(
            1 for g in groups if any(str(a).lower() in haystack for a in (g if isinstance(g, list) else [g]))
        )
        return hits / len(groups)

    root_recall = group_recall(gt.get("root_cause_concepts", []), cause_txt)
    delta_recall = group_recall(gt.get("design_change_concepts", []), change_txt)
    numeric_recall = group_recall(gt.get("critical_numeric_specs", []), combined)
    composite = 0.15 * float(disc_correct) + 0.25 * root_recall + 0.30 * delta_recall + 0.30 * numeric_recall
    return {
        "task_id": task["task_id"],
        "track": "cad_rfi_reasoning",
        "answered": True,
        "discipline_correct": disc_correct,
        "root_cause_recall": round(root_recall, 4),
        "spec_delta_recall": round(delta_recall, 4),
        "numeric_spec_exact": round(numeric_recall, 4),
        "composite_score": round(composite, 4),
    }


def evaluate_predictions(
    tasks: list[dict[str, Any]],
    preds_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    per_task: list[dict[str, Any]] = []
    by_track: dict[str, list[float]] = defaultdict(list)

    for task in tasks:
        pred = preds_by_id.get(task["task_id"])
        if task["track"] == "qaqc_causal_closure":
            res = score_qaqc_task(task, pred)
        elif task["track"] == "cad_rfi_reasoning":
            res = score_cad_rfi_task(task, pred)
        else:
            raise ValueError(f"Unsupported track: {task['track']}")
        per_task.append(res)
        by_track[task["track"]].append(res["composite_score"])

    track_summary = {
        tr: {"task_count": len(sc), "mean_score": round(sum(sc) / len(sc), 4) if sc else 0.0}
        for tr, sc in by_track.items()
    }
    all_scores = [r["composite_score"] for r in per_task]
    overall = round(sum(all_scores) / len(all_scores), 4) if all_scores else 0.0
    return {
        "harness_version": "3.1.0-open",
        "brand": "SitePulse by INLUX",
        "total_tasks": len(tasks),
        "answered_tasks": sum(1 for r in per_task if r["answered"]),
        "overall_score": overall,
        "tracks": track_summary,
        "results": per_task,
    }


def run_demo_benchmark(tasks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    tlist = tasks if tasks is not None else load_open_tasks()
    naive_preds: dict[str, dict[str, Any]] = {}
    oracle_preds: dict[str, dict[str, Any]] = {}
    for task in tlist:
        gt = task["ground_truth"]
        if task["track"] == "qaqc_causal_closure":
            concepts = " ".join(g[0] if isinstance(g, list) else g for g in gt.get("required_concepts", []))
            oracle_preds[task["task_id"]] = {
                "task_id": task["task_id"],
                "remediation_passed": gt["remediation_passed"],
                "trade": gt["trade"],
                "defect_classes": gt.get("defect_classes", []),
                "reasoning_en": concepts,
            }
            naive_preds[task["task_id"]] = {
                "task_id": task["task_id"],
                "remediation_passed": True,
                "trade": "site_general_qaqc",
                "defect_classes": ["safety_hazard"],
                "reasoning_en": "Construction site issue was fixed after inspection.",
            }
        else:
            rc = " ".join(g[0] if isinstance(g, list) else g for g in gt.get("root_cause_concepts", []))
            dc = " ".join(g[0] if isinstance(g, list) else g for g in gt.get("design_change_concepts", []))
            ns = " ".join(g[0] if isinstance(g, list) else g for g in gt.get("critical_numeric_specs", []))
            oracle_preds[task["task_id"]] = {
                "task_id": task["task_id"],
                "discipline": gt["discipline"],
                "root_cause_en": rc,
                "design_change_en": f"{dc} {ns}".strip(),
            }
            naive_preds[task["task_id"]] = {
                "task_id": task["task_id"],
                "discipline": "structural_civil",
                "root_cause_en": "Drawing lacked construction details during field review.",
                "design_change_en": "Updated drawing details for installation.",
            }
    naive_rep = evaluate_predictions(tlist, naive_preds)
    oracle_rep = evaluate_predictions(tlist, oracle_preds)
    return {
        "mode": "DEMO_SMOKE_TEST",
        "tasks_loaded": len(tlist),
        "naive_generic_vlm_score": naive_rep["overall_score"],
        "oracle_reference_score": oracle_rep["overall_score"],
        "naive_tracks": naive_rep["tracks"],
        "oracle_tracks": oracle_rep["tracks"],
    }
