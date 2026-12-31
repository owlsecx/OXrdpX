from __future__ import annotations

from .presence import path_is_dir
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .checks_vnc import check_perms
from .colours import C
from .context import Ctx
from .discovery import _AUDITORS, expand_input
from .doc import Doc
from .identity import __version__
from .rules import finding
from .severity import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .ui import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.texts and not d.read_errors:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("ORX-072", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.product, d.product)
    if d.texts:
        fn, sfn = _AUDITORS[d.product]
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("ORX-080", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        try:
            ff.extend(check_perms(d))
        except Exception as e:
            ff.append(finding("ORX-080", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("ORX-070", file=d.display,
                          evidence=role + ", " + str(len(d.paths)) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.paths[0]) if len(d.paths) == 1 else str(d.paths[0].parent),
        "kind": d.product, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for product in PRODUCTS:
        files: List[Path] = []
        for p in targets.get(product, []):
            if path_is_dir(p):
                files.extend(expand_input(p, product))
            else:
                files.append(p)
        for f in files:
            reports.append(audit_doc(Doc(product, [f], ctx, ctx.display(f)).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OXrdpX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
