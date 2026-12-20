#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
  DRONE APK RESEARCH PIPELINE (v3 — conservative)
================================================================================
  This is a *conservative research* pipeline. It performs detection on every
  APK, but only applies patches that are sound and mechanically verifiable.
  Anything that cannot be rewritten with a provably-correct, method-scoped
  smali transformation is reported as DETECTION-ONLY and is never counted as
  an applied patch. In particular:

    • Opaque predicates, section 3/5 native findings and most MBA source
      findings are detection-only unless a sound rewrite exists.
    • String-decryption findings (fill-array-data / new-array loops) are
      detection-only — the unsafe const-string replacement is disabled.
    • CFF constant-dispatch folding supports packed-switch only; sparse-switch
      remains detection-only.
    • Native AArch64 patching requires a valid, aligned branch target and a
      matching ELF architecture; otherwise it is detection-only.

  Architecture (in order of execution):
  ──────────────────────────────────────────────────────────────────────────────
  Stage 1 │ Androguard   │ Parse APK, analyse DEX bytecode, build CFGs
  Stage 2 │ Z3 SMT       │ Prove opaque predicates + solve string encryption
           │              │ in DEX bytecode (constant propagation → UNSAT)
  Stage 3 │ Triton+LIEF  │ ARM64 .so symbolic execution, build Z3 ASTs per
           │              │ branch, detect + verified native patches
  Stage 4 │ OLLVM/MBA    │ Pattern catalogue (OLLVM, Tigress, AppGuard, R8)
           │              │ matched against Androguard source + Triton ASTs
  Stage 5 │ Z3 unknown   │ Universal-equivalence / constant-expression
           │              │ proofs on Triton ASTs for novel patterns
  ──────────────────────────────────────────────────────────────────────────────
  Output:
    • Conservatively rebuilt APK (only sound, verified smali/native patches)
    • Per-APK HTML       (CFG before/after, CC, node/edge ratios, timings,
                          explicit valid/unavailable flags)
    • Master HTML + master_results.jsonl + master_results.csv
    • SQLite DB          (progress tracking, config hashing, resume support)
    • results.json / run_metadata.json
================================================================================
  Usage:
    python3 run_pipeline_FINAL_v3_research.py \
        --input-dir ./apks --output-dir ./out --db ./out/pipeline.db

  All paths, the manifest, group column, run id, resume/force behaviour and
  rebuilding can be configured from the CLI (see --help).
================================================================================
"""

import os, sys, re, json, time, math, shutil, hashlib, logging, argparse, csv
import sqlite3, zipfile, subprocess, traceback, base64
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Set

# ── Silence noisy third-party loggers ─────────────────────────────────────────
for _lg in ["androguard", "triton", "lief"]:
    logging.getLogger(_lg).setLevel(logging.ERROR)
import warnings
warnings.filterwarnings("ignore")

# ── Pipeline logger ────────────────────────────────────────────────────────────
# Import-time logging must not create files; main() attaches a run-scoped
# FileHandler when --log-file is supplied.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("pipeline")

CODE_VERSION = "v3-research-conservative-1"

# ══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════
# Defaults are intentionally cwd-relative; main() overwrites these from the
# CLI (--input-dir / --output-dir / --db). Hardcoded machine paths removed.
APK_DIR    = Path(os.environ.get("PIPELINE_INPUT_DIR", str(Path.cwd())))
OUTPUT_DIR = Path(os.environ.get("PIPELINE_OUTPUT_DIR",
                                 str(Path.cwd() / "pipeline_output")))
DB_PATH    = Path(os.environ.get("PIPELINE_DB",
                                 str(OUTPUT_DIR / "pipeline_progress.db")))
MANIFEST_PATH: Optional[Path] = None
RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")

# ── MODIFICATION (method-selection architecture) ──────────────────────────
# MAX_METHODS (hard "first N methods" cutoff) has been REMOVED. Every method
# returned by dx.get_methods() is now scanned. In its place we use a
# lightweight suspiciousness-scoring pass (see "LIGHTWEIGHT METHOD SCREENING"
# below) to decide which methods are worth the expensive Z3/Triton stages.
# SUSPICION_SCORE_THRESHOLD : methods scoring >= this go to full Z3 analysis.
# MAX_DEEP_ANALYSIS_METHODS : hard safety cap on how many methods can enter
#                             the expensive stage, regardless of how many
#                             clear the threshold (protects worst-case
#                             runtime on adversarial/pathological APKs).
SUSPICION_SCORE_THRESHOLD = 4
MAX_DEEP_ANALYSIS_METHODS = 6000
MAX_SO_FILES = 5     # max .so files extracted per APK
MAX_SO_FUNCS = 10    # max functions symbolically executed per .so
MAX_SO_STEPS = 300

XAMARIN_MARKERS = {'libmonodroid.so', 'libmonosgen-2.0.so', 'libxamarin-app.so'}
DRONE_SO_KEYWORDS = ['dji', 'fly', 'pilot', 'air', 'drone', 'flight', 'guard', 'safe', 'mop', 'map']

# ── CONFIG ────────────────────────────────────────────────────────────────────
# Populated/refreshed by main() from argparse. The hash captures every setting
# that can change detection/patch/rebuild semantics so that resuming across a
# different configuration does not silently reuse stale results.
CONFIG: Dict = {
    "input_dir": str(APK_DIR),
    "output_dir": str(OUTPUT_DIR),
    "db": str(DB_PATH),
    "manifest": "",
    "group_column": "group",
    "run_id": RUN_ID,
    "resume": False,
    "force": False,
    "no_rebuild": False,
    "limit": 0,
    "log_file": "",
    "suspicion_score_threshold": SUSPICION_SCORE_THRESHOLD,
    "max_deep_analysis_methods": MAX_DEEP_ANALYSIS_METHODS,
    "max_so_files": MAX_SO_FILES,
    "max_so_funcs": MAX_SO_FUNCS,
    "max_so_steps": MAX_SO_STEPS,
}
CONFIG_HASH = ""


def compute_config_hash(config: Dict) -> str:
    """Deterministic SHA-256 over the semantically relevant config."""
    relevant = {
        k: config.get(k) for k in (
            "input_dir", "output_dir", "db", "manifest", "group_column",
            "no_rebuild", "limit", "suspicion_score_threshold",
            "max_deep_analysis_methods", "max_so_files", "max_so_funcs",
            "max_so_steps", "code_version",
        )
    }
    blob = json.dumps(relevant, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def is_xamarin_apk(apk_path: Path) -> bool:
    try:
        import zipfile
        with zipfile.ZipFile(apk_path) as z:
            names = {Path(n).name for n in z.namelist()}
            return bool(names & XAMARIN_MARKERS)
    except Exception:
        return False

def is_drone_so(name: str) -> bool:
    n = name.lower()
    return any(k in n for k in DRONE_SO_KEYWORDS)
   # max Triton execution steps per function

# ══════════════════════════════════════════════════════════════════════════════
#  DATABASE  (progress tracking + resume)
# ══════════════════════════════════════════════════════════════════════════════
def init_db(path: Path) -> sqlite3.Connection:
    logger.info(f"DB PATH: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            hash        TEXT PRIMARY KEY,
            name        TEXT,
            status      TEXT,
            started     TEXT,
            finished    TEXT,
            elapsed     REAL,
            report      TEXT,
            config_hash TEXT,
            code_version TEXT,
            output_hash TEXT
        )""")
    # Safe migration for DBs created by v2 (which lacked these columns).
    existing = {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
    for col, typ in (
        ("config_hash", "TEXT"),
        ("code_version", "TEXT"),
        ("status", "TEXT"),
        ("started", "TEXT"),
        ("finished", "TEXT"),
        ("elapsed", "REAL"),
        ("report", "TEXT"),
        ("output_hash", "TEXT"),
    ):
        if col not in existing:
            try:
                conn.execute(f"ALTER TABLE runs ADD COLUMN {col} {typ}")
            except sqlite3.OperationalError:
                pass
    conn.commit()
    return conn


def apk_hash(path: Path) -> str:
    """Full SHA-256 of the input APK bytes (never truncated)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def db_mark(conn, h, name, status="running", elapsed=0.0, report="",
            config_hash=None, output_hash=None, started=None):
    now = datetime.now().isoformat()
    ch = CONFIG_HASH if config_hash is None else config_hash
    started_ts = started or now
    conn.execute("""
        INSERT INTO runs
            (hash, name, status, started, finished, elapsed, report,
             config_hash, code_version, output_hash)
        VALUES (?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(hash) DO UPDATE SET
            name=excluded.name,
            status=excluded.status,
            finished=excluded.finished,
            elapsed=excluded.elapsed,
            report=excluded.report,
            config_hash=excluded.config_hash,
            code_version=excluded.code_version,
            output_hash=excluded.output_hash
    """, (h, name, status, started_ts, now, elapsed, report,
          ch, CODE_VERSION, output_hash or ""))
    conn.commit()


def db_done(conn, h, config_hash=None, expected_outputs=None) -> bool:
    """Only skip when the prior run was a *valid* v3 completion.

    Plain 'done' (v2) is never trusted, and the config hash must match so a
    changed configuration re-runs the APK. Expected outputs must also exist.
    """
    try:
        r = conn.execute(
            "SELECT status, config_hash FROM runs WHERE hash=?", (h,)
        ).fetchone()
    except sqlite3.Error:
        return False
    if not r:
        return False
    status, stored_config_hash = r[0], r[1]
    if status not in ("done_valid", "done_detection_only"):
        return False
    if config_hash is not None and stored_config_hash != config_hash:
        return False
    if expected_outputs:
        for p in expected_outputs:
            if p and not Path(p).exists():
                return False
    return True

# ══════════════════════════════════════════════════════════════════════════════
#  STAGE 4 — OLLVM/MBA PATTERN CATALOGUE
#  Sources: OLLVM, Tigress, AppGuard/DJI, ProGuard/R8
#  Each pattern has:
#    regex    — syntactic match on Androguard decompiled source / Triton AST str
#    z3_obf   — Z3 BitVec expression for the obfuscated form
#    z3_simp  — Z3 BitVec expression for the simplified equivalent
#    replace  — string substitution to apply in smali source
# ══════════════════════════════════════════════════════════════════════════════
def _bv0(b):
    from z3 import BitVecVal; return BitVecVal(0, b)
def _bv1(b):
    from z3 import BitVecVal; return BitVecVal(1, b)
def _bvn1(b):
    from z3 import BitVecVal; return BitVecVal(-1, b)

MBA_CATALOGUE: List[Dict] = [
    # ── OLLVM ────────────────────────────────────────────────────────────────
    {
        "name":    "OLLVM_add_xor_and",
        "source":  "OLLVM",
        "regex":   r'\((\w+)\s*\^\s*(\w+)\)\s*\+\s*2\s*\*\s*\((\w+)\s*&\s*(\w+)\)',
        "desc":    "x+y  ←  (x^y) + 2*(x&y)",
        "z3_obf":  lambda x,y,b: (x ^ y) + 2*(x & y),
        "z3_simp": lambda x,y,b: x + y,
        "replace": lambda m: f"({m.group(1)} + {m.group(2)})",
    },
    {
        "name":    "OLLVM_sub_not",
        "source":  "OLLVM",
        "regex":   r'(\w+)\s*\+\s*~(\w+)\s*\+\s*1(?!\d)',
        "desc":    "x-y  ←  x + ~y + 1",
        "z3_obf":  lambda x,y,b: x + (~y) + _bv1(b),
        "z3_simp": lambda x,y,b: x - y,
        "replace": lambda m: f"({m.group(1)} - {m.group(2)})",
    },
    {
        "name":    "OLLVM_or_demorgan",
        "source":  "OLLVM",
        "regex":   r'~\(~(\w+)\s*&\s*~(\w+)\)',
        "desc":    "x|y  ←  ~(~x & ~y)  [De Morgan]",
        "z3_obf":  lambda x,y,b: ~(~x & ~y),
        "z3_simp": lambda x,y,b: x | y,
        "replace": lambda m: f"({m.group(1)} | {m.group(2)})",
    },
    {
        "name":    "OLLVM_and_demorgan",
        "source":  "OLLVM",
        "regex":   r'~\(~(\w+)\s*\|\s*~(\w+)\)',
        "desc":    "x&y  ←  ~(~x | ~y)  [De Morgan]",
        "z3_obf":  lambda x,y,b: ~(~x | ~y),
        "z3_simp": lambda x,y,b: x & y,
        "replace": lambda m: f"({m.group(1)} & {m.group(2)})",
    },
    {
        "name":    "OLLVM_xor_or_and",
        "source":  "OLLVM",
        "regex":   r'\((\w+)\s*\|\s*(\w+)\)\s*-\s*\((\w+)\s*&\s*(\w+)\)',
        "desc":    "x^y  ←  (x|y) - (x&y)",
        "z3_obf":  lambda x,y,b: (x | y) - (x & y),
        "z3_simp": lambda x,y,b: x ^ y,
        "replace": lambda m: f"({m.group(1)} ^ {m.group(2)})",
    },
    {
        "name":    "OLLVM_add_or_and",
        "source":  "OLLVM",
        "regex":   r'\((\w+)\s*\|\s*(\w+)\)\s*\+\s*\((\w+)\s*&\s*(\w+)\)',
        "desc":    "x+y  ←  (x|y) + (x&y)",
        "z3_obf":  lambda x,y,b: (x | y) + (x & y),
        "z3_simp": lambda x,y,b: x + y,
        "replace": lambda m: f"({m.group(1)} + {m.group(2)})",
    },
    # ── Tigress ──────────────────────────────────────────────────────────────
    {
        "name":    "Tigress_neg_twos_complement",
        "source":  "Tigress",
        "regex":   r'~(\w+)\s*\+\s*1(?!\d)',
        "desc":    "-x  ←  ~x + 1  [two's complement]",
        "z3_obf":  lambda x,y,b: ~x + _bv1(b),
        "z3_simp": lambda x,y,b: -x,
        "replace": lambda m: f"(-{m.group(1)})",
    },
    {
        "name":    "Tigress_double_not",
        "source":  "Tigress",
        "regex":   r'~\(~(\w+)\)',
        "desc":    "x  ←  ~~x",
        "z3_obf":  lambda x,y,b: ~(~x),
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
    {
        "name":    "Tigress_xor_self",
        "source":  "Tigress",
        "regex":   r'(\w+)\s*\^\s*\1(?!\w)',
        "desc":    "0  ←  x ^ x",
        "z3_obf":  lambda x,y,b: x ^ x,
        "z3_simp": lambda x,y,b: _bv0(b),
        "replace": lambda m: "0",
    },
    {
        "name":    "Tigress_and_self",
        "source":  "Tigress",
        "regex":   r'(\w+)\s*&\s*\1(?!\w)',
        "desc":    "x  ←  x & x",
        "z3_obf":  lambda x,y,b: x & x,
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
    {
        "name":    "Tigress_or_self",
        "source":  "Tigress",
        "regex":   r'(\w+)\s*\|\s*\1(?!\w)',
        "desc":    "x  ←  x | x",
        "z3_obf":  lambda x,y,b: x | x,
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
    {
        "name":    "Tigress_all_ones",
        "source":  "Tigress",
        "regex":   r'(\w+)\s*\|\s*~\1(?!\w)',
        "desc":    "-1  ←  x | ~x  [all bits set]",
        "z3_obf":  lambda x,y,b: x | ~x,
        "z3_simp": lambda x,y,b: _bvn1(b),
        "replace": lambda m: "(-1)",
    },
    {
        "name":    "Tigress_zero_and_not",
        "source":  "Tigress",
        "regex":   r'(\w+)\s*&\s*~\1(?!\w)',
        "desc":    "0  ←  x & ~x",
        "z3_obf":  lambda x,y,b: x & ~x,
        "z3_simp": lambda x,y,b: _bv0(b),
        "replace": lambda m: "0",
    },
    # ── AppGuard / DJI ───────────────────────────────────────────────────────
    {
        "name":    "AppGuard_carry_add",
        "source":  "AppGuard/DJI",
        "regex":   r'\((\w+)\s*&\s*(\w+)\)\s*<<\s*1\s*\+\s*\((\w+)\s*\^\s*(\w+)\)',
        "desc":    "x+y  ←  (x&y)<<1 + (x^y)  [carry-propagation]",
        "z3_obf":  lambda x,y,b: ((x & y) << _bv1(b)) + (x ^ y),
        "z3_simp": lambda x,y,b: x + y,
        "replace": lambda m: f"({m.group(1)} + {m.group(2)})",
    },
    # ── ProGuard / R8 ────────────────────────────────────────────────────────
    {
        "name":    "R8_mul_one",
        "source":  "ProGuard/R8",
        "regex":   r'(\w+)\s*\*\s*1(?!\d)',
        "desc":    "x  ←  x * 1",
        "z3_obf":  lambda x,y,b: x * _bv1(b),
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
    {
        "name":    "R8_add_zero",
        "source":  "ProGuard/R8",
        "regex":   r'(\w+)\s*\+\s*0(?!\d)',
        "desc":    "x  ←  x + 0",
        "z3_obf":  lambda x,y,b: x + _bv0(b),
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
    {
        "name":    "R8_mul_zero",
        "source":  "ProGuard/R8",
        "regex":   r'(\w+)\s*\*\s*0(?!\d)',
        "desc":    "0  ←  x * 0",
        "z3_obf":  lambda x,y,b: x * _bv0(b),
        "z3_simp": lambda x,y,b: _bv0(b),
        "replace": lambda m: "0",
    },
    {
        "name":    "R8_xor_zero",
        "source":  "ProGuard/R8",
        "regex":   r'(\w+)\s*\^\s*0(?!\d)',
        "desc":    "x  ←  x ^ 0",
        "z3_obf":  lambda x,y,b: x ^ _bv0(b),
        "z3_simp": lambda x,y,b: x,
        "replace": lambda m: m.group(1),
    },
]

# ── Z3 proof cache (avoids re-proving same pattern multiple times) ─────────────
_PROOF_CACHE: Dict[str, Tuple[bool, str]] = {}

def z3_prove_equivalence(obf_fn, simp_fn, bits: int = 32,
                         timeout_ms: int = 3000) -> Tuple[bool, str]:
    """
    Stage 2 / Stage 4 core.

    Proves `ForAll([x,y], obf(x,y) == simp(x,y))` by refuting its negation:
    `Not(ForAll(...))` / equivalently an existential counterexample. If the
    negation is UNSAT the expressions are universally equivalent. SAT means a
    counterexample exists; unknown means Z3 could not decide within timeout.
    The result distinguishes all three cases (unknown is *not* treated as a
    proof).
    """
    from z3 import BitVec, Solver, ForAll, Not, unsat, sat
    key = f"{id(obf_fn)}_{id(simp_fn)}_{bits}_{timeout_ms}"
    if key in _PROOF_CACHE:
        return _PROOF_CACHE[key]
    x = BitVec('x', bits)
    y = BitVec('y', bits)
    try:
        obf_expr = obf_fn(x, y, bits)
        simp_expr = simp_fn(x, y, bits)
        s = Solver()
        s.set("timeout", timeout_ms)
        s.add(Not(ForAll([x, y], obf_expr == simp_expr)))
        r = s.check()
        if r == unsat:
            res = (True,
                   "Z3: Not(ForAll[x,y]: obf==simp) is UNSAT → "
                   "universally equivalent (no counterexample)")
        elif r == sat:
            res = (False,
                   "Z3: Not(ForAll[x,y]: obf==simp) is SAT → "
                   "counterexample exists, not universally equivalent")
        else:
            res = (False,
                   "Z3: unknown (timeout/incomplete) → equivalence not proven")
    except Exception as e:
        res = (False, f"Z3 error: {e}")
    _PROOF_CACHE[key] = res
    return res


def z3_prove_unknown_pattern(z3_expr, bits: int = 64,
                              timeout_ms: int = 2000) -> Tuple[bool, str]:
    """
    Stage 5 — novel pattern detection.

    We do NOT test `expr != simplify(expr)` (that is trivially satisfiable for
    ordinary symbolic expressions and proves nothing). Instead:

      1. Simplify the expression.
      2. Require the simplification to be a concrete bitvector value
         (`is_bv_value`). Non-constant expressions return False.
      3. Prove the original expression equals that concrete value for all of
         its free variables (ForAll), or, when no variables can be enumerated,
         require the expression to be variable-free.

    Returns False for ordinary non-constant expressions and distinguishes
    sat/unsat/unknown.
    """
    from z3 import (Solver, Not, ForAll, simplify, is_bv_value,
                    unsat, sat)
    try:
        simplified = simplify(z3_expr)
        if not is_bv_value(simplified):
            return (False,
                    "Z3: simplify(expr) is not a concrete bitvector value — "
                    "not a constant expression")
        try:
            from z3.z3util import get_vars
            free_vars = [v for v in get_vars(z3_expr) if v is not None]
        except Exception:
            free_vars = []

        if free_vars:
            s = Solver()
            s.set("timeout", timeout_ms)
            s.add(Not(ForAll(free_vars, z3_expr == simplified)))
            r = s.check()
            if r == unsat:
                return (True,
                        f"Z3: ForAll(vars) expr == {simplified} is UNSAT on "
                        f"negation → constant expression")
            if r == sat:
                return (False,
                        f"Z3: SAT counterexample → expr is not always "
                        f"{simplified}")
            return (False,
                    f"Z3: unknown (timeout/incomplete) proving constant "
                    f"value {simplified}")

        # No free variables enumerable: require the expression itself to be
        # variable-free before claiming a constant value.
        s = Solver()
        s.set("timeout", timeout_ms)
        s.add(z3_expr != simplified)
        r = s.check()
        if r == unsat:
            return (True,
                    f"Z3: expr == {simplified} (UNSAT on negation → "
                    f"constant expression)")
        if r == sat:
            return (False,
                    f"Z3: expr != {simplified} is SAT → not a constant "
                    f"expression")
        return (False,
                f"Z3: unknown (timeout/incomplete) checking constant value "
                f"{simplified}")
    except Exception as e:
        return (False, f"Z3 error: {e}")


# ══════════════════════════════════════════════════════════════════════════════
#  CFG UTILITIES
#  Cyclomatic Complexity: McCabe's formula  M = E − N + 2
#  Reduction Ratio: (before − after) / before  ×  100%
# ══════════════════════════════════════════════════════════════════════════════
def build_cfg_snapshot(blocks) -> Dict:
    """Build a CFG dict from Androguard basic blocks."""
    nodes = [hex(bl.start) for bl in blocks]
    edges = [
        (hex(bl.start), hex(c.start))
        for bl in blocks
        for _, _, c in bl.childs if c
    ]
    n = len(nodes)
    e = len(edges)
    cc = max(1, e - n + 2)   # McCabe cyclomatic complexity
    return {
        "nodes":      nodes,
        "edges":      edges,
        "node_count": n,
        "edge_count": e,
        "cc":         cc,
    }

def reduction_ratio(before: int, after: int,
                    after_valid: bool = True) -> float:
    """(before − after) / before × 100. Positive = reduction (good).

    Distinguishes "after is genuinely zero" (a full reduction → 100.0) from
    "after data is unavailable" (→ 0.0). If before is 0 there is nothing to
    reduce, so 0.0 is returned.
    """
    if before == 0:
        return 0.0
    if after == 0:
        return 100.0 if after_valid else 0.0
    return round((before - after) / before * 100, 2)

def compute_cfg_diff(before: Dict, after: Dict,
                     after_valid: bool = True) -> Dict:
    """
    Diff before/after CFG snapshots.
    Returns aggregate metrics + per-method rows (only changed methods).
    `cfg_after_valid` explicitly records whether after data was available.
    """
    all_methods = sorted(set(before.keys()) | set(after.keys()))
    rows: List[Dict] = []
    tnb = tna = teb = tea = 0
    cc_b_list: List[int] = []
    cc_a_list: List[int] = []

    for mn in all_methods:
        b = before.get(mn, {})
        a = after.get(mn,  {})
        bn  = b.get("node_count", 0)
        be  = b.get("edge_count", 0)
        bcc = b.get("cc", max(1, be - bn + 2) if bn else 1)
        an  = a.get("node_count", 0)
        ae  = a.get("edge_count", 0)
        acc = a.get("cc", max(1, ae - an + 2) if an else 1)

        tnb += bn; tna += an
        teb += be; tea += ae
        if bn: cc_b_list.append(bcc)
        if an: cc_a_list.append(acc)

        if after_valid and (bn != an or be != ae or bcc != acc):
            rows.append({
                "method":       mn,
                "nodes_before": bn,  "nodes_after":  an,
                "edges_before": be,  "edges_after":  ae,
                "cc_before":    bcc, "cc_after":     acc,
                "delta_nodes":  an - bn,
                "delta_edges":  ae - be,
                "delta_cc":     acc - bcc,
                "node_reduction_ratio": reduction_ratio(bn, an, after_valid),
                "edge_reduction_ratio": reduction_ratio(be, ae, after_valid),
                "cc_reduction_ratio":   reduction_ratio(bcc, acc, after_valid),
            })

    avg_cc_b = round(sum(cc_b_list)/len(cc_b_list), 2) if cc_b_list else 0.0
    avg_cc_a = round(sum(cc_a_list)/len(cc_a_list), 2) if cc_a_list else 0.0
    max_cc_b = max(cc_b_list) if cc_b_list else 0
    max_cc_a = max(cc_a_list) if cc_a_list else 0

    return {
        "method_diffs":        rows,
        "total_nodes_before":  tnb,   "total_nodes_after":  tna,
        "total_edges_before":  teb,   "total_edges_after":  tea,
        "delta_nodes":         tna - tnb,
        "delta_edges":         tea - teb,
        "node_reduction_ratio": reduction_ratio(tnb, tna, after_valid),
        "edge_reduction_ratio": reduction_ratio(teb, tea, after_valid),
        "avg_cc_before":       avg_cc_b,  "avg_cc_after":  avg_cc_a,
        "max_cc_before":       max_cc_b,  "max_cc_after":  max_cc_a,
        "delta_avg_cc":        round(avg_cc_a - avg_cc_b, 2),
        "cc_reduction_ratio":  reduction_ratio(int(avg_cc_b*100),
                                               int(avg_cc_a*100),
                                               after_valid),
        "methods_changed":     len(rows),
        "methods_total":       len(all_methods),
        "cfg_after_valid":     after_valid,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  STAGE 1 + 2 — ANDROGUARD + Z3  (DEX bytecode layer)
#
#  Androguard parses the APK and gives us:
#    • dx.get_methods()          — all DEX method handles
#    • method.get_basic_blocks() — basic blocks → CFG
#    • method.get_source()       — decompiled Java source (for MBA regex)
#    • bl.get_instructions()     — Dalvik bytecodes per block
#
#  Z3 then:
#    • Proves if-* branch conditions always-true/false (opaque predicates)
#    • Solves XOR key for byte-array string encryption
#    • Proves MBA equivalences via ForAll refutation
#    • Detects CFF via dispatcher/convergence degree check
# ══════════════════════════════════════════════════════════════════════════════
class _Quiet:
    """Context manager to suppress Androguard stdout/stderr noise."""
    def __enter__(self):
        import io, sys as _s
        self._o, self._e = _s.stdout, _s.stderr
        _s.stdout = _s.stderr = io.StringIO()
    def __exit__(self, *a):
        import sys as _s
        _s.stdout, _s.stderr = self._o, self._e


def method_key(method) -> str:
    """Canonical method identity: `class->name(descriptor)`.

    Using the descriptor prevents overloaded methods (same name, different
    signatures) from colliding in CFG maps, patch maps, scores and reports.
    """
    try:
        cn = method.get_class_name()
        nm = method.get_name()
        try:
            desc = method.get_descriptor() or ""
        except Exception:
            desc = ""
        return f"{cn}->{nm}{desc}"
    except Exception:
        return str(method)


# ══════════════════════════════════════════════════════════════════════════════
#  LIGHTWEIGHT METHOD SCREENING  (NEW)
#
#  Replaces the old "first MAX_METHODS methods" cutoff. Every method in the
#  APK is now visited. For each one we compute a cheap "suspiciousness
#  score" using ONLY counting/regex heuristics on bytecode mnemonics and
#  decompiled source — there is no Z3 Solver() call and no Triton symbolic
#  execution anywhere in this section. Only methods whose score clears
#  SUSPICION_SCORE_THRESHOLD (capped at MAX_DEEP_ANALYSIS_METHODS) go on to
#  the expensive Stage 2 Z3 SMT detection (opaque-predicate proving,
#  string-key solving, MBA equivalence proofs, CFF SAT checks) further down
#  in stage1_2_androguard_z3(). CFG extraction and the score itself are still
#  produced for every single method, satisfying "inspect every method while
#  keeping Z3/Triton scalable."
# ══════════════════════════════════════════════════════════════════════════════
IF_OP_NAMES = {
    "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le",
    "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez",
}
SWITCH_OP_NAMES = {"packed-switch", "sparse-switch"}


def _safe_get_source(method) -> str:
    """method.get_source() throws on many ProGuard/obfuscated methods —
    never let that abort screening for the rest of the APK."""
    try:
        return method.get_source() or ""
    except Exception:
        return ""


def compute_method_features(blocks, src: str) -> Dict:
    """
    Cheap, Z3-free feature extraction used ONLY to rank methods. Every
    field here is a plain count or regex match — no SMT solving.
    Mirrors the feature list requested for the screening phase: CFG size,
    cyclomatic complexity, branches, opaque-predicate candidates, MBA regex
    hits, string-decryption candidates, XOR instructions, fill-array-data
    usage, switch statements, exception handlers, instruction count,
    reflection, dynamic class loading, and native/JNI calls.
    """
    all_instrs = [ins for bl in blocks for ins in bl.get_instructions()]
    nm_list  = [i.get_name().lower().strip() for i in all_instrs]
    out_list = [i.get_output() or "" for i in all_instrs]

    num_blocks  = len(blocks)
    instr_count = len(nm_list)

    # Cyclomatic complexity via the standard CFG formula: E - N + 2
    edges = sum(len(list(bl.childs)) for bl in blocks)
    cyclomatic = max(0, edges - num_blocks + 2) if num_blocks else 0

    branch_count     = sum(1 for n in nm_list if n in IF_OP_NAMES)
    switch_count     = sum(1 for n in nm_list if n in SWITCH_OP_NAMES)
    xor_count        = sum(1 for n in nm_list if n.startswith("xor-int"))
    fill_array_count = sum(1 for n in nm_list if n == "fill-array-data")
    new_array_count  = sum(1 for n in nm_list if n == "new-array")
    aput_byte_count  = sum(1 for n in nm_list if n == "aput-byte")
    invoke_count     = sum(1 for n in nm_list if n.startswith("invoke"))
    exception_count  = sum(1 for n in nm_list if n == "move-exception")

    string_candidate = (
        (fill_array_count > 0 and xor_count > 0) or
        (new_array_count > 0 and aput_byte_count > 0 and invoke_count > 0)
    )

    # Opaque-predicate CANDIDATE count: same tautology heuristic the real
    # Stage 2a opaque-predicate detector uses (regs[0]==regs[1]), plus
    # "if-* whose operand was just const-assigned in this block" — but
    # WITHOUT calling Z3 to actually prove it. This is a candidate flag
    # only; the real proof still happens later for selected methods.
    opaque_candidates = 0
    block_consts: Dict[str, int] = {}
    for bl in blocks:
        block_consts.clear()
        for ins in bl.get_instructions():
            nm  = ins.get_name().lower().strip()
            out = ins.get_output() or ""
            pts = [p.strip() for p in out.split(",")]
            if nm.startswith("const") and len(pts) >= 2:
                try:
                    rv = pts[1]
                    block_consts[pts[0]] = (int(rv, 16) if rv.startswith("0x")
                                             else int(rv, 0))
                except Exception:
                    pass
            elif nm in ("move", "move/from16", "move/16",
                        "move-wide", "move-wide/from16") and len(pts) >= 2:
                if pts[1] in block_consts:
                    block_consts[pts[0]] = block_consts[pts[1]]
            if nm in IF_OP_NAMES:
                regs = re.findall(r'\bv\d+\b', out)
                if len(regs) >= 2 and regs[0] == regs[1]:
                    opaque_candidates += 1
                elif regs and regs[0] in block_consts:
                    opaque_candidates += 1

    # Reflection / dynamic class loading / native+JNI candidates
    reflect_hits = sum(
        1 for o in out_list
        if "Ljava/lang/reflect" in o or "getDeclaredMethod" in o
        or "Class;->forName" in o or "->newInstance" in o
    )
    dynamic_load_hits = sum(
        1 for o in out_list
        if "DexClassLoader" in o or "PathClassLoader" in o
        or "InMemoryDexClassLoader" in o
    )
    native_hits = sum(1 for o in out_list if "System;->loadLibrary" in o)

    # MBA regex candidate count on decompiled source — counts matches only;
    # does NOT call z3_prove_equivalence() (that happens later, only for
    # methods selected for deep analysis).
    mba_regex_hits = 0
    if src:
        for pat in MBA_CATALOGUE:
            try:
                if re.search(pat["regex"], src):
                    mba_regex_hits += 1
            except Exception:
                pass

    # Bytecode MBA density candidate (same heuristic Stage 4's bytecode
    # fallback uses, computed here purely as a scoring signal)
    and_c = sum(1 for n in nm_list if n.startswith("and-int"))
    or_c  = sum(1 for n in nm_list if n.startswith("or-int"))
    add_c = sum(1 for n in nm_list if n.startswith("add-int"))
    not_c = sum(1 for n in nm_list if n == "not-int")
    mba_density_hit = (instr_count >= 8 and
                        (xor_count + and_c + or_c + add_c + not_c) >= 6)

    return {
        "num_blocks":        num_blocks,
        "instr_count":       instr_count,
        "cyclomatic":        cyclomatic,
        "branch_count":      branch_count,
        "switch_count":      switch_count,
        "xor_count":         xor_count,
        "fill_array_count":  fill_array_count,
        "string_candidate":  string_candidate,
        "opaque_candidates": opaque_candidates,
        "mba_regex_hits":    mba_regex_hits,
        "mba_density_hit":   mba_density_hit,
        "reflect_hits":      reflect_hits,
        "dynamic_load_hits": dynamic_load_hits,
        "native_hits":       native_hits,
        "exception_count":   exception_count,
    }


def compute_suspiciousness_score(feat: Dict) -> int:
    """
    Weighted suspiciousness score from cheap features only. Higher → more
    likely to contain real obfuscation worth spending Z3/Triton time on.
    Weights are heuristic (same spirit as the example weighting) and can be
    retuned without touching the scan loop itself.
    """
    score = 0
    if feat["cyclomatic"] > 15:        score += 2
    if feat["cyclomatic"] > 30:        score += 2
    if feat["opaque_candidates"] > 0:  score += 4 * min(feat["opaque_candidates"], 3)
    if feat["mba_regex_hits"] > 0:     score += 5 * min(feat["mba_regex_hits"], 3)
    if feat["mba_density_hit"]:        score += 3
    if feat["string_candidate"]:       score += 3
    if feat["xor_count"] > 0:          score += 1
    if feat["fill_array_count"] > 0:   score += 1
    if feat["switch_count"] > 0:       score += 2
    if feat["reflect_hits"] > 0:       score += 2
    if feat["dynamic_load_hits"] > 0:  score += 2
    if feat["native_hits"] > 0:        score += 2
    if feat["exception_count"] > 2:    score += 1
    if feat["instr_count"] > 500:      score += 2
    # CFF dispatcher-shape candidate (cheap proxy for the real Z3 CFF check)
    if feat["branch_count"] >= 2 and feat["num_blocks"] >= 5:
        score += 3
    return score


def select_methods_for_deep_analysis(scores: Dict[str, int]) -> Set[str]:
    """
    Sort methods by suspiciousness score descending, then keep every method
    that clears SUSPICION_SCORE_THRESHOLD. If that set is larger than
    MAX_DEEP_ANALYSIS_METHODS, fall back to the top-K highest-scoring
    methods so a pathological APK (huge number of mildly-suspicious
    methods) can't blow up Z3/Triton runtime.
    """
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    above_threshold = [mn for mn, sc in ranked if sc >= SUSPICION_SCORE_THRESHOLD]
    if len(above_threshold) > MAX_DEEP_ANALYSIS_METHODS:
        return {mn for mn, _ in ranked[:MAX_DEEP_ANALYSIS_METHODS]}
    return set(above_threshold)


def method_identity(method) -> Dict:
    """Return class/name/descriptor identity for a method object."""
    try:
        cn = method.get_class_name()
    except Exception:
        cn = ""
    try:
        nm = method.get_name()
    except Exception:
        nm = ""
    try:
        desc = method.get_descriptor() or ""
    except Exception:
        desc = ""
    return {"class_name": cn, "method_name": nm, "descriptor": desc}


def _normalize_asm(text: str) -> str:
    """Normalize an instruction line for exact, whitespace-insensitive match.

    Handles both smali style (`op v0, v1, v2`, spaces after commas) and
    Androguard get_output() style. Comparison of stored `original_line`
    values always goes through this function on both sides.
    """
    t = (text or "").strip()
    t = re.sub(r'\s+', ' ', t)
    t = re.sub(r'\s*,\s*', ', ', t)
    return t.strip()


def instruction_line(ins) -> str:
    """Build a normalized instruction text from an Androguard instruction."""
    try:
        nm = ins.get_name().lower().strip()
    except Exception:
        nm = ""
    try:
        out = ins.get_output() or ""
    except Exception:
        out = ""
    return _normalize_asm(f"{nm} {out}".strip())


def _split_operands(ins) -> Tuple[str, List[str]]:
    try:
        nm = ins.get_name().lower().strip()
    except Exception:
        nm = ""
    try:
        out = ins.get_output() or ""
    except Exception:
        out = ""
    parts = [p.strip() for p in out.split(",") if p.strip() != ""]
    return nm, parts


def _lit_is(v: str, expected: int) -> bool:
    try:
        if v.lower().startswith("0x"):
            return int(v, 16) == expected
        return int(v, 0) == expected
    except Exception:
        return False


def detect_mba_instruction_sequences(blocks, method) -> List[Dict]:
    """Conservative bytecode MBA sequence detector (exact identities only).

    Detects, within a single basic block, exactly:

      a) xor-int dest,x,y ; and-int t,x,y ; mul-int/lit8 t,t,0x2 ;
         add-int/2addr dest,t                    -> add-int dest,x,y
      b) or-int dest,x,y ; and-int t,x,y ; add-int/2addr dest,t
                                                 -> add-int dest,x,y

    Returns patch dicts with full method identity and exact original/replacement
    line lists, suitable for method-scoped smali rewriting. These are sound
    rewrites and are counted as applied patches.
    """
    ident = method_identity(method)
    patches: List[Dict] = []
    for bl in blocks:
        try:
            instrs = list(bl.get_instructions())
        except Exception:
            continue
        n = len(instrs)
        for i in range(n):
            nm0, t0 = _split_operands(instrs[i])
            if len(t0) != 3:
                continue
            dest, x, y = t0
            # Pattern (a): 4-instruction add-via-xor/and.
            if nm0 == "xor-int" and i + 3 < n:
                nm1, t1 = _split_operands(instrs[i + 1])
                nm2, t2 = _split_operands(instrs[i + 2])
                nm3, t3 = _split_operands(instrs[i + 3])
                if (nm1 == "and-int" and len(t1) == 3
                        and t1[1] == x and t1[2] == y
                        and nm2 == "mul-int/lit8" and len(t2) == 3
                        and t2[0] == t1[0] and t2[1] == t1[0]
                        and _lit_is(t2[2], 2)
                        and nm3 == "add-int/2addr" and len(t3) == 2
                        and t3[0] == dest and t3[1] == t1[0]):
                    orig = [instruction_line(instrs[i + k]) for k in range(4)]
                    repl = [_normalize_asm(f"add-int {dest}, {x}, {y}")]
                    patches.append({
                        **ident,
                        "type":              "mba_sequence",
                        "pattern":           "add_xor_and_mul2",
                        "instr":             nm0,
                        "operands":          ", ".join(t0),
                        "original_line":     orig[0],
                        "action":            "replace_instruction_sequence",
                        "original_lines":    orig,
                        "replacement_lines": repl,
                        "applied":           True,
                        "status":            "verified",
                    })
                    continue
            # Pattern (b): 3-instruction add-via-or/and.
            if nm0 == "or-int" and i + 2 < n:
                nm1, t1 = _split_operands(instrs[i + 1])
                nm2, t2 = _split_operands(instrs[i + 2])
                if (nm1 == "and-int" and len(t1) == 3
                        and t1[1] == x and t1[2] == y
                        and nm2 == "add-int/2addr" and len(t2) == 2
                        and t2[0] == dest and t2[1] == t1[0]):
                    orig = [instruction_line(instrs[i + k]) for k in range(3)]
                    repl = [_normalize_asm(f"add-int {dest}, {x}, {y}")]
                    patches.append({
                        **ident,
                        "type":              "mba_sequence",
                        "pattern":           "add_or_and",
                        "instr":             nm0,
                        "operands":          ", ".join(t0),
                        "original_line":     orig[0],
                        "action":            "replace_instruction_sequence",
                        "original_lines":    orig,
                        "replacement_lines": repl,
                        "applied":           True,
                        "status":            "verified",
                    })
    return patches


def detect_mba_masked_sequences(blocks, method) -> List[Dict]:
    """Detect MBA add forms whose carry mask is not a compile-time constant.

    Pattern:
      xor-int a,x,y ; and-int b,x,y ; and-int/2addr b,mask ;
      shl-int/lit8 c,b,1 ; add-int/2addr c,a

    This is an MBA-shaped computation but is detection-only because rewriting
    it to `add-int` would require proving `mask == -1`.
    """
    ident = method_identity(method)
    patches: List[Dict] = []
    for bl in blocks:
        try:
            instrs = list(bl.get_instructions())
        except Exception:
            continue
        n = len(instrs)
        for i in range(n - 4):
            nm0, t0 = _split_operands(instrs[i])
            if nm0 != "xor-int" or len(t0) != 3:
                continue
            dest_a, x, y = t0
            nm1, t1 = _split_operands(instrs[i + 1])
            if not (nm1 == "and-int" and len(t1) == 3
                    and t1[1] == x and t1[2] == y):
                continue
            and_dest = t1[0]
            nm2, t2 = _split_operands(instrs[i + 2])
            if not (nm2 == "and-int/2addr" and len(t2) == 2
                    and t2[0] == and_dest):
                continue
            nm3, t3 = _split_operands(instrs[i + 3])
            if not (nm3 == "shl-int/lit8" and len(t3) == 3
                    and t3[1] == and_dest and _lit_is(t3[2], 1)):
                continue
            shift_dest = t3[0]
            nm4, t4 = _split_operands(instrs[i + 4])
            if not (nm4 == "add-int/2addr" and len(t4) == 2
                    and t4[0] == shift_dest and t4[1] == dest_a):
                continue
            orig = [instruction_line(instrs[i + k]) for k in range(5)]
            patches.append({
                **ident,
                "type":          "mba_sequence",
                "pattern":       "add_xor_and_masked_shift",
                "instr":         nm0,
                "operands":      ", ".join(t0),
                "original_line": orig[0],
                "action":        "detection_only",
                "original_lines": orig,
                "replacement_lines": [],
                "applied":       False,
                "status":        "detection_only",
                "z3_verified":   False,
                "z3_proof": (
                    "Masked XOR/AND/shift MBA sequence; mask is not a "
                    "compile-time constant, so no sound add-int rewrite"),
            })
    return patches


def stage1_2_androguard_z3(apk_path: Path, work_dir: Path) -> Dict:
    """
    Stage 1: Androguard parses APK → DEX bytecode → CFG per method.
    Stage 2: Z3 SMT solver proves/solves all bytecode-level obfuscation.

    Detection runs at TWO levels:
      A) Bytecode level  — works on ALL APKs including ProGuard/DexGuard
         • Constant propagation through const/move/move-from16
         • Opaque predicates via Z3 UNSAT on if-* instructions
         • XOR string decryption via xor-int/lit8, fill-array-data
         • CFF via dispatcher/convergence block-degree analysis
      B) Source level   — additional MBA patterns via regex on decompiled src
         • Falls back gracefully if get_source() fails (common in obfuscated APKs)
    """
    F: Dict = {
        "opaque":         [],
        "mba":            [],
        "strings":        [],
        "cff":            [],
        "cfg_graphs":     {},
        "patches":        {},
        "patched":        0,
        "total_methods":  0,
        "obf_methods":    set(),
        "errors":         [],
        # NEW — lightweight screening / method-selection stats (populated below)
        "screening": {
            "total_scanned":        0,
            "suspicious_count":     0,
            "selected_count":       0,
            "selection_pct":        0.0,
            "avg_score":            0.0,
            "max_score":            0,
            "score_histogram":      {},
        },
        # diagnostics
        "_diag": {
            "methods_with_source":    0,
            "methods_no_source":      0,
            "methods_with_consts":    0,
            "if_instructions_seen":   0,
            "fill_array_found":       0,
            "xor_bytecode_found":     0,
        },
    }

    try:
        from androguard.misc import AnalyzeAPK
        from z3 import (BitVec, BitVecVal, Solver, Not, And, Bool,
                        sat, unsat)

        with _Quiet():
            _a, _d, dx = AnalyzeAPK(str(apk_path))

        IF_OPS = {
            "if-eq":  lambda a,b: a == b,
            "if-ne":  lambda a,b: a != b,
            "if-lt":  lambda a,b: a <  b,
            "if-ge":  lambda a,b: a >= b,
            "if-gt":  lambda a,b: a >  b,
            "if-le":  lambda a,b: a <= b,
            "if-eqz": lambda a,_: a == BitVecVal(0, 32),
            "if-nez": lambda a,_: a != BitVecVal(0, 32),
            "if-ltz": lambda a,_: a <  BitVecVal(0, 32),
            "if-gez": lambda a,_: a >= BitVecVal(0, 32),
            "if-gtz": lambda a,_: a >  BitVecVal(0, 32),
            "if-lez": lambda a,_: a <= BitVecVal(0, 32),
        }

        # ════════════════════════════════════════════════════════════════
        # PASS 1 — LIGHTWEIGHT SCREENING (runs on EVERY method, no cutoff,
        # no Z3, no Triton). Builds the CFG snapshot for every method and
        # computes a suspiciousness score used to prioritise Pass 2.
        # ════════════════════════════════════════════════════════════════
        scores: Dict[str, int] = {}
        for ma in dx.get_methods():
            if ma.is_external():
                continue
            method = ma.get_method()
            if method.get_code() is None:
                continue
            F["total_methods"] += 1
            mn = method_key(method)

            try:
                blocks = list(ma.get_basic_blocks().gets())
            except Exception:
                scores[mn] = 0
                continue

            # CFG snapshot is produced for every method — this stage is
            # cheap (no Z3) so it is NOT gated by the suspiciousness score.
            try:
                F["cfg_graphs"][mn] = build_cfg_snapshot(blocks)
            except Exception:
                pass

            src = _safe_get_source(method)
            if src:
                F["_diag"]["methods_with_source"] += 1
            else:
                F["_diag"]["methods_no_source"] += 1

            try:
                feat = compute_method_features(blocks, src)
                scores[mn] = compute_suspiciousness_score(feat)
            except Exception:
                scores[mn] = 0
            try:
                if (detect_mba_instruction_sequences(blocks, method)
                        or detect_mba_masked_sequences(blocks, method)):
                    scores[mn] = max(scores[mn], SUSPICION_SCORE_THRESHOLD)
            except Exception:
                pass
            # `blocks` and `src` are intentionally NOT retained past this
            # iteration — only the lightweight integer score survives into
            # the selection step, keeping memory flat regardless of APK size.

        selected_mn = select_methods_for_deep_analysis(scores)

        # ── Screening report stats (used in HTML/JSON output) ─────────────
        score_vals = list(scores.values())
        suspicious_count = sum(
            1 for s in score_vals if s >= SUSPICION_SCORE_THRESHOLD)
        histogram: Dict[str, int] = {}
        for s in score_vals:
            bucket = f"{(s // 5) * 5}-{(s // 5) * 5 + 4}"
            histogram[bucket] = histogram.get(bucket, 0) + 1
        F["screening"] = {
            "total_scanned":    len(score_vals),
            "suspicious_count": suspicious_count,
            "selected_count":   len(selected_mn),
            "selection_pct": (round(100.0 * len(selected_mn) / len(score_vals), 2)
                               if score_vals else 0.0),
            "avg_score": (round(sum(score_vals) / len(score_vals), 2)
                          if score_vals else 0.0),
            "max_score": max(score_vals) if score_vals else 0,
            "score_histogram": dict(sorted(
                histogram.items(), key=lambda kv: int(kv[0].split('-')[0]))),
        }
        logger.info(
            f"    Screening: {len(score_vals)} methods scanned | "
            f"{suspicious_count} suspicious | "
            f"{len(selected_mn)} selected for deep Z3 analysis "
            f"({F['screening']['selection_pct']}%) | "
            f"avg_score={F['screening']['avg_score']} "
            f"max_score={F['screening']['max_score']}"
        )

        # ════════════════════════════════════════════════════════════════
        # PASS 2 — EXPENSIVE Z3 SMT ANALYSIS (opaque predicates, string-key
        # solving, MBA equivalence proofs, CFF SAT checks). Restricted to
        # `selected_mn` only — this is the sole stage gated by the
        # suspiciousness score; everything above ran on 100% of methods.
        # ════════════════════════════════════════════════════════════════
        for ma in dx.get_methods():
            if ma.is_external():
                continue
            method = ma.get_method()
            if method.get_code() is None:
                continue
            mn = method_key(method)
            if mn not in selected_mn:
                continue  # screened out — no Z3 work spent on this method
            method_patches: List[Dict] = []
            method_has_obf = False
            m_ident = method_identity(method)

            # ── Stage 1: CFG snapshot ─────────────────────────────────────
            # In Androguard 3.3.5, get_basic_blocks() is on MethodAnalysis
            # (ma), NOT on EncodedMethod (method). Using method.get_basic_blocks()
            # raises AttributeError silently — must use ma.get_basic_blocks().
            # (CFG snapshot itself was already recorded in Pass 1 above for
            #  every method, including this one — not rebuilt here.)
            try:
                blocks = list(ma.get_basic_blocks().gets())
            except Exception:
                continue

            # ── Constant propagation (all const + move variants) ──────────
            # Tracks register→value across the whole method, not just
            # within a single block — catches DJI/ProGuard patterns
            consts: Dict[str, int] = {}
            try:
                all_instrs = [
                    ins
                    for bl in blocks
                    for ins in bl.get_instructions()
                ]
                for ins in all_instrs:
                    nm  = ins.get_name().lower().strip()
                    out = ins.get_output() or ""
                    pts = [p.strip() for p in out.split(",")]

                    # const/4, const/16, const, const/high16, const-wide, etc.
                    if nm.startswith("const") and len(pts) >= 2:
                        try:
                            raw_val = pts[1]
                            v = (int(raw_val, 16)
                                 if raw_val.startswith("0x")
                                 else int(raw_val, 0))
                            consts[pts[0]] = v
                        except Exception:
                            pass

                    # move vX, vY  — propagate known constant
                    elif nm in ("move", "move/from16", "move/16",
                                "move-wide", "move-wide/from16") \
                            and len(pts) >= 2:
                        if pts[1] in consts:
                            consts[pts[0]] = consts[pts[1]]

                if consts:
                    F["_diag"]["methods_with_consts"] += 1

            except Exception:
                pass

            # ── Stage 2a: Z3 opaque predicate detection (bytecode) ────────
            try:
                for bl in blocks:
                    # Build per-block constants only. Method-wide propagation
                    # produces ~10x false positives: a const loaded for a flag
                    # or return-code in block A contaminates an unrelated if-*
                    # in block B, making legitimate comparisons look opaque.
                    block_consts: Dict[str, int] = {}
                    for _ins in bl.get_instructions():
                        _nm  = _ins.get_name().lower().strip()
                        _out = _ins.get_output() or ""
                        _pts = [p.strip() for p in _out.split(",")]
                        if _nm.startswith("const") and len(_pts) >= 2:
                            try:
                                _rv = _pts[1]
                                block_consts[_pts[0]] = (
                                    int(_rv, 16) if _rv.startswith("0x")
                                    else int(_rv, 0))
                            except Exception:
                                pass
                        elif _nm in ("move", "move/from16", "move/16",
                                     "move-wide", "move-wide/from16") \
                                and len(_pts) >= 2:
                            if _pts[1] in block_consts:
                                block_consts[_pts[0]] = block_consts[_pts[1]]

                    for ins in bl.get_instructions():
                        nm  = ins.get_name().lower().strip()
                        out = ins.get_output() or ""
                        if nm not in IF_OPS:
                            continue

                        F["_diag"]["if_instructions_seen"] += 1
                        regs = re.findall(r'\bv\d+\b', out)
                        if not regs:
                            continue

                        def zv(r):
                            return (BitVecVal(block_consts[r] & 0xFFFFFFFF, 32)
                                    if r in block_consts
                                    else BitVec(r, 32))

                        va = zv(regs[0])
                        vb = zv(regs[1]) if len(regs) >= 2 else None
                        try:
                            cond = IF_OPS[nm](va, vb)
                        except Exception:
                            continue

                        hint = None

                        # Pattern 1: same register on both sides (tautology)
                        if len(regs) >= 2 and regs[0] == regs[1]:
                            hint = ("always_true"  if nm == "if-eq"
                                    else "always_false" if nm == "if-ne"
                                    else None)

                        # Pattern 2: Z3 UNSAT with concrete constant value
                        if hint is None and regs[0] in block_consts:
                            s1 = Solver(); s1.set("timeout", 800)
                            s1.add(Not(cond))
                            if s1.check() == unsat:
                                hint = "always_true"
                            else:
                                s2 = Solver(); s2.set("timeout", 800)
                                s2.add(cond)
                                if s2.check() == unsat:
                                    hint = "always_false"

                        # Pattern 3: two-register Z3 with both constants
                        if hint is None and len(regs) >= 2 \
                                and regs[0] in block_consts and regs[1] in block_consts:
                            s3 = Solver(); s3.set("timeout", 800)
                            s3.add(Not(cond))
                            if s3.check() == unsat:
                                hint = "always_true"
                            else:
                                s4 = Solver(); s4.set("timeout", 800)
                                s4.add(cond)
                                if s4.check() == unsat:
                                    hint = "always_false"

                        if hint:
                            cv = block_consts.get(regs[0], "symbolic")
                            F["opaque"].append({
                                "method":      mn,
                                "block":       hex(bl.start),
                                "instruction": nm,
                                "registers":   regs,
                                "type":        hint,
                                "const_value": str(cv),
                                "z3_proof": (
                                    f"Z3 UNSAT: NOT({nm} {regs}) "
                                    f"unsatisfiable → {hint} [const={cv}]"
                                ),
                            })
                            method_patches.append({
                                **m_ident,
                                "type":          "opaque",
                                "instr":         nm,
                                "action":        ("replace_with_goto"
                                                  if hint == "always_true"
                                                  else "replace_with_nop"),
                                "operands":      out,
                                "original_line": instruction_line(ins),
                                "applied":       True,
                                "status":        "verified",
                            })
                            method_has_obf = True
            except Exception as e:
                F["errors"].append(f"opaque@{mn}: {e}")

            # ── Stage 2b: Bytecode-level XOR string decryption ───────────
            # Detects xor-int/lit8 and fill-array-data patterns DIRECTLY
            # in bytecode — does NOT require get_source() to succeed.
            try:
                all_instrs_flat = [
                    ins
                    for bl in blocks
                    for ins in bl.get_instructions()
                ]
                nm_list  = [i.get_name().lower().strip()
                            for i in all_instrs_flat]
                out_list = [i.get_output() or ""
                            for i in all_instrs_flat]

                # Pattern: fill-array-data → detect byte array constants
                # Track per-method: XOR-based string decryption always pairs
                # fill-array-data (the cipher table) with xor-int/lit8 (the loop).
                has_fill_array_in_method = False
                for idx, nm in enumerate(nm_list):
                    if nm == "fill-array-data":
                        F["_diag"]["fill_array_found"] += 1
                        has_fill_array_in_method = True

                # Pattern: xor-int/lit8 vX, vY, #KEY  used in a cipher loop.
                # Only lit-form opcodes (xor-int/lit8, xor-int/lit16) are used
                # in string-decryption loops; 2addr forms are plain arithmetic.
                xor_keys: List[int] = []
                for idx, nm in enumerate(nm_list):
                    if nm in ("xor-int/lit8", "xor-int/lit16"):
                        out = out_list[idx]
                        # extract literal value (last token after comma)
                        parts = [p.strip() for p in out.split(",")]
                        if len(parts) >= 2:
                            try:
                                lit_str = parts[-1]
                                lit = (int(lit_str, 16)
                                       if lit_str.startswith("0x")
                                       else int(lit_str, 0))
                                if 1 <= lit <= 255:
                                    xor_keys.append(lit & 0xFF)
                                    F["_diag"]["xor_bytecode_found"] += 1
                            except Exception:
                                pass

                # Guard: only flag XOR as string encryption when there is evidence
                # of a byte-array cipher (fill-array-data OR aput-byte in same
                # method).  This prevents false-positives from arithmetic XOR used
                # in hash functions, checksums, and general bit-manipulation.
                has_aput_byte_in_method = any(n == "aput-byte" for n in nm_list)
                if xor_keys and (has_fill_array_in_method or has_aput_byte_in_method):
                    for xk in list(dict.fromkeys(xor_keys))[:3]:
                        # ── Static XOR-loop simulation ──────────────────────
                        # fill-array-data payloads are compile-time constants
                        # embedded directly in the DEX file as a SEPARATE
                        # pseudo-instruction (opcode name
                        # "fill-array-data-payload") immediately following
                        # the "fill-array-data vX, :label" opcode in the raw
                        # bytecode stream — NOT part of the normal basic-block
                        # instruction list. We pull it from the method's raw
                        # instruction stream (method.get_code().get_bc()) and
                        # XOR its data bytes with the recovered key in
                        # Python — no runtime execution needed. This recovers
                        # the exact plaintext the same way the device would
                        # at runtime.
                        recovered_plaintext: Optional[str] = None
                        array_payload: Optional[List[int]] = None
                        try:
                            _code = method.get_code()
                            if _code is not None:
                                _bc = _code.get_bc()
                                for _ins in _bc.get_instructions():
                                    if _ins.get_name().lower().strip() \
                                            != "fill-array-data-payload":
                                        continue
                                    raw_bytes = None
                                    if hasattr(_ins, "get_data"):
                                        try:
                                            raw_bytes = _ins.get_data()
                                        except Exception:
                                            raw_bytes = None
                                    if raw_bytes is None and hasattr(_ins, "data"):
                                        try:
                                            raw_bytes = _ins.data
                                        except Exception:
                                            raw_bytes = None
                                    if raw_bytes:
                                        # element_width tells us byte stride
                                        # (1 for byte arrays — the only case
                                        # relevant to XOR string ciphers).
                                        ew = getattr(_ins, "element_width", 1) or 1
                                        if ew == 1:
                                            array_payload = list(raw_bytes)
                                        break
                        except Exception:
                            array_payload = None

                        if array_payload:
                            try:
                                decoded = "".join(
                                    chr(b ^ xk) for b in array_payload
                                )
                                if decoded.isprintable() and len(decoded) >= 2:
                                    recovered_plaintext = decoded
                            except Exception:
                                recovered_plaintext = None

                        if recovered_plaintext:
                            F["strings"].append({
                                "method":    mn,
                                "type":      "xor_bytecode",
                                "key":       hex(xk),
                                "plaintext": recovered_plaintext,
                                "z3_proof": (
                                    f"Bytecode: xor-int/lit8 key=0x{xk:02x} + "
                                    f"fill-array-data payload statically "
                                    f"decoded → \"{recovered_plaintext}\""
                                ),
                            })
                            # DETECTION-ONLY: replacing a fill-array-data
                            # cipher table + XOR loop with a single const-string
                            # is not sound without a full loop-aware rewrite,
                            # so no patch is generated or counted here.
                        else:
                            # Could not statically recover the payload bytes
                            # (e.g. Androguard version without get_data/get_raw
                            # exposure) — fall back to detect-only reporting.
                            F["strings"].append({
                                "method":    mn,
                                "type":      "xor_bytecode",
                                "key":       hex(xk),
                                "plaintext": f"[XOR key 0x{xk:02x} — "
                                             f"runtime decryption loop detected, "
                                             f"static payload unavailable]",
                                "z3_proof": (
                                    f"Bytecode: xor-int/lit8 key=0x{xk:02x} + "
                                    f"{'fill-array-data' if has_fill_array_in_method else 'aput-byte'}"
                                    f" → XOR cipher loop (key recovered, "
                                    f"payload bytes not statically accessible)"
                                ),
                            })
                        method_has_obf = True

                # Pattern: new-array + aput-byte sequences (byte array init)
                # followed by a call to String constructor — encrypted string
                has_new_array   = any(n == "new-array"  for n in nm_list)
                has_aput_byte   = any(n == "aput-byte"  for n in nm_list)
                has_invoke      = any(n.startswith("invoke") for n in nm_list)
                if has_new_array and has_aput_byte and has_invoke:
                    # Collect the byte values from aput-byte vX, vArray, vIdx
                    byte_vals: List[int] = []
                    for idx2, nm2 in enumerate(nm_list):
                        if nm2 == "aput-byte":
                            out2 = out_list[idx2]
                            parts2 = [p.strip() for p in out2.split(",")]
                            if parts2 and parts2[0] in consts:
                                byte_vals.append(consts[parts2[0]] & 0xFF)
                    if len(byte_vals) >= 4:
                        from z3 import BitVec as _BV, Solver as _S
                        key2 = _BV('k2', 8)
                        sv   = _S(); sv.set("timeout", 600)
                        for bv in byte_vals[:24]:
                            sv.add((bv ^ key2) >= 32, (bv ^ key2) <= 126)
                        if sv.check() == sat:
                            kv2 = sv.model()[key2].as_long()
                            pt2 = "".join(
                                chr(bv ^ kv2) for bv in byte_vals[:24])
                            if pt2.isprintable() and len(pt2) > 2:
                                F["strings"].append({
                                    "method":    mn,
                                    "type":      "xor_aput_byte",
                                    "key":       hex(kv2),
                                    "plaintext": pt2,
                                    "z3_proof": (
                                        f"Z3 SAT: aput-byte sequence, "
                                        f"XOR key=0x{kv2:02x}"
                                    ),
                                })
                                # DETECTION-ONLY (see fill-array-data note):
                                # unsafe const-string replacement is disabled.
                                method_has_obf = True

            except Exception as e:
                F["errors"].append(f"bytecode_strings@{mn}: {str(e)[:80]}")

            # ── Stage 2b cont.: Source-level analysis (best-effort) ───────
            # get_source() often fails on ProGuard APKs — that is expected.
            # methods_with_source/methods_no_source diagnostics were already
            # recorded for this method (and every other one) during the
            # Pass 1 screening loop above, so we don't increment them again
            # here — we just need `src` for the detection logic below.
            src = _safe_get_source(method)

            if src:
                # XOR byte arrays in source
                for arr in re.findall(

                    r'(?:new byte\[\]\s*\{|byte\[\]\s*\w+\s*=\s*\{)'
                    r'([^}]+)\}', src
                ):
                    nums = re.findall(r'(-?\d+)', arr)
                    if len(nums) >= 4:
                        cipher = [int(n) % 256 for n in nums[:32]]
                        key3   = BitVec('k3', 8)
                        sv3    = Solver(); sv3.set("timeout", 500)
                        for b in cipher:
                            sv3.add((b ^ key3) >= 32, (b ^ key3) <= 126)
                        if sv3.check() == sat:
                            kv3 = sv3.model()[key3].as_long()
                            pt3 = "".join(chr(b ^ kv3) for b in cipher)
                            if pt3.isprintable() and len(pt3) > 3:
                                F["strings"].append({
                                    "method":    mn,
                                    "type":      "xor_byte_array_src",
                                    "key":       hex(kv3),
                                    "plaintext": pt3,
                                    "z3_proof": (
                                        f"Z3 SAT: XOR key={hex(kv3)}, "
                                        f"{len(cipher)} bytes → ASCII"
                                    ),
                                })
                                method_has_obf = True

                # Base64 — only flag genuine obfuscated payloads.
                # Skip strings that decode to Android class names, HTTP URLs,
                # file paths, or short identifiers (common false positives from
                # resources, OAuth tokens, and ProGuard keep-rules).
                _NOT_OBF_PREFIXES = (
                    'android.', 'com.', 'org.', 'java.', 'javax.',
                    'http', '/', 'L', 'R.', '<?', 'PK',
                )
                for mt in re.findall(
                        r'"([A-Za-z0-9+/]{16,}={0,2})"', src):
                    try:
                        dec = base64.b64decode(mt).decode(errors="ignore")
                        if (dec.isprintable() and len(dec) > 6
                                and not any(dec.startswith(p)
                                            for p in _NOT_OBF_PREFIXES)
                                and sum(1 for c in dec
                                        if not c.isalnum()
                                        and c not in '._/-+= ') >= 2):
                            F["strings"].append({
                                "method":    mn,
                                "type":      "base64",
                                "key":       "base64",
                                "plaintext": dec,
                                "z3_proof":  "deterministic base64 decode",
                            })
                            method_has_obf = True
                    except Exception:
                        pass

                # Char-cast
                chars = re.findall(r'\(char\)\s*(\d+)', src)
                if len(chars) >= 3:
                    text = "".join(
                        chr(int(c)) for c in chars
                        if 32 <= int(c) <= 126
                    )
                    if text.isprintable() and len(text) >= 3:
                        F["strings"].append({
                            "method":    mn,
                            "type":      "char_concat",
                            "key":       "char_cast",
                            "plaintext": text,
                            "z3_proof":  "char cast sequence decoded",
                        })
                        method_has_obf = True

                # ── Stage 4 (DEX): bytecode-level MBA detection ────────────────
                # Runs even when get_source() fails (obfuscated APKs).
                # OLLVM/Tigress MBA patterns produce characteristic instruction
                # mixes: high density of xor/and/or/not/add/sub in short
                # methods signals MBA rewriting.
                try:
                    xor_c = sum(1 for n in nm_list if n.startswith("xor-int"))
                    and_c = sum(1 for n in nm_list if n.startswith("and-int"))
                    or_c  = sum(1 for n in nm_list if n.startswith("or-int"))
                    add_c = sum(1 for n in nm_list if n.startswith("add-int"))
                    not_c = sum(1 for n in nm_list if n == "not-int")
                    sub_c = sum(1 for n in nm_list if n.startswith("sub-int"))
                    shl_c = sum(1 for n in nm_list if n.startswith("shl-int"))
                    total_math = xor_c + and_c + or_c + add_c + not_c + sub_c
                    total_nm   = len(nm_list)

                    # Require minimum instruction density to avoid trivial methods
                    if total_nm >= 8 and total_math >= 6:
                        matched_bp: Optional[Tuple[str, str, str]] = None

                        # (x^y)+2*(x&y) = x+y  [OLLVM_add_xor_and]
                        if xor_c >= 1 and and_c >= 1 and shl_c >= 1 and add_c >= 1:
                            matched_bp = (
                                "OLLVM_bytecode_add_xor_and", "OLLVM",
                                "x+y ← (x^y)+2*(x&y) [bytecode density]",
                            )
                        # ~(~x & ~y) = x|y  [De Morgan, 2 not-int + and-int]
                        elif not_c >= 2 and and_c >= 1:
                            matched_bp = (
                                "OLLVM_bytecode_demorgan_or", "OLLVM",
                                "x|y ← ~(~x & ~y) [bytecode density]",
                            )
                        # (x|y)-(x&y) = x^y
                        elif or_c >= 1 and and_c >= 1 and sub_c >= 1:
                            matched_bp = (
                                "OLLVM_bytecode_xor_or_and", "OLLVM",
                                "x^y ← (x|y)-(x&y) [bytecode density]",
                            )
                        # (x|y)+(x&y) = x+y — requires higher density threshold
                        elif or_c >= 1 and and_c >= 1 and add_c >= 1 and total_math >= 9:
                            matched_bp = (
                                "OLLVM_bytecode_add_or_and", "OLLVM",
                                "x+y ← (x|y)+(x&y) [bytecode density]",
                            )

                        if matched_bp and not src:
                            # Only emit the bytecode finding if source analysis
                            # didn't already fire for the same method.
                            # (src != "" means source already ran; avoid duplicate)
                            pat_n, obf_src, desc = matched_bp
                            F["mba"].append({
                                "method":      mn,
                                "layer":       "DEX_bytecode",
                                "obfuscator":  obf_src,
                                "pattern":     pat_n,
                                "description": desc,
                                "original": (
                                    f"[bytecode: xor={xor_c} and={and_c} "
                                    f"or={or_c} add={add_c} not={not_c} "
                                    f"shl={shl_c}]"
                                ),
                                "simplified":  "[MBA arithmetic simplified]",
                                "z3_proof": (
                                    f"Bytecode density: {total_math}/"
                                    f"{total_nm} bitwise+arith ops → MBA"
                                ),
                                "z3_verified": False,
                            })
                            method_has_obf = True
                except Exception as e:
                    F["errors"].append(f"bytecode_mba@{mn}: {str(e)[:60]}")

                # Stage 4 (DEX): OLLVM MBA on decompiled source
                for pat in MBA_CATALOGUE:
                    matches = list(re.finditer(pat["regex"], src))
                    if not matches:
                        continue
                    proven, proof_str = z3_prove_equivalence(
                        pat["z3_obf"], pat["z3_simp"])
                    if not proven:
                        continue
                    for m in matches:
                        try:
                            simplified = pat["replace"](m)
                        except Exception:
                            simplified = "[simplified]"
                        F["mba"].append({
                            "method":      mn,
                            "layer":       "DEX",
                            "obfuscator":  pat["source"],
                            "pattern":     pat["name"],
                            "description": pat["desc"],
                            "original":    m.group(0),
                            "simplified":  simplified,
                            "z3_proof":    proof_str[:140],
                            "z3_verified": True,
                        })
                        method_has_obf = True
                        # DETECTION-ONLY: source-level MBA substitution is not
                        # a sound smali rewrite (register allocation, side
                        # effects, types), so it is never counted as a patch.
                        method_patches.append({
                            **m_ident,
                            "type":       "mba_src",
                            "instr":      "",
                            "operands":   "",
                            "original_line": _normalize_asm(m.group(0)),
                            "original":   m.group(0),
                            "simplified": simplified,
                            "action":     "detection_only",
                            "applied":    False,
                            "status":     "detection_only",
                        })

            # ── Stage 2c: Z3 CFF detection (lowered thresholds) ──────────
            # Threshold: out_degree >= 2 (not 3) to catch switch-based CFF
            # which OLLVM commonly generates with 2-way dispatchers
            try:
                in_deg:  Dict[int, int] = {}
                out_deg: Dict[int, int] = {}
                for bl in blocks:
                    ch = list(bl.childs)
                    out_deg[bl.start] = len(ch)
                    for _, _, c in ch:
                        if c:
                            in_deg[c.start] = in_deg.get(c.start, 0) + 1
                max_out = max(out_deg.values()) if out_deg else 0
                max_in  = max(in_deg.values())  if in_deg  else 0
                has_switch_dispatch = any(
                    (ins.get_name() or "").lower().strip()
                    in ("packed-switch", "sparse-switch")
                    for bl in blocks
                    for ins in bl.get_instructions()
                )
                # CFF: dispatcher block + convergence point.  A switch-based
                # dispatcher is the strong signal; a switch-less method needs
                # a higher out-degree and block count so ordinary if/else
                # control flow is not misclassified as flattening.
                cff_like = ((has_switch_dispatch and max_out >= 2)
                            or max_out >= 3)
                min_blocks = 5 if has_switch_dispatch else 8
                if cff_like and max_in >= 3 and len(blocks) >= min_blocks:
                    dv = Bool('disp')
                    cv = Bool('conv')
                    fv = Bool('cff2')
                    sc = Solver()
                    sc.add(
                        dv == (max_out >= 2),
                        cv == (max_in  >= 2),
                        fv == And(dv, cv),
                        fv == True,
                    )
                    if sc.check() == sat:
                        # ── Constant-dispatch CFF folding ───────────────────
                        # CFF can only be *structurally removed* (not merely
                        # detected) when the value fed into the dispatcher is
                        # a compile-time constant — i.e. the dispatch target
                        # is fixed regardless of caller input. We check for
                        # this by looking for a (packed-switch|sparse-switch)
                        # instruction whose index register was assigned from
                        # a `const*` instruction earlier in the SAME block
                        # (not a method parameter or computed value). When
                        # found, the switch can be soundly replaced with a
                        # direct goto to the one reachable case — this is the
                        # same constant-propagation technique used for opaque
                        # predicates, applied to the dispatcher instruction.
                        #
                        # When the dispatch value is NOT a compile-time
                        # constant (e.g. derived from a method parameter, as
                        # in genuine runtime-polymorphic control flow), no
                        # sound structural rewrite exists — this is true of
                        # any CFF deobfuscator, not a gap in this pipeline.
                        # In that case we keep the Z3-proven detection only.
                        cff_folded = False
                        try:
                            for bl in blocks:
                                block_consts_cff: Dict[str, int] = {}
                                for _ins in bl.get_instructions():
                                    _nm  = _ins.get_name().lower().strip()
                                    _out = _ins.get_output() or ""
                                    _pts = [p.strip() for p in _out.split(",")]
                                    if _nm.startswith("const") and len(_pts) >= 2:
                                        try:
                                            _rv = _pts[1]
                                            block_consts_cff[_pts[0]] = (
                                                int(_rv, 16) if _rv.startswith("0x")
                                                else int(_rv, 0))
                                        except Exception:
                                            pass
                                    elif _nm in ("packed-switch", "sparse-switch"):
                                        sw_reg = _pts[0] if _pts else None
                                        sw_label_match = re.search(r':\w+', _out)
                                        if (sw_reg and sw_reg in block_consts_cff
                                                and sw_label_match):
                                            # Dispatch index is a known
                                            # constant. Only packed-switch can
                                            # be soundly folded to a direct
                                            # goto; sparse-switch table layout
                                            # is not handled and stays
                                            # detection-only.
                                            if _nm == "sparse-switch":
                                                F["cff"].append({
                                                    "method":            mn,
                                                    "dispatcher_edges":  max_out,
                                                    "convergence_edges": max_in,
                                                    "total_blocks":      len(blocks),
                                                    "fold_status":       "sparse_switch_detect_only",
                                                    "const_index":       block_consts_cff[sw_reg],
                                                    "z3_proof": (
                                                        f"Z3 SAT: CFF confirmed; "
                                                        f"sparse-switch const index "
                                                        f"{block_consts_cff[sw_reg]} — "
                                                        f"sparse-switch folding "
                                                        f"unsupported, detection only."
                                                    ),
                                                })
                                                method_patches.append({
                                                    **m_ident,
                                                    "type":         "cff_fold",
                                                    "instr":        _nm,
                                                    "operands":     _out,
                                                    "original_line": instruction_line(_ins),
                                                    "switch_label": sw_label_match.group(0),
                                                    "const_index":  block_consts_cff[sw_reg],
                                                    "action":       "detection_only",
                                                    "applied":      False,
                                                    "status":       "detection_only",
                                                })
                                            else:
                                                F["cff"].append({
                                                    "method":            mn,
                                                    "dispatcher_edges":  max_out,
                                                    "convergence_edges": max_in,
                                                    "total_blocks":      len(blocks),
                                                    "fold_status":       "foldable_constant_dispatch",
                                                    "const_index":       block_consts_cff[sw_reg],
                                                    "switch_label":      sw_label_match.group(0),
                                                    "z3_proof": (
                                                        f"Z3 SAT: dispatcher(out_deg={max_out}≥2) ∧ "
                                                        f"convergence(in_deg={max_in}≥2) ∧ "
                                                        f"blocks={len(blocks)}≥5 → CFF confirmed. "
                                                        f"Dispatch index register {sw_reg}="
                                                        f"{block_consts_cff[sw_reg]} is compile-time "
                                                        f"constant → packed-switch foldable to direct goto."
                                                    ),
                                                })
                                                method_patches.append({
                                                    **m_ident,
                                                    "type":         "cff_fold",
                                                    "instr":        _nm,
                                                    "operands":     _out,
                                                    "original_line": instruction_line(_ins),
                                                    "action":       "fold_constant_switch",
                                                    "switch_label": sw_label_match.group(0),
                                                    "const_index":  block_consts_cff[sw_reg],
                                                    "applied":      True,
                                                    "status":       "verified",
                                                })
                                            cff_folded = True
                                            method_has_obf = True
                                            break
                                if cff_folded:
                                    break
                        except Exception as e:
                            F["errors"].append(f"cff_fold@{mn}: {str(e)[:60]}")

                        if not cff_folded:
                            # Genuine runtime dispatch — detection only,
                            # no sound structural rewrite exists.
                            F["cff"].append({
                                "method":            mn,
                                "dispatcher_edges":  max_out,
                                "convergence_edges": max_in,
                                "total_blocks":      len(blocks),
                                "fold_status":       "runtime_dispatch_detect_only",
                                "z3_proof": (
                                    f"Z3 SAT: dispatcher(out_deg={max_out}≥2) ∧ "
                                    f"convergence(in_deg={max_in}≥2) ∧ "
                                    f"blocks={len(blocks)}≥5 → CFF confirmed. "
                                    f"Dispatch index is not a compile-time "
                                    f"constant (caller/runtime-determined) — "
                                    f"structural folding not sound; reported "
                                    f"as detection only."
                                ),
                            })
                            method_has_obf = True
            except Exception as e:
                F["errors"].append(f"cff@{mn}: {str(e)[:60]}")

            # ── Conservative exact bytecode MBA sequence rewriting ────────
            # Only the two exactly-identified DEX instruction identities are
            # rewritten; everything else MBA-related stays detection-only.
            try:
                seq_patches = (detect_mba_instruction_sequences(blocks, method)
                               + detect_mba_masked_sequences(blocks, method))
                if seq_patches:
                    have_mba_finding = any(
                        x.get("method") == mn for x in F["mba"])
                    for sp in seq_patches:
                        method_patches.append(sp)
                        if not have_mba_finding:
                            F["mba"].append({
                                "method":      mn,
                                "layer":       "DEX_bytecode",
                                "obfuscator":  "OLLVM",
                                "pattern":     sp.get("pattern", "mba_sequence"),
                                "description": sp.get(
                                    "description",
                                    "exact MBA instruction sequence"),
                                "original":    " ; ".join(
                                    sp.get("original_lines", [])),
                                "simplified":  " ; ".join(
                                    sp.get("replacement_lines", [])),
                                "z3_proof":    sp.get(
                                    "z3_proof",
                                    "Exact DEX instruction-sequence identity "
                                    "verified; method-scoped rewrite"),
                                "z3_verified": bool(
                                    sp.get("z3_verified", True)),
                            })
                            have_mba_finding = True
                    method_has_obf = True
            except Exception as e:
                F["errors"].append(f"mba_seq@{mn}: {str(e)[:60]}")

            if method_patches:
                F["patches"][mn] = method_patches
                if any(p.get("applied", False) for p in method_patches):
                    F["patched"] += 1
            if method_has_obf:
                F["obf_methods"].add(mn)

        # ── Save patches + compute detection rate ─────────────────────────
        (work_dir / "dex_patches.json").write_text(
            json.dumps(F["patches"], indent=2))

        tm = F["total_methods"]
        om = len(F["obf_methods"])
        F["detection_rate_pct"]       = round(100.0 * om / tm, 2) if tm > 0 else 0.0
        F["methods_with_obfuscation"] = om
        F["obf_methods"]              = list(F["obf_methods"])

        # Diagnostic summary
        d = F["_diag"]
        logger.info(
            f"    DEX diagnostics: "
            f"methods={tm} | "
            f"with_source={d['methods_with_source']} | "
            f"no_source={d['methods_no_source']} | "
            f"with_consts={d['methods_with_consts']} | "
            f"if_instrs={d['if_instructions_seen']} | "
            f"xor_bytecode={d['xor_bytecode_found']} | "
            f"fill_array={d['fill_array_found']}"
        )

    except Exception:
        F["errors"].append(traceback.format_exc()[:1000])

    return F


# ══════════════════════════════════════════════════════════════════════════════
#  STAGE 3 + 5 — TRITON + LIEF + Z3  (native .so layer)
#
#  LIEF:   parse ELF, extract .text segment bytes + exported function VAs
#  Triton: instruction-by-instruction ARM64 symbolic execution per function,
#          builds Z3 ASTs for each register/flag expression
#  Z3:     Stage 3 — proves branch guards always-true/false (opaque predicates)
#          Stage 4 — matches Triton AST strings against MBA catalogue
#          Stage 5 — z3_prove_unknown_pattern() on guards not in catalogue
#  Patches: confirmed opcodes patched directly in .so binary bytes
#           always_true  → 0x14000000 (AArch64 unconditional B)
#           always_false → 0xD503201F (AArch64 NOP)
# ══════════════════════════════════════════════════════════════════════════════
def stage3_5_triton_z3(so_path: Path) -> Dict:
    """
    Stage 3: Triton symbolic execution on ARM64 .so binary.
    Stage 4: OLLVM MBA pattern detection on Triton Z3 ASTs.
    Stage 5: Z3 unknown-pattern detection on branch guard expressions.
    """
    F: Dict = {
        "so":              so_path.name,
        "funcs":           0,
        "opaque":          [],   # opaque predicates (Stages 3 + 5)
        "mba":             [],   # MBA findings (Stage 4 on ASTs)
        "strings":         [],   # string encryption in .so (Stage 3)
        "unknown":         [],   # novel patterns (Stage 5)
        "patches":         [],   # binary byte patches collected
        "patched_so_path": None, # path to LIEF-written patched .so
        "lief_patch_msg":  "",   # LIEF patch status message
        "status":          "ok", # ok | unsupported_arch | error
        "arch":            "",
        "errors":          [],
    }

    SO_SIZE_LIMIT = 12 * 1024 * 1024
    if so_path.stat().st_size > SO_SIZE_LIMIT:
        F["errors"].append(
            f"Skipped: {so_path.stat().st_size//1024}KB > 12MB limit")
        return F

    try:
        import lief
        from triton import (TritonContext, ARCH, MODE,
                            AST_REPRESENTATION, Instruction)
        from z3 import Solver, Not, unsat, sat, Z3Exception
    except ImportError as e:
        F["errors"].append(
            f"Missing native dependency: {e}. "
            f"Run setup_pipeline.sh to install LIEF and build Triton.")
        return F

    # ── LIEF: parse ELF ───────────────────────────────────────────────────
    try:
        binary = lief.parse(str(so_path))
        if binary is None:
            F["status"] = "error"
            F["errors"].append("LIEF: failed to parse ELF")
            return F

        # ── ELF machine/architecture check ────────────────────────────────
        # All Triton analysis and AArch64 patch encodings below assume
        # AArch64. Skip other architectures rather than mis-patching them.
        try:
            arch_obj = binary.header.machine_type
            arch_str = str(arch_obj).upper()
        except Exception:
            arch_obj = None
            arch_str = "UNKNOWN"
        F["arch"] = arch_str
        if ("AARCH64" not in arch_str) and ("ARM64" not in arch_str):
            F["status"] = "unsupported_arch"
            F["errors"].append(
                f"Skipped: ELF machine {arch_str} is not AArch64")
            return F

        text_sec = binary.get_section(".text")
        if text_sec is None:
            F["errors"].append("LIEF: no .text section found")
            return F

        text_bytes  = bytes(text_sec.content)
        text_va     = text_sec.virtual_address
        text_offset = text_sec.offset

        # Collect function entry points from export / dynamic symbols
        func_addrs: List[int] = []
        for sym in list(binary.exported_symbols) + list(binary.dynamic_symbols):
            if (hasattr(sym, 'type') and
                    str(sym.type).endswith('FUNC') and
                    sym.value != 0):
                func_addrs.append(sym.value)
        if not func_addrs:
            func_addrs = [binary.entrypoint]
        func_addrs = list(dict.fromkeys(func_addrs))[:MAX_SO_FUNCS]

    except Exception as e:
        F["errors"].append(f"LIEF parse error: {e}")
        return F

    so_bytes = bytearray(so_path.read_bytes())

    COND_BRANCHES = {
        "b.eq","b.ne","b.lt","b.gt","b.le","b.ge",
        "b.lo","b.hi","b.ls","b.hs","b.mi","b.pl",
        "b.vs","b.vc","cbz","cbnz","tbz","tbnz",
    }

    # ── Per-function symbolic execution ───────────────────────────────────
    for func_va in func_addrs:
        try:
            ctx = TritonContext()
            ctx.setArchitecture(ARCH.AARCH64)
            ctx.setMode(MODE.ALIGNED_MEMORY,    True)
            ctx.setMode(MODE.ONLY_ON_SYMBOLIZED, False)
            ctx.setAstRepresentationMode(AST_REPRESENTATION.PYTHON)

            # Map .text bytes into Triton memory
            for i, byte in enumerate(text_bytes):
                ctx.setConcreteMemoryValue(text_va + i, byte)

            # Symbolise ARM64 argument registers x0–x7
            for rn in ["x0","x1","x2","x3","x4","x5","x6","x7"]:
                reg = getattr(ctx.registers, rn)
                ctx.symbolizeRegister(reg, f"sym_{rn}@{hex(func_va)}")

            F["funcs"] += 1
            pc: int     = func_va
            steps: int  = 0
            visited: Set[int] = set()

            while steps < MAX_SO_STEPS:
                steps += 1
                if pc in visited:
                    break
                visited.add(pc)

                try:
                    raw = bytes([ctx.getConcreteMemoryValue(pc + i)
                                 for i in range(4)])
                except Exception:
                    break

                instr = Instruction(pc, raw)
                try:
                    if not ctx.processing(instr):
                        break
                except Exception:
                    pc += 4
                    continue

                mnemonic = instr.getDisassembly().split()[0].lower()

                if mnemonic not in COND_BRANCHES:
                    pc = instr.getNextAddress()
                    if pc == 0:
                        break
                    continue

                # ── Triton → Z3 AST for branch guard ─────────────────────
                try:
                    path_cs = ctx.getPathConstraints()
                    if not path_cs:
                        pc = instr.getNextAddress(); continue
                    br_cs = path_cs[-1].getBranchConstraints()
                    if not br_cs:
                        pc = instr.getNextAddress(); continue

                    branch     = br_cs[0]
                    guard_ast  = branch["constraint"]
                    taken_va   = branch["taken"]
                    fall_va    = branch["notTaken"]

                    # Convert Triton AST → Z3 expression (Stage 3)
                    guard_z3 = ctx.getAstContext().tritonToZ3(guard_ast)

                    s_t = Solver(); s_t.set("timeout", 800)
                    s_f = Solver(); s_f.set("timeout", 800)
                    s_t.add(guard_z3)
                    s_f.add(Not(guard_z3))
                    r_t = s_t.check()
                    r_f = s_f.check()

                    hint = None
                    if r_t == sat   and r_f == unsat: hint = "always_true"
                    elif r_t == unsat and r_f == sat:  hint = "always_false"

                    file_offset = text_offset + (pc - text_va)

                    if hint:
                        patch_bytes: Optional[bytes] = None
                        patch_status = "applied"
                        patch_reason = hint
                        if hint == "always_false":
                            # NOP never changes the fall-through path; sound.
                            patch_bytes = bytes([0x1F, 0x20, 0x03, 0xD5])
                        else:
                            # always_true: encode a REAL AArch64 unconditional
                            # branch to the taken target, not B #0.
                            delta = taken_va - pc
                            if delta % 4 != 0:
                                patch_status = "detection_only"
                                patch_reason = "unaligned_branch_target"
                            else:
                                word_off = delta >> 2
                                if not (-(1 << 25) <= word_off < (1 << 25)):
                                    patch_status = "detection_only"
                                    patch_reason = "branch_out_of_range"
                                else:
                                    word = 0x14000000 | (word_off & 0x03FFFFFF)
                                    patch_bytes = word.to_bytes(4, "little")
                        orig = bytes(so_bytes[file_offset:file_offset+4])
                        F["opaque"].append({
                            "function":     hex(func_va),
                            "address":      hex(pc),
                            "mnemonic":     mnemonic,
                            "type":         hint,
                            "taken_addr":   hex(taken_va),
                            "fall_addr":    hex(fall_va),
                            "file_offset":  hex(file_offset),
                            "patch_status": patch_status,
                            "patch_reason": patch_reason,
                            "z3_proof": (
                                f"Triton→Z3: guard "
                                f"{'SAT' if r_t==sat else 'UNSAT'}, "
                                f"NOT(guard) "
                                f"{'SAT' if r_f==sat else 'UNSAT'} "
                                f"→ {hint}"
                            ),
                        })
                        if patch_bytes is not None:
                            F["patches"].append({
                                "offset":          file_offset,
                                "va":              pc,   # ARM64 VA for LIEF patch_address()
                                "original_bytes":  orig.hex(),
                                "patched_bytes":   patch_bytes.hex(),
                                "reason":          hint,
                            })
                            so_bytes[file_offset:file_offset+4] = patch_bytes

                    # ── Stage 4: OLLVM MBA on Triton AST string ───────────
                    ast_str = str(guard_z3)
                    for pat in MBA_CATALOGUE:
                        if re.search(pat["regex"], ast_str):
                            proven, proof_str = z3_prove_equivalence(
                                pat["z3_obf"], pat["z3_simp"], bits=64)
                            if proven:
                                F["mba"].append({
                                    "function":    hex(func_va),
                                    "address":     hex(pc),
                                    "layer":       "native",
                                    "obfuscator":  pat["source"],
                                    "pattern":     pat["name"],
                                    "description": pat["desc"],
                                    "ast_expr":    ast_str[:120],
                                    "z3_proof":    proof_str[:140],
                                })

                    # ── Stage 5: Z3 unknown-pattern detection ─────────────
                    if hint is None:  # not already identified as opaque
                        is_novel, novel_proof = z3_prove_unknown_pattern(
                            guard_z3, bits=64)
                        if is_novel:
                            F["unknown"].append({
                                "function":  hex(func_va),
                                "address":   hex(pc),
                                "mnemonic":  mnemonic,
                                "ast_expr":  ast_str[:120],
                                "z3_proof":  novel_proof,
                                "note": (
                                    "Branch guard simplifies to a constant "
                                    "— potential novel MBA/opaque pattern "
                                    "not in OLLVM catalogue"
                                ),
                            })

                    pc = taken_va if hint != "always_false" else fall_va
                    continue

                except (Z3Exception, Exception):
                    pass

                pc = instr.getNextAddress()
                if pc == 0:
                    break

        except Exception as e:
            F["errors"].append(f"fn {hex(func_va)}: {str(e)[:120]}")

    # ── LIEF: write patched .so (ELF-aware, preserves section/dynamic tables) ──
    if F["patches"]:
        patched_out = so_path.parent / (so_path.stem + "_lief_patched.so")
        ok, msg = patch_so_with_lief(so_path, F["patches"], patched_out)
        F["lief_patch_msg"] = msg
        if ok and patched_out.exists():
            F["patched_so_path"] = str(patched_out)
            logger.info(f"  [LIEF] {msg}")
        else:
            # Fallback already attempted inside patch_so_with_lief — keep raw bytes
            try:
                so_path.write_bytes(bytes(so_bytes))
                F["patched_so_path"] = str(so_path)
                F["lief_patch_msg"] += " | raw-byte fallback used"
            except Exception as e:
                F["errors"].append(f"Patch write failed (all methods): {e}")

    return F


# ══════════════════════════════════════════════════════════════════════════════
#  CFG RE-ANALYSIS  (lightweight — runs on rebuilt APK for "after" snapshot)
# ══════════════════════════════════════════════════════════════════════════════
def cfg_after_analysis(apk_path: Path) -> Dict:
    """
    Re-runs Androguard CFG extraction on the deobfuscated APK.
    No Z3, no patching — only builds cfg_graphs for after-comparison.
    """
    cfg_graphs: Dict = {}
    try:
        from androguard.misc import AnalyzeAPK
        with _Quiet():
            _a, _d, dx = AnalyzeAPK(str(apk_path))
        for ma in dx.get_methods():
            if ma.is_external():
                continue
            method = ma.get_method()
            if method.get_code() is None:
                continue
            mn = method_key(method)
            try:
                blocks = list(ma.get_basic_blocks().gets())  # ma not method
                cfg_graphs[mn] = build_cfg_snapshot(blocks)
            except Exception:
                pass
    except Exception:
        pass
    return cfg_graphs


# ══════════════════════════════════════════════════════════════════════════════
#  DETECTION RATE — RE-ANALYSIS ON REBUILT APK
#  Runs the same Z3 detection logic on the rebuilt APK (no patches applied)
#  to measure residual obfuscation after deobfuscation.
# ══════════════════════════════════════════════════════════════════════════════
def detection_rate_after(apk_path: Path) -> Dict:
    """
    Rerun the SAME stage1_2_androguard_z3() detection on the rebuilt APK in a
    temporary work directory and return compatible before/after keys. Native
    "after" data is NOT re-analysed here, so it is reported explicitly as
    unavailable (None) rather than being silently reported as zero.
    """
    import tempfile
    result: Dict = {
        "total_methods":            0,
        "methods_with_obfuscation": 0,
        "detection_rate_pct":       0.0,
        "opaque_count": 0, "mba_count": 0,
        "string_count": 0, "cff_count": 0,
        "native_after_available":   False,
        "native_after":             None,
        "detection_after_valid":    False,
        "errors":                   [],
    }
    tmp = Path(tempfile.mkdtemp(prefix="det_after_"))
    try:
        F = stage1_2_androguard_z3(apk_path, tmp)
        result["total_methods"]            = F.get("total_methods", 0)
        result["methods_with_obfuscation"] = F.get("methods_with_obfuscation", 0)
        result["detection_rate_pct"]       = F.get("detection_rate_pct", 0.0)
        result["opaque_count"]             = len(F.get("opaque",  []))
        result["mba_count"]                = len(F.get("mba",     []))
        result["string_count"]             = len(F.get("strings", []))
        result["cff_count"]                = len(F.get("cff",     []))
        result["errors"]                   = F.get("errors", [])
        result["detection_after_valid"]    = True
    except Exception as e:
        result["errors"].append(str(e))
        result["detection_after_valid"] = False
    finally:
        shutil.rmtree(str(tmp), ignore_errors=True)
    return result


# ══════════════════════════════════════════════════════════════════════════════
#  LIEF NATIVE PATCHING
#  patch_so_with_lief  — writes ELF-aware patched binary via LIEF
#  inject_native_libs  — replaces .so files in apktool-decoded lib/ directory
# ══════════════════════════════════════════════════════════════════════════════
def patch_so_with_lief(so_path: Path, patches: List[Dict],
                       output_path: Path) -> Tuple[bool, str]:
    """
    Apply Z3-proven binary patches to an ARM64 ELF .so using LIEF.

    Strategy (two-tier):
      1. Primary — LIEF binary.patch_address(va, bytes):
           Uses the virtual address (pc at time of branch) stored in each
           patch dict under the key "va".  LIEF re-serialises the entire ELF
           so section headers, dynamic tables and reloc chains stay coherent.
      2. Fallback — file-offset raw byte overwrite:
           If LIEF parsing fails (stripped / packed .so), falls back to a
           direct bytearray overwrite using the "offset" key, then writes
           via Path.write_bytes.  The patched file is still written to
           output_path so the caller always gets a consistent path.

    Args:
        so_path     : original (unpatched) .so path
        patches     : list of dicts with at minimum:
                        "va"            – int virtual address (preferred)
                        "offset"        – int file offset     (fallback)
                        "patched_bytes" – hex string of replacement bytes
        output_path : where to write the patched binary

    Returns:
        (success: bool, message: str)
    """
    if not patches:
        # Nothing to patch — copy original so rebuild_apk still has a path
        try:
            shutil.copy2(str(so_path), str(output_path))
            return True, "No patches — original .so copied as-is"
        except Exception as e:
            return False, f"Copy failed: {e}"

    # ── Primary: LIEF ELF-aware patching ─────────────────────────────────────
    try:
        import lief
        binary = lief.parse(str(so_path))
        if binary is None:
            raise RuntimeError("LIEF returned None — may be a packed/corrupt ELF")

        applied = 0
        skipped = 0
        for p in patches:
            try:
                pb = bytes.fromhex(p.get("patched_bytes", ""))
                if not pb:
                    skipped += 1
                    continue
                va = p.get("va")
                if va is not None and va != 0:
                    # ELF-aware: LIEF handles reloc fixup internally
                    binary.patch_address(va, list(pb))
                    applied += 1
                else:
                    # No VA recorded — derive from file offset + section base
                    file_off = p.get("offset")
                    if file_off is None:
                        skipped += 1
                        continue
                    resolved = False
                    for sec in binary.sections:
                        if (sec.offset <= file_off <
                                sec.offset + max(sec.size, 1)):
                            va_derived = (sec.virtual_address
                                          + (file_off - sec.offset))
                            binary.patch_address(va_derived, list(pb))
                            applied += 1
                            resolved = True
                            break
                    if not resolved:
                        skipped += 1
            except Exception:
                skipped += 1

        if applied == 0:
            # Never report success when nothing was actually patched.
            return False, (f"LIEF applied 0/{len(patches)} locations "
                           f"(skipped {skipped}) — no patch written")
        binary.write(str(output_path))
        msg = (f"LIEF patched {applied}/{len(patches)} "
               f"locations (skipped {skipped}) → {output_path.name}")
        return True, msg

    except Exception as lief_err:
        pass  # fall through to raw-byte fallback

    # ── Fallback: raw byte overwrite ──────────────────────────────────────────
    try:
        raw = bytearray(so_path.read_bytes())
        applied = 0
        for p in patches:
            off = p.get("offset")
            pb  = bytes.fromhex(p.get("patched_bytes", ""))
            if off is not None and pb:
                raw[off: off + len(pb)] = pb
                applied += 1
        if applied == 0:
            return False, (f"Raw-byte fallback applied 0/{len(patches)} "
                           f"locations — no patch written")
        output_path.write_bytes(bytes(raw))
        return True, (f"Raw-byte fallback patched {applied}/{len(patches)} "
                      f"locations (LIEF unavailable/failed)")
    except Exception as raw_err:
        return False, f"All patching methods failed — LIEF: {lief_err}; raw: {raw_err}"


_ABI_ELF_MACHINES = {
    "arm64-v8a":   183,  # EM_AARCH64
    "armeabi-v7a": 40,   # EM_ARM
    "armeabi":     40,
    "x86":         3,    # EM_386
    "x86_64":      62,   # EM_X86_64
}


def _elf_machine(path: Path) -> Optional[int]:
    try:
        head = path.read_bytes()[:20]
        if len(head) < 20 or head[:4] != b"\x7fELF":
            return None
        endian = "little" if head[5] == 1 else "big"
        return int.from_bytes(head[18:20], endian)
    except Exception:
        return None


def _abi_matches_elf(abi: str, so_path: Path) -> bool:
    expected = _ABI_ELF_MACHINES.get(abi)
    if expected is None:
        return True  # unknown ABI name — do not block on a guess
    actual = _elf_machine(so_path)
    if actual is None:
        return False
    return actual == expected


def inject_native_libs(decoded_dir: Path,
                       patched_sos: Dict[str, Path]) -> Dict:
    """
    Replace .so files inside an apktool-decoded APK directory with
    LIEF-patched versions, matching on (ABI, basename) rather than basename
    alone.

    apktool extracts lib/<abi>/<name>.so.  Keys in `patched_sos` are
    "abi/<name>.so" (e.g. "arm64-v8a/libfoo.so").  A patched binary is only
    injected into an ABI whose ELF architecture matches; mismatches are
    recorded as unsupported_abi_injection instead of being copied in.

    Returns:
        {"replaced": int, "unsupported": [keys], "skipped": [keys]}
    """
    replaced = 0
    unsupported: List[str] = []
    skipped: List[str] = []
    lib_root = decoded_dir / "lib"
    if not lib_root.exists():
        logger.debug("inject_native_libs: no lib/ dir in decoded APK")
        return {"replaced": 0, "unsupported": [], "skipped": []}

    for abi_dir in lib_root.iterdir():
        if not abi_dir.is_dir():
            continue
        abi = abi_dir.name
        for so_file in abi_dir.glob("*.so"):
            key = f"{abi}/{so_file.name}"
            patched_src = patched_sos.get(key)
            if patched_src is None:
                # Backwards-compatible fallback for basename-only keys.
                patched_src = patched_sos.get(so_file.name)
            if patched_src is None or not patched_src.exists():
                continue
            if not _abi_matches_elf(abi, patched_src):
                unsupported.append(key)
                logger.warning(
                    f"  [LIEF] unsupported_abi_injection: {key} "
                    f"(patched ELF machine={_elf_machine(patched_src)}, "
                    f"abi={abi})")
                continue
            try:
                shutil.copy2(str(patched_src), str(so_file))
                replaced += 1
                logger.info(
                    f"  [LIEF] Injected {so_file.name} → "
                    f"{abi}/{so_file.name} "
                    f"({patched_src.stat().st_size // 1024}KB)")
            except Exception as e:
                skipped.append(key)
                logger.warning(
                    f"  [LIEF] Could not replace {so_file}: {e}")

    return {"replaced": replaced, "unsupported": unsupported,
            "skipped": skipped}


# ══════════════════════════════════════════════════════════════════════════════
#  APK REBUILD  (apktool decode → smali patch → native inject → recompile)
# ══════════════════════════════════════════════════════════════════════════════
LAST_REBUILD_APPLIED = 0
LAST_REBUILD_STATUS = "no_patches"
LAST_REBUILD_MSG = ""
LAST_NATIVE_INJECTED = 0
LAST_NATIVE_UNSUPPORTED: List[str] = []
LAST_SIGNED = False
LAST_ALIGNED = False
LAST_INSTALLABLE_CLAIM = False

SUPPORTED_PATCH_ACTIONS = {
    "replace_with_nop",
    "replace_with_goto",
    "replace_instruction_sequence",
    "fold_constant_switch",
}


def count_supported_patches(patches: Dict) -> int:
    """Count patches that are both marked applied and mechanically supported."""
    n = 0
    if not patches:
        return 0
    for ps in patches.values():
        for p in ps:
            if not isinstance(p, dict):
                continue
            if p.get("applied", True) is False:
                continue
            action = p.get("action", "")
            if action not in SUPPORTED_PATCH_ACTIONS:
                continue
            if (action == "fold_constant_switch"
                    and p.get("instr") == "sparse-switch"):
                continue
            n += 1
    return n


def _find_android_tool(name: str) -> Optional[str]:
    """Locate an Android SDK/apt tool (zipalign, apksigner, keytool)."""
    found = shutil.which(name)
    if found:
        return found
    roots: List[Path] = []
    env_root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if env_root:
        roots.append(Path(env_root))
    roots += [
        Path.home() / "Android" / "Sdk",
        Path.home() / "Library" / "Android" / "sdk",
        Path("/opt/android-sdk"),
        Path("/usr/lib/android-sdk"),
    ]
    for root in roots:
        try:
            for c in sorted(root.glob(f"build-tools/*/{name}"), reverse=True):
                if c.exists():
                    return str(c)
        except Exception:
            pass
    for c in (f"/usr/bin/{name}", f"/usr/local/bin/{name}"):
        if Path(c).exists():
            return c
    return None


def _parse_smali_class(line: str) -> Optional[str]:
    m = re.search(r'(L[^;\s]+;)', line.strip())
    return m.group(1) if m else None


def _parse_smali_method_header(line: str) -> Optional[Tuple[str, str]]:
    s = line.strip()
    if not s.startswith(".method"):
        return None
    m = re.search(r'([\w$<>]+)(\([^)]*\)\S*)', s)
    if not m:
        return None
    return m.group(1), m.group(2)


def _patch_identity(p: Dict, outer_key: str) -> Tuple[str, str, str]:
    cn = p.get("class_name", "")
    nm = p.get("method_name", "")
    desc = p.get("descriptor", "")
    if not (cn and nm and desc) and "->" in outer_key:
        m = re.match(r'^(?P<cn>L.*;)->(?P<nm>[^(]+)(?P<desc>\(.*)$',
                     outer_key)
        if m:
            cn = cn or m.group("cn")
            nm = nm or m.group("nm")
            desc = desc or m.group("desc")
    return cn, nm, desc


def _apply_patches_to_method(region: List[str],
                             method_patches: List[Dict]) -> Tuple[List[str], int]:
    """Apply supported patches to one smali method region.

    Only exact, method-scoped matches are rewritten. Returns (region, applied).
    """
    applied = 0

    for p in method_patches:
        if not isinstance(p, dict):
            continue
        if p.get("applied", True) is False:
            continue
        action = p.get("action", "")
        if action not in SUPPORTED_PATCH_ACTIONS:
            continue

        if action in ("replace_with_nop", "replace_with_goto"):
            orig_norm = _normalize_asm(p.get("original_line", ""))
            if not orig_norm:
                continue
            for idx in range(1, max(len(region) - 1, 1)):
                raw = region[idx]
                if _normalize_asm(raw) != orig_norm:
                    continue
                indent = raw[:len(raw) - len(raw.lstrip())]
                if action == "replace_with_nop":
                    region[idx] = f"{indent}nop\n"
                    applied += 1
                else:
                    lm = re.search(r':\w+', raw)
                    if not lm:
                        lm = re.search(r':\w+', p.get("operands", ""))
                    if not lm:
                        continue
                    region[idx] = f"{indent}goto {lm.group(0)}\n"
                    applied += 1
                break

        elif action == "replace_instruction_sequence":
            orig_lines = p.get("original_lines") or []
            repl_lines = p.get("replacement_lines") or []
            if not orig_lines or not repl_lines:
                continue
            orig_norm = [_normalize_asm(x) for x in orig_lines]
            seq_len = len(orig_norm)
            for start in range(1, len(region) - seq_len):
                ok = True
                for t in range(seq_len):
                    if _normalize_asm(region[start + t]) != orig_norm[t]:
                        ok = False
                        break
                if not ok:
                    continue
                indent = region[start][:len(region[start]) - len(region[start].lstrip())]
                new_block = []
                for r in repl_lines:
                    txt = _normalize_asm(r)
                    new_block.append(f"{indent}{txt}\n")
                region[start:start + seq_len] = new_block
                applied += 1
                break

        elif action == "fold_constant_switch":
            if p.get("instr") == "sparse-switch":
                continue
            label = (p.get("switch_label") or "").strip().lstrip(":")
            if not label:
                continue
            const_idx = p.get("const_index")
            try:
                const_idx = int(const_idx)
            except Exception:
                continue
            # Locate the packed-switch payload table for this exact label.
            base_val = None
            case_labels: List[str] = []
            table_idx = None
            for j in range(1, len(region) - 1):
                if region[j].strip() != f":{label}":
                    continue
                nxt = region[j + 1].strip() if j + 1 < len(region) else ""
                if not nxt.startswith(".packed-switch"):
                    break  # sparse-switch or malformed -> unsupported
                bm = re.search(r'\.packed-switch\s+(0x[\da-fA-F]+|\d+)', nxt)
                if not bm:
                    break
                base_val = int(bm.group(1), 16 if bm.group(1).startswith("0x") else 10)
                k = j + 2
                while k < len(region) and ".end packed-switch" not in region[k]:
                    lbl = region[k].strip()
                    if lbl.startswith(":"):
                        case_labels.append(lbl)
                    k += 1
                table_idx = j
                break
            if base_val is None or table_idx is None:
                continue
            rel = const_idx - base_val
            if not (0 <= rel < len(case_labels)):
                continue
            target_case = case_labels[rel]
            # Replace only the packed-switch instruction referencing this label.
            for idx in range(1, len(region) - 1):
                raw = region[idx]
                s = raw.strip()
                if not s.startswith("packed-switch"):
                    continue
                if f":{label}" not in s:
                    continue
                indent = raw[:len(raw) - len(raw.lstrip())]
                region[idx] = f"{indent}goto {target_case}\n"
                applied += 1
                break

    return region, applied


def _try_align_and_sign(built_path: Path, final_path: Path,
                        tmp_root: Path) -> None:
    """Optionally zipalign then apksigner; update the LAST_* flags."""
    global LAST_ALIGNED, LAST_SIGNED, LAST_INSTALLABLE_CLAIM
    LAST_ALIGNED = False
    LAST_SIGNED = False
    LAST_INSTALLABLE_CLAIM = False

    aligned_path = built_path
    zipalign = _find_android_tool("zipalign")
    if zipalign:
        aligned_tmp = tmp_root / "aligned.apk"
        try:
            r = subprocess.run(
                [zipalign, "-f", "4", str(built_path), str(aligned_tmp)],
                capture_output=True, text=True, timeout=300)
            if r.returncode == 0 and aligned_tmp.exists():
                aligned_path = aligned_tmp
                LAST_ALIGNED = True
        except Exception:
            pass

    signed_path = aligned_path
    apksigner = _find_android_tool("apksigner")
    if apksigner:
        keystore = Path.home() / ".android" / "debug.keystore"
        keytool = _find_android_tool("keytool") or shutil.which("keytool")
        if not keystore.exists() and keytool:
            try:
                keystore.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(
                    [keytool, "-genkeypair", "-v", "-keystore", str(keystore),
                     "-storepass", "android", "-alias", "androiddebugkey",
                     "-keypass", "android", "-keyalg", "RSA", "-keysize", "2048",
                     "-validity", "10000", "-dname",
                     "CN=Android Debug,O=Android,C=US"],
                    capture_output=True, text=True, timeout=120)
            except Exception:
                pass
        if keystore.exists():
            signed_tmp = tmp_root / "signed.apk"
            try:
                r = subprocess.run(
                    [apksigner, "sign", "--ks", str(keystore),
                     "--ks-pass", "pass:android", "--key-pass", "pass:android",
                     "--ks-key-alias", "androiddebugkey",
                     "--out", str(signed_tmp), str(aligned_path)],
                    capture_output=True, text=True, timeout=600)
                if r.returncode == 0 and signed_tmp.exists():
                    signed_path = signed_tmp
                    LAST_SIGNED = True
            except Exception:
                pass

    shutil.copy2(str(signed_path), str(final_path))
    LAST_INSTALLABLE_CLAIM = bool(LAST_ALIGNED and LAST_SIGNED)


def rebuild_apk(apk_path: Path, work_dir: Path,
                patches: Dict, out_apk: Path,
                native_patches: Optional[Dict[str, Path]] = None) -> bool:
    """
    Decompiles APK with apktool, applies only sound/verified smali patches,
    injects ABI-matched LIEF-patched native .so files, then recompiles.

    Patch application is exact and method-scoped:
      * replace_with_nop / replace_with_goto need class + method name/descriptor
        + exact normalized original_line match inside that method.
      * replace_instruction_sequence finds the exact contiguous normalized
        instruction sequence inside the method.
      * fold_constant_switch supports packed-switch only, scoped to
        class+method+label; sparse-switch is unsupported.
    The unsafe string const-string pass has been removed.

    Sets module globals LAST_REBUILD_APPLIED / LAST_REBUILD_STATUS / ...
    """
    global LAST_REBUILD_APPLIED, LAST_REBUILD_STATUS, LAST_REBUILD_MSG
    global LAST_NATIVE_INJECTED, LAST_NATIVE_UNSUPPORTED

    LAST_REBUILD_APPLIED = 0
    LAST_REBUILD_STATUS = "no_patches"
    LAST_REBUILD_MSG = ""
    LAST_NATIVE_INJECTED = 0
    LAST_NATIVE_UNSUPPORTED = []

    APKTOOL_BIN = shutil.which("apktool")
    if not APKTOOL_BIN:
        for candidate in [
            "/usr/bin/apktool", "/usr/local/bin/apktool",
            str(Path.home() / "bin" / "apktool"),
            str(Path.home() / ".local" / "bin" / "apktool"),
            "/opt/apktool/apktool",
        ]:
            if Path(candidate).exists():
                APKTOOL_BIN = candidate
                break
    if not APKTOOL_BIN:
        system_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        for d in system_path.split(":"):
            p = Path(d) / "apktool"
            if p.exists():
                APKTOOL_BIN = str(p)
                break
    if not APKTOOL_BIN:
        logger.warning("apktool not found — skipping rebuild")
        LAST_REBUILD_STATUS = "rebuild_failed"
        LAST_REBUILD_MSG = "apktool not found"
        return False
    logger.info(f"  apktool found at: {APKTOOL_BIN}")

    # Group supported patches by full method identity.
    grouped: Dict[Tuple[str, str, str], List[Dict]] = {}
    for mk, ps in (patches or {}).items():
        for p in ps:
            if not isinstance(p, dict):
                continue
            if p.get("applied", True) is False:
                continue
            action = p.get("action", "")
            if action not in SUPPORTED_PATCH_ACTIONS:
                continue
            if action == "fold_constant_switch" and p.get("instr") == "sparse-switch":
                continue
            cn, nm, desc = _patch_identity(p, mk)
            if not (cn and nm and desc):
                continue
            grouped.setdefault((cn, nm, desc), []).append(p)

    import tempfile
    tmp_root = Path(tempfile.mkdtemp(prefix="apk_rebuild_"))
    tmp_apk = tmp_root / apk_path.name
    tmp_dec = tmp_root / "decoded"
    tmp_out = tmp_root / out_apk.name
    env = {**os.environ, "_JAVA_OPTIONS": "-Xmx2g -Xms256m"}

    try:
        logger.info("  Copying APK to /tmp for fast rebuild...")
        shutil.copy2(str(apk_path), str(tmp_apk))
        logger.info(f"  Copied: {tmp_apk.stat().st_size // 1024}KB")

        decode_strategies = [
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f"],
             "standard"),
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f",
              "--only-main-classes"], "only-main-classes"),
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f", "-r"],
             "no-res-decode (-r)"),
        ]
        decoded = False
        last_err = ""
        for dcmd, dlabel in decode_strategies:
            if tmp_dec.exists():
                shutil.rmtree(str(tmp_dec), ignore_errors=True)
            logger.info(f"  apktool decode strategy: {dlabel}")
            r = subprocess.run(dcmd, capture_output=True, text=True,
                               timeout=900, env=env)
            last_err = r.stderr
            if r.returncode == 0:
                logger.info(f"  apktool decode OK ({dlabel})")
                decoded = True
                break
            logger.warning(
                f"  Decode '{dlabel}' failed (rc={r.returncode}): "
                f"{r.stderr[-200:].strip()}")
        if not decoded:
            LAST_REBUILD_STATUS = "rebuild_failed"
            LAST_REBUILD_MSG = f"apktool decode failed: {last_err[-200:].strip()}"
            logger.error("apktool: all decode strategies failed")
            return False

        # ── Apply supported smali patches, exact and method-scoped ────────
        smali_dirs = [tmp_dec / "smali"] + list(tmp_dec.glob("smali_classes*"))
        patched_files = 0
        smali_applied = 0

        if grouped:
            for smali_root in smali_dirs:
                if not smali_root.exists():
                    continue
                for sf in smali_root.rglob("*.smali"):
                    try:
                        lines = sf.read_text(
                            encoding="utf-8", errors="replace"
                        ).splitlines(keepends=True)
                        cur_class = None
                        for raw in lines:
                            if raw.strip().startswith(".class"):
                                cur_class = _parse_smali_class(raw)
                                break
                        if not cur_class:
                            continue
                        if not any(k[0] == cur_class for k in grouped):
                            continue

                        out_lines: List[str] = []
                        i = 0
                        file_applied = 0
                        while i < len(lines):
                            raw = lines[i]
                            mh = _parse_smali_method_header(raw.strip())
                            if not mh:
                                out_lines.append(raw)
                                i += 1
                                continue
                            j = i + 1
                            while j < len(lines) and lines[j].strip() != ".end method":
                                j += 1
                            region = lines[i:j + 1]
                            key = (cur_class, mh[0], mh[1])
                            ps = grouped.get(key)
                            if ps:
                                region, applied = _apply_patches_to_method(region, ps)
                                file_applied += applied
                            out_lines.extend(region)
                            i = j + 1

                        if file_applied:
                            sf.write_text("".join(out_lines), encoding="utf-8")
                            patched_files += 1
                            smali_applied += file_applied
                    except Exception as e:
                        logger.warning(f"  smali patch error {sf}: {e}")
        logger.info(f"  Smali patched: {patched_files} files, "
                    f"{smali_applied} patch application(s)")

        # ── Inject ABI-matched LIEF-patched native .so files ──────────────
        native_injected = 0
        if native_patches:
            inj = inject_native_libs(tmp_dec, native_patches)
            native_injected = inj.get("replaced", 0)
            LAST_NATIVE_UNSUPPORTED = inj.get("unsupported", [])
            LAST_NATIVE_INJECTED = native_injected
            logger.info(
                f"  Native .so injected: {native_injected} file(s); "
                f"unsupported ABI: {LAST_NATIVE_UNSUPPORTED}")
        else:
            logger.info("  Native .so inject: no LIEF patches available")

        # ── Build — try 3 strategies ──────────────────────────────────────
        strategies = [
            ([APKTOOL_BIN, "b", str(tmp_dec), "-o", str(tmp_out)],
             "standard"),
            ([APKTOOL_BIN, "b", str(tmp_dec), "-o", str(tmp_out),
              "--use-aapt2"], "aapt2"),
            ([APKTOOL_BIN, "b", str(tmp_dec), "-o", str(tmp_out),
              "--no-res"], "no-res"),
        ]
        built = False
        for cmd, label in strategies:
            if tmp_out.exists():
                tmp_out.unlink()
            logger.info(f"  apktool build strategy: {label}")
            try:
                r = subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=900, env=env)
            except subprocess.TimeoutExpired:
                logger.warning(f"  Strategy '{label}' timed out (900s)")
                continue
            if r.returncode == 0 and tmp_out.exists():
                logger.info(
                    f"  Build OK ({label}): {tmp_out.stat().st_size // 1024}KB")
                built = True
                break
            logger.warning(
                f"  Strategy '{label}' failed: {r.stderr[:200].strip()}")

        if not built:
            LAST_REBUILD_STATUS = "rebuild_failed"
            LAST_REBUILD_MSG = "apktool build failed"
            logger.error("apktool: all build strategies failed")
            return False

        # ── Copy result back (align/sign where available) ─────────────────
        out_apk.parent.mkdir(parents=True, exist_ok=True)
        _try_align_and_sign(tmp_out, out_apk, tmp_root)

        LAST_REBUILD_APPLIED = smali_applied + native_injected
        if LAST_REBUILD_APPLIED == 0:
            LAST_REBUILD_STATUS = "detection_only"
            LAST_REBUILD_MSG = (
                "build succeeded but no patch was mechanically applied")
            try:
                out_apk.unlink()
            except Exception:
                pass
            logger.warning(f"  {LAST_REBUILD_MSG}")
            return False
        LAST_REBUILD_STATUS = "rebuilt"
        LAST_REBUILD_MSG = (
            f"smali_applied={smali_applied} native_injected={native_injected} "
            f"aligned={LAST_ALIGNED} signed={LAST_SIGNED}")
        logger.info(f"  Rebuilt: {out_apk.name} | {LAST_REBUILD_MSG}")
        return True

    except Exception as e:
        LAST_REBUILD_STATUS = "rebuild_failed"
        LAST_REBUILD_MSG = str(e)
        logger.error(f"rebuild error: {e}")
        logger.debug(traceback.format_exc())
        return False
    finally:
        shutil.rmtree(str(tmp_root), ignore_errors=True)


# ══════════════════════════════════════════════════════════════════════════════
#  HTML REPORT GENERATION
# ══════════════════════════════════════════════════════════════════════════════
def _esc(v) -> str:
    return (str(v).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;'))

_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',monospace;background:#0d1117;
     color:#c9d1d9;padding:28px;line-height:1.5}
h1{color:#58a6ff;font-size:1.6em;margin-bottom:4px}
h2{color:#79c0ff;font-size:1em;margin:22px 0 8px;
   border-bottom:1px solid #30363d;padding-bottom:4px}
h3{color:#8b949e;font-size:.88em;margin:14px 0 6px}
.meta{color:#8b949e;font-size:.82em;margin-bottom:20px}
.arch{background:#161b22;border:1px solid #30363d;border-radius:6px;
      padding:14px;margin-bottom:18px;font-size:.8em;color:#8b949e}
.arch strong{color:#58a6ff}
.arch .arrow{color:#3fb950;font-size:.9em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));
      gap:10px;margin:12px 0}
.card{background:#161b22;border:1px solid #30363d;border-radius:6px;
      padding:14px;text-align:center}
.val{font-size:1.7em;font-weight:bold;color:#4ec9b0}
.lbl{font-size:.72em;color:#8b949e;margin-top:3px}
.ok  .val{color:#3fb950} .warn .val{color:#f0883e}
.bad .val{color:#f85149} .neu  .val{color:#8b949e}
table{width:100%;border-collapse:collapse;font-size:.78em;margin-bottom:14px}
th{background:#21262d;color:#8b949e;padding:7px;text-align:left;
   position:sticky;top:0;z-index:1}
td{padding:5px 7px;border-bottom:1px solid #21262d;
   max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
tr:hover td{background:#161b22}
.sec{background:#161b22;border:1px solid #30363d;border-radius:6px;
     padding:14px;margin-bottom:14px}
.note{color:#8b949e;font-size:.8em;margin-bottom:8px}
.box-ok{background:#2ea04318;border:1px solid #3fb950;
        border-radius:5px;padding:10px;margin:10px 0}
.box-warn{background:#da363318;border:1px solid #f85149;
          border-radius:5px;padding:10px;margin:10px 0}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
.tag{display:inline-block;padding:1px 6px;border-radius:3px;
     font-size:.72em;margin-left:4px;vertical-align:middle}
.tag-ollvm{background:#1f6feb22;border:1px solid #1f6feb;color:#58a6ff}
.tag-tigress{background:#8957e522;border:1px solid #8957e5;color:#bc8cff}
.tag-appguard{background:#2ea04322;border:1px solid #3fb950;color:#3fb950}
.tag-r8{background:#da363322;border:1px solid #f85149;color:#f85149}
"""

def _tbl(items: List[Dict], keys: List[str]) -> str:
    if not items:
        return (f"<tr><td colspan='{len(keys)}' "
                f"style='color:#555;padding:12px;text-align:center'>"
                f"None detected</td></tr>")
    rows = ""
    for item in items[:120]:
        rows += "<tr>" + "".join(
            f"<td title='{_esc(str(item.get(k,'')))}'>"
            f"{_esc(str(item.get(k,''))[:95])}</td>"
            for k in keys
        ) + "</tr>"
    if len(items) > 120:
        rows += (f"<tr><td colspan='{len(keys)}' style='color:#555'>"
                 f"… and {len(items)-120} more rows</td></tr>")
    return rows

def _delta_cell(val, invert=False) -> str:
    """Return coloured delta cell: green=good(down), red=bad(up)."""
    try:
        v = float(val)
    except Exception:
        return f"<td>{_esc(str(val))}</td>"
    good = v < 0 if not invert else v > 0
    col  = "#3fb950" if good else ("#f85149" if (v != 0) else "#8b949e")
    sym  = "↓" if v < 0 else ("↑" if v > 0 else "=")
    return (f"<td style='color:{col}'>"
            f"<strong>{sym} {abs(v)}</strong></td>")


def _cfg_diagrams_html(cfg_before: Dict, cfg_after: Dict,
                       opaque_findings: List[Dict],
                       cff_findings: List[Dict],
                       diff: Dict) -> str:
    """
    Generates an HTML section with interactive Vis.js CFG diagrams.
    Shows before (raw APK) and after (deobfuscated APK) side by side
    for the most interesting methods.

    Node colour coding:
      Blue   (#1f6feb) — normal basic block
      Red    (#f85149) — block containing an opaque predicate
      Orange (#f0883e) — CFF dispatcher block (high out-degree)
      Green  (#3fb950) — patched block (opaque removed)
      Purple (#bc8cff) — convergence point (high in-degree)
    """
    if not cfg_before:
        return ("<div class='box-warn' style='margin:8px 0'>"
                "No CFG data available — ensure Androguard parsed "
                "successfully.</div>")

    # ── Pick top methods to visualise ─────────────────────────────────────
    # Priority: CFF methods > methods with opaque predicates > highest CC
    cff_methods   = {f["method"] for f in cff_findings}
    opaque_methods= {f["method"] for f in opaque_findings}

    def method_priority(mn):
        score = 0
        if mn in cff_methods:    score += 1000
        if mn in opaque_methods: score += 500
        g = cfg_before.get(mn, {})
        score += g.get("cc", 0) * 10
        score += g.get("node_count", 0)
        return score

    # Only visualise methods with 3–40 nodes (readable size)
    candidates = [
        mn for mn, g in cfg_before.items()
        if 3 <= g.get("node_count", 0) <= 40
    ]
    candidates.sort(key=method_priority, reverse=True)
    selected = candidates[:6]   # max 6 diagrams

    if not selected:
        return ("<div class='note' style='padding:10px;background:#161b22;"
                "border-radius:5px;margin:8px 0'>"
                "No methods with 3–40 nodes found for CFG visualisation. "
                "All methods either too small or too large to render "
                "clearly.</div>")

    # ── Opaque predicate block addresses per method ───────────────────────
    opaque_blocks: Dict[str, set] = {}
    for f in opaque_findings:
        mn = f.get("method","")
        opaque_blocks.setdefault(mn, set()).add(f.get("block",""))

    # ── CFF dispatcher/convergence block detection ─────────────────────────
    def get_dispatcher_convergence(nodes, edges):
        out_deg: Dict[str,int] = {}
        in_deg:  Dict[str,int] = {}
        for src, dst in edges:
            out_deg[src] = out_deg.get(src, 0) + 1
            in_deg[dst]  = in_deg.get(dst,  0) + 1
        dispatchers  = {n for n,d in out_deg.items() if d >= 2}
        convergences = {n for n,d in in_deg.items()  if d >= 3}
        return dispatchers, convergences

    # ── Offline BFS SVG renderer (no CDN needed) ─────────────────────────
    def layout_graph(nodes_list, edges_list):
        if not nodes_list: return {}
        children = {n: [] for n in nodes_list}
        parents  = {n: [] for n in nodes_list}
        for src, dst in edges_list:
            if src in children and dst in children:
                children[src].append(dst)
                parents[dst].append(src)
        roots = [n for n in nodes_list if not parents[n]] or [nodes_list[0]]
        layer = {}
        queue = [(roots[0], 0)]
        visited = set()
        while queue:
            node, lv = queue.pop(0)
            if node in visited: continue
            visited.add(node)
            layer[node] = max(layer.get(node, 0), lv)
            for ch in children[node]:
                queue.append((ch, lv + 1))
        for n in nodes_list:
            if n not in layer: layer[n] = 0
        layers: Dict = {}
        for n, lv in layer.items():
            layers.setdefault(lv, []).append(n)
        W, HG = 80, 70
        coords: Dict = {}
        for lv, ns in sorted(layers.items()):
            total_w = len(ns) * W
            for i, n in enumerate(ns):
                coords[n] = (i * W - total_w / 2 + W / 2, lv * HG)
        return coords

    def node_color(nid, is_after, op_blks, dispatchers, convergences):
        if not is_after and nid in op_blks:  return "#f85149", "#ff6b6b", "OPAQUE PREDICATE"
        if is_after     and nid in op_blks:  return "#3fb950", "#57d168", "PATCHED"
        if nid in dispatchers:               return "#f0883e", "#ffa366", "CFF DISPATCHER"
        if nid in convergences:              return "#bc8cff", "#c9a5ff", "CFF CONVERGENCE"
        return "#1f4e8c", "#2d6bcc", "block"

    def build_svg(mn: str, graph: Dict, is_after: bool) -> str:
        nodes_list = graph.get("nodes", [])
        edges_list = graph.get("edges", [])
        if not nodes_list:
            label = "Requires successful APK rebuild" if is_after else "No data"
            return (f"<svg width='100%' height='200' xmlns='http://www.w3.org/2000/svg'>"
                    f"<rect width='100%' height='100%' fill='#0d1117' rx='4'/>"
                    f"<text x='50%' y='50%' fill='#555' font-size='12' "
                    f"text-anchor='middle' dominant-baseline='middle'>{label}</text></svg>")

        out_deg: Dict = {}
        in_deg:  Dict = {}
        for src, dst in edges_list:
            out_deg[src] = out_deg.get(src, 0) + 1
            in_deg[dst]  = in_deg.get(dst,  0) + 1
        dispatchers  = {n for n, d in out_deg.items() if d >= 2}
        convergences = {n for n, d in in_deg.items()  if d >= 3}
        op_blks = opaque_blocks.get(mn, set())

        coords = layout_graph(nodes_list, edges_list)
        if not coords: return ""

        xs = [c[0] for c in coords.values()]
        ys = [c[1] for c in coords.values()]
        pad = 40
        vx = min(xs) - pad; vy = min(ys) - pad
        vw = max(max(xs) - min(xs) + pad * 2 + 60, 200)
        vh = max(max(ys) - min(ys) + pad * 2 + 30, 120)
        NW, NH = 54, 24

        svg = (f"<svg width='100%' height='260' viewBox='{vx:.0f} {vy:.0f} {vw:.0f} {vh:.0f}' "
               f"xmlns='http://www.w3.org/2000/svg' "
               f"style='background:#0d1117;border:1px solid #30363d;border-radius:4px;display:block'>")

        for src, dst in edges_list:
            if src not in coords or dst not in coords: continue
            x1, y1 = coords[src]; x2, y2 = coords[dst]
            ax1 = x1; ay1 = y1 + NH / 2; ax2 = x2; ay2 = y2 - NH / 2
            adx = ax2 - ax1; ady = ay2 - ay1
            length = max((adx**2 + ady**2)**0.5, 0.001)
            ux = adx / length; uy = ady / length
            al = 7; ex = ax2 - ux * al; ey = ay2 - uy * al
            px = -uy * 4; py = ux * 4
            svg += (f"<line x1='{ax1:.1f}' y1='{ay1:.1f}' x2='{ex:.1f}' y2='{ey:.1f}' "
                    f"stroke='#4d9a6f' stroke-width='1.2' opacity='0.8'/>")
            svg += (f"<polygon points='{ax2:.1f},{ay2:.1f} {ex+px:.1f},{ey+py:.1f} "
                    f"{ex-px:.1f},{ey-py:.1f}' fill='#4d9a6f' opacity='0.9'/>")

        for nid in nodes_list:
            if nid not in coords: continue
            x, y = coords[nid]
            fill, stroke, role = node_color(nid, is_after, op_blks, dispatchers, convergences)
            short = nid[-5:] if len(nid) > 7 else nid
            rx = x - NW / 2; ry = y - NH / 2
            svg += (f"<rect x='{rx:.1f}' y='{ry:.1f}' width='{NW}' height='{NH}' rx='3' "
                    f"fill='{fill}' stroke='{stroke}' stroke-width='1.5'>"
                    f"<title>{_esc(nid)} — {role}</title></rect>")
            svg += (f"<text x='{x:.1f}' y='{y+1:.1f}' font-family='monospace' font-size='9' "
                    f"fill='#ffffff' text-anchor='middle' dominant-baseline='middle'>"
                    f"{_esc(short)}</text>")
        svg += "</svg>"
        return svg

    # ── Assemble the full section ──────────────────────────────────────────

    has_after = bool(cfg_after)

    H  = ""

    # Legend
    H += ("<div class='sec' style='margin-bottom:14px'>"
          "<div class='note' style='margin-bottom:10px'>"
          "<strong>CFG Node Legend:</strong> &nbsp;"
          "<span style='background:#1f4e8c;color:#fff;padding:1px 8px;"
          "border-radius:3px;font-size:.8em'>Normal block</span> &nbsp;"
          "<span style='background:#f85149;color:#fff;padding:1px 8px;"
          "border-radius:3px;font-size:.8em'>Opaque predicate</span> &nbsp;"
          "<span style='background:#f0883e;color:#fff;padding:1px 8px;"
          "border-radius:3px;font-size:.8em'>CFF dispatcher</span> &nbsp;"
          "<span style='background:#bc8cff;color:#fff;padding:1px 8px;"
          "border-radius:3px;font-size:.8em'>CFF convergence</span> &nbsp;"
          "<span style='background:#3fb950;color:#fff;padding:1px 8px;"
          "border-radius:3px;font-size:.8em'>Patched block</span>"
          "<br><span style='font-size:.75em;color:#6e7681'>"
          "Pure SVG — works fully offline, no internet required."
          "</span></div></div>")

    for idx, mn in enumerate(selected):
        g_before = cfg_before.get(mn, {})
        g_after  = cfg_after.get(mn,  {}) if has_after else {}

        nb = g_before.get("node_count", 0)
        eb = g_before.get("edge_count", 0)
        cb = g_before.get("cc", 0)
        na = g_after.get("node_count",  0) if g_after else "—"
        ea = g_after.get("edge_count",  0) if g_after else "—"
        ca = g_after.get("cc",          0) if g_after else "—"

        flags = []
        if mn in cff_methods:    flags.append("CFF")
        if mn in opaque_methods: flags.append("Opaque")
        flag_html = "".join(
            f"<span style='background:#30363d;color:#c9d1d9;"
            f"padding:1px 6px;border-radius:3px;font-size:.7em;"
            f"margin-left:4px'>{f}</span>"
            for f in flags
        )

        short_mn = mn.split("->")[-1] if "->" in mn else mn
        full_mn  = mn

        H += f"<div class='sec' style='margin-bottom:18px'>"
        H += (f"<div style='margin-bottom:8px'>"
              f"<strong style='color:#e6edf3;font-size:.88em'>"
              f"{_esc(short_mn[:80])}</strong>{flag_html}"
              f"<br><span style='color:#6e7681;font-size:.72em'>"
              f"{_esc(full_mn[:120])}</span>"
              f"</div>")

# Metrics bar
    H += ("<div style='display:flex;gap:20px;margin-bottom:10px;"
      "font-size:.78em;color:#8b949e'>")

    nodes_after = f"→<strong style='color:#3fb950'>{na}</strong>" if has_after else ""
    edges_after = f"→<strong style='color:#3fb950'>{ea}</strong>" if has_after else ""
    cc_after    = f"→<strong style='color:#3fb950'>{ca}</strong>" if has_after else ""

    H += (f"<span>Nodes: "
      f"<strong style='color:#c9d1d9'>{nb}</strong>"
      f"{nodes_after}"
      f"</span>")

    H += (f"<span>Edges: "
      f"<strong style='color:#c9d1d9'>{eb}</strong>"
      f"{edges_after}"
      f"</span>")

    H += (f"<span>CC: "
      f"<strong style='color:#c9d1d9'>{cb}</strong>"
      f"{cc_after}"
      f"</span>")

    H += "</div>"

        # Side-by-side diagrams
    H += "<div style='display:grid;grid-template-columns:1fr 1fr;gap:10px'>"

        # Before
    H += "<div>"
    H += (f"<div style='font-size:.76em;color:#f0883e;"
              f"margin-bottom:4px;font-weight:bold'>"
              f"◆ BEFORE deobfuscation (raw APK)</div>")
    H += build_svg(mn, g_before, False)
    H += "</div>"

# After
    H += "<div>"
# After
    H += "<div>"

    if has_after and g_after:
        H += (f"<div style='font-size:.76em;color:#3fb950;"
          f"margin-bottom:4px;font-weight:bold'>"
          f"◆ AFTER deobfuscation (rebuilt APK)</div>")
        H += build_svg(mn, g_after, True)

    else:
        H += (f"<div style='font-size:.76em;color:#3fb950;"
          f"margin-bottom:4px;font-weight:bold'>"
          f"◆ AFTER deobfuscation</div>")
        H += ("<div style='height:260px;background:#0d1117;"
          "border:1px solid #30363d;border-radius:4px;"
          "display:flex;align-items:center;justify-content:center;"
          "color:#555;font-size:.8em'>"
          "Requires successful APK rebuild</div>")

    H += "</div>"
    H += "</div>"  # grid
    H += "</div>"  # sec
    return H


def apk_report(name: str, R: Dict, elapsed: float, path: Path):
    j    = R.get("java",             {})
    n    = R.get("native",           {})
    diff = R.get("cfg_diff",         {})
    db_  = R.get("detection_before", {})
    da_  = R.get("detection_after",  {})
    scr  = j.get("screening",        {})

    op_j = j.get("opaque",  [])
    op_n = [x for v in n.values() for x in v.get("opaque",  [])]
    mba_j= j.get("mba",     [])
    mba_n= [x for v in n.values() for x in v.get("mba",     [])]
    unk  = [x for v in n.values() for x in v.get("unknown", [])]
    st_j = j.get("strings", [])
    st_n = [x for v in n.values() for x in v.get("strings", [])]
    cff  = j.get("cff",     [])
    all_mba = mba_j + mba_n

    rebuilt = R.get("rebuilt",      False)
    rpath   = R.get("rebuilt_path", "")
    score   = (len(op_j)+len(op_n)+len(all_mba)+
               len(st_j)+len(st_n)+len(cff)+len(unk))

    # MBA breakdown by obfuscator
    obf_cnt: Dict[str,int] = {}
    for f in all_mba:
        k = f.get("obfuscator","?")
        obf_cnt[k] = obf_cnt.get(k,0)+1
    obf_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>"
        for k,v in sorted(obf_cnt.items(), key=lambda x:-x[1])
    )

    # Native .so summary (includes LIEF patch status)
    def _lief_cell(sd: Dict) -> str:
        msg = sd.get("lief_patch_msg", "")
        title = _esc(msg)
        if sd.get("patched_so_path"):
            body = "&#10003; " + _esc(msg[:60])
        else:
            body = "&#8212;"
        return (f"<td style='color:#3fb950' title='{title}'>{body}</td>")

    so_rows = "".join(
        f"<tr><td>{_esc(sn)}</td>"
        f"<td>{sd.get('funcs',0)}</td>"
        f"<td>{len(sd.get('opaque',[]))}</td>"
        f"<td>{len(sd.get('mba',[]))}</td>"
        f"<td>{len(sd.get('unknown',[]))}</td>"
        f"<td>{len(sd.get('patches',[]))}</td>"
        + _lief_cell(sd) +
        "</tr>"
        for sn, sd in n.items()
    )

    H  = "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    H += f"<title>{_esc(name)} — Deobfuscation Report</title>"
    H += f"<style>{_CSS}</style></head><body>"
    H += f"<h1>Deobfuscation Report: {_esc(name)}</h1>"
    H += (f"<div class='meta'>"
          f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
          f"&nbsp;|&nbsp; Execution time: <strong>{elapsed:.1f}s</strong>"
          f"<br>Group: <strong>{_esc(R.get('group','unlabeled'))}</strong> "
          f"&nbsp;|&nbsp; Detection: <strong>{_esc(R.get('detection_status','?'))}</strong> "
          f"&nbsp;|&nbsp; Rebuild: <strong>{_esc(R.get('rebuild_status','?'))}</strong> "
          f"&nbsp;|&nbsp; Native: <strong>{_esc(R.get('native_status','?'))}</strong>"
          f"<br>Config: <code>{_esc(str(R.get('config_hash',''))[:16])}</code> "
          f"&nbsp;|&nbsp; Input SHA-256: <code>{_esc(str(R.get('apk_sha256',''))[:32])}…</code>"
          f"</div>")

    # Pipeline architecture banner
    H += ("<div class='arch'>"
          "<strong>Pipeline:</strong> &nbsp;"
          "Raw APK "
          "<span class='arrow'>→</span> "
          "<strong>Stage 1</strong> Androguard (DEX parse, CFG build) "
          "<span class='arrow'>→</span> "
          "<strong>Stage 2</strong> Z3 SMT (opaque predicates, string encryption) "
          "<span class='arrow'>→</span> "
          "<strong>Stage 3</strong> Triton+LIEF (ARM64 symbolic execution + ELF patching) "
          "<span class='arrow'>→</span> "
          "<strong>Stage 4</strong> OLLVM MBA patterns "
          "<span class='arrow'>→</span> "
          "<strong>Stage 5</strong> Z3 unknown patterns "
          "<span class='arrow'>→</span> "
          "apktool rebuild + LIEF .so injection "
          "<span class='arrow'>→</span> "
          "Fully Deobfuscated APK"
          "</div>")

    rebuild_status = R.get("rebuild_status", "no_patches")
    if rebuilt:
        H += (f"<div class='box-ok'>&#10003; Rebuilt APK "
              f"({_esc(rebuild_status)}): <strong>{_esc(rpath)}</strong>"
              f"<br><span style='font-size:.85em'>Applied patches: "
              f"{R.get('applied_patch_count', 0)} &nbsp;|&nbsp; "
              f"aligned={R.get('aligned', False)} signed={R.get('signed', False)} "
              f"installable={R.get('installable_claim', False)}</span></div>")
    else:
        H += (f"<div class='box-warn'>&#9888; APK not rebuilt — "
              f"status=<strong>{_esc(rebuild_status)}</strong>. "
              f"Detection-only results are not counted as applied patches.</div>")

    # ── Summary cards ──────────────────────────────────────────────────────
    H += "<h2>Detection Summary</h2><div class='grid'>"
    lief_patched_count = sum(
        1 for sd in n.values() if sd.get("patched_so_path")
    )
    cards = [
        (len(op_j)+len(op_n), "Opaque Predicates",   ""),
        (len(all_mba),        "MBA Expressions",      ""),
        (len(st_j)+len(st_n), "Strings Decrypted",    ""),
        (len(cff),            "CFF Methods",          ""),
        (len(unk),            "Novel Patterns (Z3)",  ""),
        (R.get("applied_patch_count", 0), "Methods Patched", ""),
        (len(n),              ".so Files Analysed",   ""),
        (lief_patched_count,  ".so LIEF-Patched",     "ok" if lief_patched_count else "neu"),
        (_esc(rebuild_status), "Rebuild Status",
         "ok" if rebuilt else "neu"),
        ("YES" if rebuilt else "NO", "APK Rebuilt",
         "ok" if rebuilt else "bad"),
        ("YES" if R.get("signed") else "NO", "Signed",
         "ok" if R.get("signed") else "neu"),
        ("YES" if R.get("aligned") else "NO", "Aligned",
         "ok" if R.get("aligned") else "neu"),
        ("YES" if R.get("installable_claim") else "NO", "Installable Claim",
         "ok" if R.get("installable_claim") else "neu"),
        (_esc(R.get("native_status", "?")), "Native Status", ""),
        (f"{score}",          "Obfuscation Score",    ""),
        (f"{elapsed:.0f}s",   "Execution Time",       ""),
    ]
    for val,lbl,cls in cards:
        H += (f"<div class='card {cls}'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"

    # ── Method screening & prioritization (NEW) ─────────────────────────────
    # Reports how the lightweight suspiciousness-scoring pass narrowed down
    # which methods received the expensive Z3 SMT analysis.
    H += "<h2>Method Screening &amp; Prioritization</h2>"
    H += ("<div class='note'>Every method in the APK is scanned with cheap, "
          "Z3-free heuristics (CFG size, cyclomatic complexity, opaque-"
          "predicate candidates, MBA regex hits, XOR/fill-array usage, "
          "reflection, native/JNI calls, etc.) and assigned a suspiciousness "
          f"score. Only methods scoring &ge; {SUSPICION_SCORE_THRESHOLD} "
          f"(capped at {MAX_DEEP_ANALYSIS_METHODS} methods) proceed to the "
          "expensive Z3 SMT opaque-predicate / string-key / MBA / CFF "
          "analysis below.</div>")
    H += "<div class='grid'>"
    scr_cards = [
        (scr.get("total_scanned",0),    "Total Methods Scanned",  ""),
        (scr.get("suspicious_count",0), "Suspicious Methods",     ""),
        (scr.get("selected_count",0),   "Selected for Deep Analysis", "ok"),
        (f"{scr.get('selection_pct',0.0)}%", "Selection Percentage", ""),
        (scr.get("avg_score",0.0),      "Average Score",          ""),
        (scr.get("max_score",0),        "Maximum Score",          ""),
    ]
    for val,lbl,cls in scr_cards:
        H += (f"<div class='card {cls}'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"

    hist = scr.get("score_histogram", {})
    if hist:
        max_bucket = max(hist.values()) if hist.values() else 1
        H += "<h3>Suspiciousness Score Distribution</h3><div class='sec'>"
        for bucket, count in hist.items():
            pct = round(100.0 * count / max_bucket, 1) if max_bucket else 0
            H += (
                "<div style='display:flex;align-items:center;"
                "margin:4px 0;font-size:.78em'>"
                f"<div style='width:60px;color:#8b949e'>{_esc(bucket)}</div>"
                f"<div style='flex:1;background:#21262d;border-radius:3px;"
                "height:14px;overflow:hidden'>"
                f"<div style='width:{pct}%;background:#1f6feb;height:100%'>"
                "</div></div>"
                f"<div style='width:50px;text-align:right;color:#8b949e'>"
                f"{count}</div></div>"
            )
        H += "</div>"

    # ── Obfuscation detection rate ─────────────────────────────────────────
    H += "<h2>Obfuscation Detection Rate: Before vs After Deobfuscation</h2>"
    da_valid = bool(R.get("detection_after_valid", False))
    dr_b = db_.get("detection_rate_pct", 0.0)
    if da_valid:
        dr_a = da_.get("detection_rate_pct", None)
        dr_red = (round(dr_b - dr_a, 2)
                  if isinstance(dr_a, (int, float)) else None)
        after_val = f"{dr_a}%" if dr_a is not None else "unavailable"
        red_val = f"↓ {dr_red}%" if dr_red is not None else "n/a"
    else:
        dr_a = None
        dr_red = None
        after_val = "unavailable"
        red_val = "n/a"
    H += "<div class='grid'>"
    det_cards = [
        (f"{dr_b}%",  "Detection Rate (Before)",    "warn" if dr_b>0 else ""),
        (after_val,   "Detection Rate (After)",     "ok" if da_valid else "neu"),
        (red_val,     "Rate Reduction",             "ok" if (dr_red or 0)>0 else "neu"),
        (db_.get("total_methods",0),            "Total Methods (Before)", ""),
        (db_.get("methods_with_obfuscation",0), "Obf. Methods (Before)",  ""),
        (da_.get("methods_with_obfuscation","—") if da_valid else "—",
         "Obf. Methods (After)",   "ok" if da_valid else "neu"),
        (db_.get("opaque_count",0), "Opaque (Before)", ""),
        (da_.get("opaque_count","—") if da_valid else "—", "Opaque (After)",
         "ok" if da_valid else "neu"),
        (db_.get("mba_count",0),    "MBA (Before)",    ""),
        (da_.get("mba_count","—") if da_valid else "—", "MBA (After)",
         "ok" if da_valid else "neu"),
        (db_.get("cff_count",0),    "CFF (Before)",    ""),
        (da_.get("cff_count","—") if da_valid else "—", "CFF (After)",
         "ok" if da_valid else "neu"),
    ]
    for val,lbl,cls in det_cards:
        H += (f"<div class='card {cls}'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"
    if not da_valid:
        H += ("<div class='box-warn' style='margin:8px 0'>"
              "&#9888; After-deobfuscation metrics are unavailable "
              "(no successful rebuild) and are excluded from averages. "
              "They are not reported as zero.</div>")

    # ── CFG Before vs After ────────────────────────────────────────────────
    H += "<h2>CFG Structure &amp; Cyclomatic Complexity: Before vs After</h2>"
    cfg_valid = bool(diff.get("cfg_after_valid", False))
    tnb = diff.get("total_nodes_before", 0)
    tna = diff.get("total_nodes_after",  0)
    teb = diff.get("total_edges_before", 0)
    tea = diff.get("total_edges_after",  0)
    nrr = diff.get("node_reduction_ratio", 0.0)
    err = diff.get("edge_reduction_ratio", 0.0)
    avg_ccb = diff.get("avg_cc_before", 0.0)
    avg_cca = diff.get("avg_cc_after",  0.0)
    max_ccb = diff.get("max_cc_before", 0)
    max_cca = diff.get("max_cc_after",  0)
    ccrr    = diff.get("cc_reduction_ratio", 0.0)
    mc      = diff.get("methods_changed", 0)
    mt      = diff.get("methods_total",   0)

    tna_d = tna if cfg_valid else "unavailable"
    tea_d = tea if cfg_valid else "unavailable"
    avg_cca_d = avg_cca if cfg_valid else "unavailable"
    max_cca_d = max_cca if cfg_valid else "unavailable"
    nrr_d = f"{nrr}%" if cfg_valid else "n/a"
    err_d = f"{err}%" if cfg_valid else "n/a"
    ccrr_d = f"{ccrr}%" if cfg_valid else "n/a"

    H += "<div class='grid'>"
    cfg_sum = [
        (tnb,            "Total Nodes (Before)",   ""),
        (tna_d,          "Total Nodes (After)",    "ok" if cfg_valid and tna<=tnb else "neu"),
        (nrr_d,          "Node Reduction %",       "ok" if cfg_valid and nrr>=0 else "neu"),
        (teb,            "Total Edges (Before)",   ""),
        (tea_d,          "Total Edges (After)",    "ok" if cfg_valid and tea<=teb else "neu"),
        (err_d,          "Edge Reduction %",       "ok" if cfg_valid and err>=0 else "neu"),
        (avg_ccb,        "Avg CC (Before)",        ""),
        (avg_cca_d,      "Avg CC (After)",         "ok" if cfg_valid and avg_cca<=avg_ccb else "neu"),
        (ccrr_d,         "CC Reduction %",         "ok" if cfg_valid and ccrr>=0 else "neu"),
        (max_ccb,        "Max CC (Before)",        ""),
        (max_cca_d,      "Max CC (After)",         "ok" if cfg_valid and max_cca<=max_ccb else "neu"),
        (f"{mc}/{mt}",   "Methods Changed",        ""),
    ]
    for val,lbl,cls in cfg_sum:
        H += (f"<div class='card {cls}'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"

    # Per-method CFG table
    cfg_rows = ""
    for row in diff.get("method_diffs",[]):
        cfg_rows += (
            f"<tr>"
            f"<td title='{_esc(row['method'])}'>{_esc(row['method'][:68])}</td>"
            f"<td>{row['nodes_before']}</td><td>{row['nodes_after']}</td>"
            + _delta_cell(row['delta_nodes']) +
            f"<td>{row['node_reduction_ratio']}%</td>"
            f"<td>{row['edges_before']}</td><td>{row['edges_after']}</td>"
            + _delta_cell(row['delta_edges']) +
            f"<td>{row['edge_reduction_ratio']}%</td>"
            f"<td>{row['cc_before']}</td><td>{row['cc_after']}</td>"
            + _delta_cell(row['delta_cc']) +
            f"<td>{row['cc_reduction_ratio']}%</td>"
            f"</tr>"
        )
    if not cfg_valid:
        H += ("<div class='box-warn' style='margin:8px 0'>"
              "After-CFG metrics are unavailable and are shown as n/a; "
              "they are not counted as zero or included in reductions.</div>")
    elif not diff.get("method_diffs"):
        H += ("<div class='note' style='margin:8px 0;padding:10px;"
              "background:#161b22;border-radius:5px'>"
              "No structural CFG changes detected between raw and "
              "rebuilt APK across all analysed methods.</div>")
    else:
        H += ("<div class='sec'>"
              "<div class='note'>"
              "CC = Cyclomatic Complexity (McCabe: M = E − N + 2). "
              "Reduction % = (before−after)/before × 100. "
              "↓ green = complexity reduced. "
              "Only methods where at least one metric changed are shown."
              "</div>"
              "<table><tr>"
              "<th>Method</th>"
              "<th>N Before</th><th>N After</th><th>ΔN</th><th>N Reduction%</th>"
              "<th>E Before</th><th>E After</th><th>ΔE</th><th>E Reduction%</th>"
              "<th>CC Before</th><th>CC After</th><th>ΔCC</th><th>CC Reduction%</th>"
              "</tr>" + cfg_rows + "</table></div>")

    # ── CFG Visual Diagrams: Before vs After ──────────────────────────────
    H += "<h2>CFG Visual Diagrams: Before vs After Deobfuscation</h2>"
    H += ("<div class='note' style='margin-bottom:8px'>"
          "Interactive graphs — top methods selected by CFF detection, "
          "opaque predicates, and cyclomatic complexity. "
          "Methods with 3–40 nodes shown for readability.</div>")
    H += _cfg_diagrams_html(
        R.get("cfg_before", {}),
        R.get("cfg_after",  {}),
        op_j, cff, diff
    )

    # ── Stage 2: Opaque predicates (Java/DEX) ─────────────────────────────
    H += "<h2>Stage 2 — Opaque Predicates (DEX / Z3 SMT)</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "Z3 UNSAT proof: NOT(branch_condition) is unsatisfiable → "
          "branch always taken (always_true) or never taken (always_false). "
          "Constant propagation via Androguard bytecode walk."
          "</div>"
          "<table><tr><th>Method</th><th>Block</th><th>Instr</th>"
          "<th>Registers</th><th>Type</th><th>Const</th><th>Z3 Proof</th></tr>")
    H += _tbl(op_j,["method","block","instruction","registers","type",
                     "const_value","z3_proof"])
    H += "</table></div>"

    # ── Stage 3: Opaque predicates (native) ───────────────────────────────
    H += "<h2>Stage 3 — Opaque Predicates (Native .so / Triton + Z3 + LIEF)</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "Triton ARM64 symbolic execution builds Z3 AST per branch. "
          "Z3 proves guard SAT ∧ NOT(guard) UNSAT → opaque. "
          "Confirmed predicates patched via LIEF "
          "<code>patch_address(va)</code> (ELF-aware; preserves dynamic "
          "tables and reloc chains). always_true → unconditional B "
          "(0x14000000); always_false → NOP (0xD503201F)."
          "</div>"
          "<table><tr><th>Function</th><th>VA</th><th>Mnemonic</th>"
          "<th>Type</th><th>File Offset</th><th>Z3 Proof</th></tr>")
    H += _tbl(op_n,["function","address","mnemonic","type",
                     "file_offset","z3_proof"])
    H += "</table></div>"

    # ── Stage 4: MBA detection (DEX + native) ─────────────────────────────
    H += "<h2>Stage 4 — OLLVM/MBA Pattern Detection (DEX + Native)</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "<strong>Stage 1 (syntactic):</strong> regex matches OLLVM/Tigress/"
          "AppGuard/R8 patterns in Androguard source or Triton Z3 AST string. "
          "<strong>Stage 2 (semantic):</strong> Z3 ForAll[x,y]: "
          "∃(obf≠simp) is UNSAT → universally equivalent. "
          "Both stages must pass."
          "</div>"
          "<table><tr>"
          "<th>Method/Function</th><th>Layer</th><th>Obfuscator</th>"
          "<th>Pattern</th><th>Original</th><th>Simplified</th>"
          "<th>Z3 Proof</th></tr>")
    H += _tbl(all_mba,["method","layer","obfuscator","pattern",
                        "original","simplified","z3_proof"])
    H += "</table>"
    if obf_cnt:
        H += ("<br><strong style='color:#79c0ff'>MBA by obfuscator:</strong>"
              "<table style='width:auto'>"
              "<tr><th>Obfuscator</th><th>Count</th></tr>"
              + obf_rows + "</table>")
    H += "</div>"

    # ── Stage 5: Novel/unknown patterns ───────────────────────────────────
    H += "<h2>Stage 5 — Novel Pattern Detection (Z3 Unknown Patterns)</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "Z3 simplify() applied to Triton branch guard ASTs not matching "
          "any catalogue pattern. If expr ≠ simplified is UNSAT, "
          "the guard is a constant expression — potential novel MBA or "
          "opaque predicate not in the OLLVM catalogue."
          "</div>"
          "<table><tr><th>Function</th><th>Address</th><th>Mnemonic</th>"
          "<th>AST Expression</th><th>Z3 Proof</th><th>Note</th></tr>")
    H += _tbl(unk,["function","address","mnemonic","ast_expr","z3_proof","note"])
    H += "</table></div>"

    # ── String decryption ─────────────────────────────────────────────────
    H += "<h2>Recovered Strings</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "XOR: Z3 SAT solves for single-byte key → all decrypted bytes "
          "printable ASCII. Base64: deterministic. Char-cast: (char)N sequence."
          "</div>"
          "<table><tr><th>Method</th><th>Type</th>"
          "<th>Key</th><th>Plaintext</th><th>Z3 Proof</th></tr>")
    H += _tbl(st_j+st_n,["method","type","key","plaintext","z3_proof"])
    H += "</table></div>"

    # ── CFF ───────────────────────────────────────────────────────────────
    H += "<h2>Control Flow Flattening (CFF)</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "Z3 SAT: switch-based dispatcher(out_degree≥2), or switch-less "
          "dispatcher(out_degree≥3), with convergence(in_degree≥3) and "
          "sufficient block count → CFF confirmed. Plain if/else is excluded."
          "</div>"
          "<table><tr><th>Method</th>"
          "<th>Dispatcher Edges</th><th>Convergence Edges</th>"
          "<th>Z3 Proof</th></tr>")
    H += _tbl(cff,["method","dispatcher_edges","convergence_edges","z3_proof"])
    H += "</table></div>"

    # ── Native .so summary ────────────────────────────────────────────────
    H += "<h2>Native Libraries (.so) — Analysis &amp; LIEF Patch Summary</h2>"
    H += ("<div class='sec'>"
          "<div class='note'>"
          "LIEF patch status: each .so is written to "
          "<code>&lt;name&gt;_lief_patched.so</code> with Z3-proven opaque "
          "predicate patches applied via LIEF <code>patch_address(va)</code>. "
          "The patched binaries are injected into the rebuilt APK's "
          "<code>lib/&lt;abi&gt;/</code> directory before recompile."
          "</div>"
          "<table><tr><th>.so File</th><th>Functions</th>"
          "<th>Opaque</th><th>MBA</th><th>Novel</th><th>Patches</th>"
          "<th>LIEF Native Patch</th></tr>")
    H += (so_rows if so_rows
          else "<tr><td colspan='7' style='color:#555;text-align:center'>"
               "No .so files found</td></tr>")
    H += "</table></div>"

    H += "</body></html>"
    path.write_text(H, encoding="utf-8")


def master_report(all_R: List[Dict], path: Path, total_time: float):
    def pct_col(v):
        if v is None:
            return "#8b949e"
        return "#3fb950" if v > 0 else ("#f85149" if v < 0 else "#8b949e")

    def avg(values):
        return round(sum(values) / len(values), 1) if values else None

    def fval(v):
        return "n/a" if v is None else f"{v}%"

    def href(r):
        rp = r.get("report_path", "")
        if not rp:
            return "#"
        try:
            return os.path.relpath(Path(rp), path.parent).replace(os.sep, "/")
        except Exception:
            return Path(rp).name

    rows = ""
    for r in sorted(all_R, key=lambda x: x.get("score", 0), reverse=True):
        j = r.get("java", {})
        n = r.get("native", {})
        diff = r.get("cfg_diff", {})
        db_ = r.get("detection_before", {})
        da_ = r.get("detection_after", {})
        da_valid = bool(r.get("detection_after_valid", False))
        cfg_valid = bool(diff.get("cfg_after_valid", False))

        op = len(j.get("opaque", [])) + sum(len(v.get("opaque", [])) for v in n.values())
        mba = len(j.get("mba", [])) + sum(len(v.get("mba", [])) for v in n.values())
        st = len(j.get("strings", [])) + sum(len(v.get("strings", [])) for v in n.values())
        cf = len(j.get("cff", []))
        unk = sum(len(v.get("unknown", [])) for v in n.values())
        score = op + mba + st + cf + unk

        dr_b = db_.get("detection_rate_pct", 0.0)
        dr_a = da_.get("detection_rate_pct") if da_valid else None
        dr_red = round(dr_b - dr_a, 1) if isinstance(dr_a, (int, float)) else None
        nrr = diff.get("node_reduction_ratio") if cfg_valid else None
        err_ = diff.get("edge_reduction_ratio") if cfg_valid else None
        ccrr = diff.get("cc_reduction_ratio") if cfg_valid else None
        built = "YES" if r.get("rebuilt") else "NO"
        scr_ = j.get("screening", {})
        scanned_ = scr_.get("total_scanned", 0)
        sel_pct_ = scr_.get("selection_pct", 0.0)
        apk_link = _esc(r.get("apk_name", "?")[:42])
        group = _esc(r.get("group", "unlabeled"))
        det = _esc(r.get("detection_status", "?"))
        reb = _esc(r.get("rebuild_status", "?"))
        applied = int(r.get("applied_patch_count", 0))
        native = _esc(r.get("native_status", "?"))

        rows += (
            f"<tr>"
            f"<td><a href='{_esc(href(r))}'>{apk_link}</a><br>"
            f"<span style='color:#8b949e;font-size:.8em'>{group}</span></td>"
            f"<td>{r.get('elapsed', 0):.1f}s</td>"
            f"<td>{det}</td><td>{reb}</td><td>{applied}</td><td>{native}</td>"
            f"<td>{scanned_}</td><td>{sel_pct_}%</td>"
            f"<td>{op}</td><td>{mba}</td><td>{st}</td>"
            f"<td>{cf}</td><td>{unk}</td>"
            f"<td><strong>{score}</strong></td>"
            f"<td style='color:{'#f0883e' if dr_b > 0 else '#8b949e'}'>{dr_b}%</td>"
            f"<td style='color:{pct_col(dr_a if dr_a is None else (-1 if dr_a < dr_b else 0))}'>"
            f"{fval(dr_a)}</td>"
            f"<td style='color:{pct_col(dr_red)}'>{'n/a' if dr_red is None else str(dr_red) + '%'}</td>"
            f"<td style='color:{pct_col(nrr)}'>{fval(nrr)}</td>"
            f"<td style='color:{pct_col(err_)}'>{fval(err_)}</td>"
            f"<td style='color:{pct_col(ccrr)}'>{fval(ccrr)}</td>"
            f"<td style='color:{'#3fb950' if built == 'YES' else '#f85149'}'>{built}</td>"
            f"</tr>"
        )

    tot_op = sum(len(r.get("java", {}).get("opaque", [])) for r in all_R)
    tot_mba = sum(len(r.get("java", {}).get("mba", [])) for r in all_R)
    tot_st = sum(len(r.get("java", {}).get("strings", [])) for r in all_R)
    tot_cf = sum(len(r.get("java", {}).get("cff", [])) for r in all_R)
    tot_op_n = sum(sum(len(v.get("opaque", [])) for v in r.get("native", {}).values()) for r in all_R)
    tot_mba_n = sum(sum(len(v.get("mba", [])) for v in r.get("native", {}).values()) for r in all_R)
    tot_patches_n = sum(sum(len(v.get("patches", [])) for v in r.get("native", {}).values()) for r in all_R)
    tot_unk = sum(sum(len(v.get("unknown", [])) for v in r.get("native", {}).values()) for r in all_R)
    tot_built = sum(1 for r in all_R if r.get("rebuilt"))
    tot_applied = sum(int(r.get("applied_patch_count", 0)) for r in all_R)
    tot_detection_only = sum(1 for r in all_R if r.get("rebuild_status") == "detection_only")
    tot_so = sum(len(r.get("native", {})) for r in all_R)
    tot_so_patched = sum(1 for r in all_R for sd in r.get("native", {}).values() if sd.get("patched_so_path"))
    tot_unsupported = sum(1 for r in all_R for sd in r.get("native", {}).values() if sd.get("status") == "unsupported_arch")
    after_valid = [r for r in all_R if r.get("detection_after_valid")]
    cfg_valid_rows = [r for r in all_R if r.get("cfg_diff", {}).get("cfg_after_valid")]
    avg_dr_b = avg([r.get("detection_before", {}).get("detection_rate_pct", 0) for r in all_R])
    avg_dr_a = avg([r["detection_after"]["detection_rate_pct"] for r in after_valid if isinstance(r.get("detection_after", {}).get("detection_rate_pct"), (int, float))])
    avg_dr_red = avg([round(r.get("detection_before", {}).get("detection_rate_pct", 0) - r["detection_after"]["detection_rate_pct"], 1) for r in after_valid if isinstance(r.get("detection_after", {}).get("detection_rate_pct"), (int, float))])
    avg_nrr = avg([r["cfg_diff"]["node_reduction_ratio"] for r in cfg_valid_rows])
    avg_err = avg([r["cfg_diff"]["edge_reduction_ratio"] for r in cfg_valid_rows])
    avg_ccrr = avg([r["cfg_diff"]["cc_reduction_ratio"] for r in cfg_valid_rows])
    tot_scanned = sum(r.get("java", {}).get("screening", {}).get("total_scanned", 0) for r in all_R)
    tot_selected = sum(r.get("java", {}).get("screening", {}).get("selected_count", 0) for r in all_R)
    avg_sel_pct = round(100.0 * tot_selected / tot_scanned, 2) if tot_scanned else 0.0
    groups = len({r.get("group", "unlabeled") for r in all_R})

    H = "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    H += "<title>Master Deobfuscation Report</title>"
    H += f"<style>{_CSS}</style></head><body>"
    H += "<h1>Master Deobfuscation Report</h1>"
    H += (f"<div class='meta'>"
          f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
          f"&nbsp;|&nbsp; Total time: <strong>{total_time:.1f}s</strong> "
          f"&nbsp;|&nbsp; APKs: <strong>{len(all_R)}</strong> "
          f"&nbsp;|&nbsp; Groups: <strong>{groups}</strong></div>")

    H += "<div class='arch'>"
    H += ("<strong>Pipeline Architecture:</strong><br>"
          "Raw APK "
          "<span class='arrow'>→</span> "
          "<strong>[Stage 1]</strong> Androguard: DEX parse + CFG build "
          "<span class='arrow'>→</span> "
          "<strong>[Stage 2]</strong> Z3 SMT: opaque predicates + string encryption "
          "<span class='arrow'>→</span> "
          "<strong>[Stage 3]</strong> Triton+LIEF: ARM64 symbolic execution "
          "<span class='arrow'>→</span> "
          "<strong>[Stage 4]</strong> OLLVM MBA patterns "
          "<span class='arrow'>→</span> "
          "<strong>[Stage 5]</strong> Z3 unknown patterns "
          "<span class='arrow'>→</span> "
          "Conservatively rebuilt APK + HTML Report")
    H += "</div>"

    H += "<div class='grid'>"
    for val, lbl in [
        (len(all_R), "APKs Processed"),
        (groups, "Groups"),
        (tot_scanned, "Total Methods Scanned"),
        (tot_selected, "Methods Selected (Deep Z3)"),
        (f"{avg_sel_pct}%", "Avg Selection %"),
        (tot_op, "Java Opaque Predicates"),
        (tot_mba, "Java MBA Simplified"),
        (tot_st, "Java Strings Decrypted"),
        (tot_cf, "Java CFF Methods"),
        (tot_op_n, "Native Opaque Predicates"),
        (tot_mba_n, "Native MBA Patterns"),
        (tot_patches_n, "Native Patches"),
        (tot_unk, "Native Novel Patterns"),
        (tot_applied, "Applied Patches"),
        (tot_built, "APKs Rebuilt"),
        (tot_detection_only, "Detection-only APKs"),
        (tot_so, ".so Files Analysed"),
        (tot_so_patched, ".so LIEF-Patched"),
        (tot_unsupported, "Unsupported ABI .so"),
        (fval(avg_dr_b), "Avg Det. Rate Before"),
        (f"{fval(avg_dr_a)} (n={len(after_valid)})", "Avg Det. Rate After"),
        (f"{'n/a' if avg_dr_red is None else str(avg_dr_red) + '%'} (n={len(after_valid)})", "Avg Rate Reduction"),
        (f"{fval(avg_nrr)} (n={len(cfg_valid_rows)})", "Avg Node Reduction"),
        (f"{fval(avg_err)} (n={len(cfg_valid_rows)})", "Avg Edge Reduction"),
        (f"{fval(avg_ccrr)} (n={len(cfg_valid_rows)})", "Avg CC Reduction"),
        (f"{total_time:.0f}s", "Total Time"),
    ]:
        H += (f"<div class='card'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"

    if len(after_valid) < len(all_R) or len(cfg_valid_rows) < len(all_R):
        H += ("<div class='box-warn' style='margin:8px 0'>"
              "&#9888; Unavailable after-metrics are excluded from averages "
              "and shown as n/a. They are not reported as zero.</div>")

    H += ("<h2>Results per APK</h2>"
          "<table><tr>"
          "<th>APK / Group</th><th>Time</th>"
          "<th>Detection</th><th>Rebuild</th><th>Applied</th><th>Native</th>"
          "<th>Scanned</th><th>Selected%</th>"
          "<th>Opaque</th><th>MBA</th><th>Strings</th>"
          "<th>CFF</th><th>Novel</th><th>Score</th>"
          "<th>Det% Before</th><th>Det% After</th><th>Det% Red.</th>"
          "<th>Node Red%</th><th>Edge Red%</th><th>CC Red%</th>"
          "<th>Rebuilt</th>"
          "</tr>" + rows + "</table>")
    H += "</body></html>"
    path.write_text(H, encoding="utf-8")

    jsonl_path = path.with_name("master_results.jsonl")
    with jsonl_path.open("w", encoding="utf-8") as f:
        for r in all_R:
            f.write(json.dumps(r, default=str) + "\n")

    csv_path = path.with_name("master_results.csv")
    fields = [
        "apk_name", "apk_path", "apk_sha256", "config_hash", "code_version",
        "group", "expected_techniques", "obfuscator", "score", "elapsed",
        "detection_status", "rebuild_status", "applied_patch_count",
        "native_status", "signed", "aligned", "installable_claim",
        "rebuilt", "rebuilt_path", "output_hash", "report_path",
        "detection_after_valid", "cfg_after_valid", "xamarin",
        "opaque_count", "mba_count", "string_count", "cff_count",
        "novel_count", "native_opaque_count", "native_mba_count",
        "native_patch_count", "native_so_count", "native_patched_so_count",
        "det_rate_before", "det_rate_after", "node_reduction_ratio",
        "edge_reduction_ratio", "cc_reduction_ratio",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for r in all_R:
            j = r.get("java", {})
            n = r.get("native", {})
            da = r.get("detection_after", {})
            diff = r.get("cfg_diff", {})
            db_ = r.get("detection_before", {})
            writer.writerow({
                "apk_name": r.get("apk_name", ""),
                "apk_path": r.get("apk_path", ""),
                "apk_sha256": r.get("apk_sha256", ""),
                "config_hash": r.get("config_hash", ""),
                "code_version": r.get("code_version", ""),
                "group": r.get("group", ""),
                "expected_techniques": r.get("expected_techniques", ""),
                "obfuscator": r.get("obfuscator", ""),
                "score": r.get("score", 0),
                "elapsed": r.get("elapsed", 0),
                "detection_status": r.get("detection_status", ""),
                "rebuild_status": r.get("rebuild_status", ""),
                "applied_patch_count": r.get("applied_patch_count", 0),
                "native_status": r.get("native_status", ""),
                "signed": r.get("signed", False),
                "aligned": r.get("aligned", False),
                "installable_claim": r.get("installable_claim", False),
                "rebuilt": r.get("rebuilt", False),
                "rebuilt_path": r.get("rebuilt_path", ""),
                "output_hash": r.get("output_hash", ""),
                "report_path": r.get("report_path", ""),
                "detection_after_valid": r.get("detection_after_valid", False),
                "cfg_after_valid": diff.get("cfg_after_valid", False),
                "xamarin": r.get("xamarin", False),
                "opaque_count": len(j.get("opaque", [])) + sum(len(v.get("opaque", [])) for v in n.values()),
                "mba_count": len(j.get("mba", [])) + sum(len(v.get("mba", [])) for v in n.values()),
                "string_count": len(j.get("strings", [])) + sum(len(v.get("strings", [])) for v in n.values()),
                "cff_count": len(j.get("cff", [])),
                "novel_count": sum(len(v.get("unknown", [])) for v in n.values()),
                "native_opaque_count": sum(len(v.get("opaque", [])) for v in n.values()),
                "native_mba_count": sum(len(v.get("mba", [])) for v in n.values()),
                "native_patch_count": sum(len(v.get("patches", [])) for v in n.values()),
                "native_so_count": len(n),
                "native_patched_so_count": sum(1 for sd in n.values() if sd.get("patched_so_path")),
                "det_rate_before": db_.get("detection_rate_pct", ""),
                "det_rate_after": da.get("detection_rate_pct", "") if r.get("detection_after_valid") else "",
                "node_reduction_ratio": diff.get("node_reduction_ratio", "") if diff.get("cfg_after_valid") else "",
                "edge_reduction_ratio": diff.get("edge_reduction_ratio", "") if diff.get("cfg_after_valid") else "",
                "cc_reduction_ratio": diff.get("cc_reduction_ratio", "") if diff.get("cfg_after_valid") else "",
            })


# ══════════════════════════════════════════════════════════════════════════════
#  ORCHESTRATOR — per-APK
# ══════════════════════════════════════════════════════════════════════════════
def process_apk(apk_path: Path, conn) -> Dict:
    name  = apk_path.stem
    h     = apk_hash(apk_path)
    start = time.time()
    apk_out = OUTPUT_DIR / name
    expected_results = apk_out / "results.json"
    expected_report  = apk_out / f"{name}_report.html"

    if (CONFIG.get("resume", False) and not CONFIG.get("force", False)
            and db_done(conn, h, config_hash=CONFIG_HASH,
                        expected_outputs=[expected_results, expected_report])):
        try:
            prev = json.loads(expected_results.read_text(encoding="utf-8"))
        except Exception:
            prev = None
        prev_out_s = prev.get("rebuilt_path", "") if prev else ""
        prev_out = Path(prev_out_s) if prev_out_s else None
        reusable = bool(prev) and (
            not prev.get("rebuilt")
            or (prev_out is not None and prev_out.exists()))
        if reusable:
            logger.info(
                f"  [{name}] already done with matching config — skipping")
            return prev
        logger.info(
            f"  [{name}] prior completion not reusable (missing output) — rerun")

    mmap = CONFIG.get("_manifest_map") or {}
    meta = (mmap.get(str(apk_path.resolve()))
            or mmap.get(str(apk_path))
            or mmap.get(apk_path.name)
            or {})

    db_mark(conn, h, name, "running", config_hash=CONFIG_HASH)
    logger.info(f"\n{'='*62}")
    logger.info(f"  Processing: {name}")
    logger.info(f"{'='*62}")

    apk_out.mkdir(parents=True, exist_ok=True)
    work = apk_out / "work"
    work.mkdir(exist_ok=True)

    R: Dict = {
        "apk_name":        name,
        "apk_path":        str(apk_path),
        "apk_sha256":      h,
        "config_hash":     CONFIG_HASH,
        "code_version":    CODE_VERSION,
        "group":           meta.get("group", "unlabeled") or "unlabeled",
        "expected_techniques": meta.get("expected_techniques", ""),
        "obfuscator":      meta.get("obfuscator", ""),
        "java":            {},
        "native":          {},
        "cfg_before":      {},
        "cfg_after":       {},
        "cfg_diff":        {},
        "detection_before":{},
        "detection_after": {},
        "detection_status": "none",
        "detection_after_valid": False,
        "cfg_after_valid": False,
        "rebuild_status":  "no_patches",
        "applied_patch_count": 0,
        "native_status":   "not_analyzed",
        "signed":          False,
        "aligned":         False,
        "installable_claim": False,
        "rebuilt":         False,
        "rebuilt_path":    "",
        "report_path":     "",
        "elapsed":         0.0,
        "score":           0,
    }

    try:
        # ── Stages 1 + 2: Androguard + Z3 (DEX layer) ────────────────────
        logger.info(f"  [{name}] Stage 1+2: Androguard + Z3 (DEX)...")
        t0 = time.time()
        R["java"] = stage1_2_androguard_z3(apk_path, work)
        j = R["java"]
        logger.info(
            f"  [{name}] DEX done {time.time()-t0:.1f}s | "
            f"opaque={len(j.get('opaque',[]))} "
            f"mba={len(j.get('mba',[]))} "
            f"strings={len(j.get('strings',[]))} "
            f"cff={len(j.get('cff',[]))} "
            f"det_rate={j.get('detection_rate_pct', 0.0)}%"
        )

        # ── Extract .so files ─────────────────────────────────────────────
        libs = apk_out / "libs"
        libs.mkdir(parents=True, exist_ok=True)
        so_files: List[Path] = []
        try:
            with zipfile.ZipFile(apk_path, 'r') as z:
                seen: Set[str] = set()
                for entry in z.namelist():
                    if entry.startswith("lib/") and entry.endswith(".so"):
                        rel = entry[len("lib/"):]
                        abi = Path(entry).parent.name
                        base = Path(entry).name
                        dest = libs / abi / base
                        if rel not in seen:
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(z.read(entry))
                            so_files.append(dest)
                            seen.add(rel)
        except Exception as e:
            logger.warning(f"  [{name}] .so extraction: {e}")
        logger.info(f"  [{name}] {len(so_files)} .so file(s) found")

        # ── Xamarin detection ─────────────────────────────────────────────
        xamarin = is_xamarin_apk(apk_path)
        if xamarin:
            logger.info(f"  [{name}] Xamarin/.NET app detected — skipping native analysis")
            R["xamarin"] = True
            so_files = []  # skip native loop
        else:
            R["xamarin"] = False
            # Filter to drone-relevant .so files only
            drone_sos = [sf for sf in so_files if is_drone_so(sf.name)]
            other_sos = [sf for sf in so_files if not is_drone_so(sf.name)]
            so_files  = (drone_sos + other_sos)[:MAX_SO_FILES]
            logger.info(f"  [{name}] Analyzing {len(so_files)} .so files ({len(drone_sos)} drone-specific)")

        # ── Stages 3 + 4 + 5: Triton + OLLVM + Z3 (native layer) ─────────
        for sf in so_files[:MAX_SO_FILES]:
            native_key = f"{sf.parent.name}/{sf.name}"
            logger.info(f"  [{name}] Stage 3+4+5: Triton+Z3 -> {native_key}")
            t0 = time.time()
            nd = stage3_5_triton_z3(sf)
            R["native"][native_key] = nd
            logger.info(
                f"  [{name}]   {native_key} {time.time()-t0:.1f}s | "
                f"status={nd.get('status','ok')} "
                f"funcs={nd.get('funcs',0)} "
                f"opaque={len(nd.get('opaque',[]))} "
                f"mba={len(nd.get('mba',[]))} "
                f"novel={len(nd.get('unknown',[]))} "
                f"patches={len(nd.get('patches',[]))} "
                f"lief={nd.get('lief_patch_msg','n/a')[:60]}"
            )

        _nstatuses = [v.get("status", "ok") for v in R["native"].values()]
        if xamarin:
            R["native_status"] = "skipped_xamarin"
        elif not _nstatuses:
            R["native_status"] = "no_native_libs"
        elif all(s == "unsupported_arch" for s in _nstatuses):
            R["native_status"] = "unsupported_arch"
        elif any(s == "ok" for s in _nstatuses):
            R["native_status"] = "analyzed"
        else:
            R["native_status"] = _nstatuses[0]

        # ── Collect LIEF-patched .so paths for native injection ───────────
        #    stage3_5_triton_z3 writes each patched binary as
        #    <libname>_lief_patched.so next to the extracted original.
        #    Keys are ABI-qualified: "<abi>/<basename>.so".
        native_patches: Dict[str, Path] = {}
        for sf_key, nd in R["native"].items():
            pp = nd.get("patched_so_path")
            if pp:
                pp_path = Path(pp)
                if pp_path.exists():
                    native_patches[sf_key] = pp_path
        if native_patches:
            logger.info(
                f"  [{name}] LIEF-patched .so ready for injection: "
                f"{list(native_patches.keys())}")
        else:
            logger.info(
                f"  [{name}] No native patches to inject "
                f"(Triton found no opaque predicates in .so layer)")

        # ── Detection rate BEFORE ─────────────────────────────────────────
        R["detection_before"] = {
            "total_methods":            j.get("total_methods",            0),
            "methods_with_obfuscation": j.get("methods_with_obfuscation", 0),
            "detection_rate_pct":       j.get("detection_rate_pct",       0.0),
            "opaque_count":             len(j.get("opaque",  [])),
            "mba_count":                len(j.get("mba",     [])),
            "string_count":             len(j.get("strings", [])),
            "cff_count":                len(j.get("cff",     [])),
        }

        # ── CFG before ────────────────────────────────────────────────────
        R["cfg_before"] = j.get("cfg_graphs", {})

        # ── Rebuild APK (only sound/verified patches) ─────────────────────
        patches = j.get("patches", {})
        supported_count = count_supported_patches(patches)
        native_count = len(native_patches)
        out_apk = apk_out / f"{name}_deobfuscated.apk"

        if CONFIG.get("no_rebuild"):
            R["rebuild_status"] = ("detection_only"
                                   if (supported_count + native_count) else
                                   "no_patches")
            logger.info(f"  [{name}] Rebuild disabled (--no-rebuild) — "
                        f"status={R['rebuild_status']}")
        elif (supported_count + native_count) == 0:
            R["rebuild_status"] = ("detection_only" if patches
                                   else "no_patches")
            logger.info(f"  [{name}] No supported patches — "
                        f"status={R['rebuild_status']} (nothing modified)")
        else:
            logger.info(
                f"  [{name}] Rebuilding APK: {supported_count} supported "
                f"smali patch(es), {native_count} native patched .so")
            R["rebuilt"] = rebuild_apk(apk_path, work, patches, out_apk,
                                       native_patches=native_patches or None)
            R["applied_patch_count"] = LAST_REBUILD_APPLIED
            R["rebuild_status"] = LAST_REBUILD_STATUS
            R["signed"] = LAST_SIGNED
            R["aligned"] = LAST_ALIGNED
            R["installable_claim"] = LAST_INSTALLABLE_CLAIM
            R["native_unsupported_abi"] = list(LAST_NATIVE_UNSUPPORTED)
            R["native_injected"] = LAST_NATIVE_INJECTED
            R["rebuild_msg"] = LAST_REBUILD_MSG
            if R["rebuilt"] and R["applied_patch_count"] == 0:
                # Built but nothing actually applied -> do not claim patches.
                R["rebuild_status"] = "detection_only"
                R["rebuilt"] = False
            R["rebuilt_path"] = str(out_apk) if R["rebuilt"] else ""

        # ── CFG after + detection rate after ──────────────────────────────
        if R["rebuilt"] and out_apk.exists():
            logger.info(
                f"  [{name}] CFG re-analysis + detection rate on rebuilt APK...")
            t0 = time.time()
            R["cfg_after"]       = cfg_after_analysis(out_apk)
            R["detection_after"] = detection_rate_after(out_apk)
            R["cfg_after_valid"] = bool(R["cfg_after"])
            R["detection_after_valid"] = bool(
                R["detection_after"].get("detection_after_valid", False))
            logger.info(
                f"  [{name}] After-analysis {time.time()-t0:.1f}s | "
                f"methods={len(R['cfg_after'])} "
                f"det_rate={R['detection_after'].get('detection_rate_pct')}%"
            )
        else:
            # Never substitute zeros for unavailable after-metrics.
            R["cfg_after"] = {}
            R["cfg_after_valid"] = False
            R["detection_after_valid"] = False
            R["detection_after"] = {
                "detection_after_valid": False,
                "native_after_available": False,
                "native_after": None,
                "notes": "after-metrics unavailable (no successful rebuild)",
            }

        # ── CFG diff ──────────────────────────────────────────────────────
        R["cfg_diff"] = compute_cfg_diff(
            R["cfg_before"], R["cfg_after"],
            after_valid=R["cfg_after_valid"])

        # ── Score ─────────────────────────────────────────────────────────
        n2  = R["native"]
        op  = (len(j.get("opaque",[])) +
               sum(len(v.get("opaque",[]))  for v in n2.values()))
        mba = (len(j.get("mba",   [])) +
               sum(len(v.get("mba",   []))  for v in n2.values()))
        st  = (len(j.get("strings",[])) +
               sum(len(v.get("strings",[])) for v in n2.values()))
        cf  = len(j.get("cff", []))
        unk = sum(len(v.get("unknown",[])) for v in n2.values())
        R["score"] = op + mba + st + cf + unk
        R["detection_status"] = "detected" if R["score"] > 0 else "none"

        # ── Report ────────────────────────────────────────────────────────
        elapsed       = time.time() - start
        R["elapsed"]  = elapsed
        rp = apk_out / f"{name}_report.html"
        apk_report(name, R, elapsed, rp)
        R["report_path"] = str(rp)

        if R.get("rebuilt") and out_apk.exists():
            try:
                R["output_hash"] = apk_hash(out_apk)
            except Exception:
                R["output_hash"] = ""
        else:
            R["output_hash"] = ""

        # Raw JSON results
        (apk_out / "results.json").write_text(
            json.dumps(R, indent=2, default=str))

        final_status = ("done_valid" if (R["rebuild_status"] == "rebuilt"
                                         and R["detection_after_valid"])
                        else "done_detection_only")
        db_mark(conn, h, name, final_status, elapsed, str(rp),
                config_hash=CONFIG_HASH, output_hash=R.get("output_hash", ""))
        _after_txt = (f"{R['detection_after'].get('detection_rate_pct')}%"
                      if R["detection_after_valid"] else "unavailable")
        logger.info(
            f"  [{name}] DONE {elapsed:.1f}s | "
            f"score={R['score']} | "
            f"rebuild={R['rebuild_status']} "
            f"applied={R['applied_patch_count']} | "
            f"det_before={R['detection_before'].get('detection_rate_pct',0)}% -> "
            f"det_after={_after_txt}"
        )

    except Exception as e:
        elapsed      = time.time() - start
        R["elapsed"] = elapsed
        db_mark(conn, h, name, "failed", elapsed)
        logger.error(f"  [{name}] FAILED: {e}")
        logger.debug(traceback.format_exc())
    finally:
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)

    return R


def _manifest_first(row: Dict, names: Tuple[str, ...]) -> str:
    for name in names:
        if name in row:
            val = row.get(name)
            if val is not None and str(val).strip() != "":
                return val
    return ""


def load_manifest(path: Optional[Path], group_column: str) -> Dict[str, Dict]:
    if not path:
        return {}
    mp = Path(path).expanduser()
    if not mp.exists():
        logger.warning(f"Manifest not found: {mp}")
        return {}
    rows: List[Dict] = []
    try:
        if mp.suffix.lower() == ".json":
            data = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(data, list):
                rows = data
            elif isinstance(data, dict):
                for key in ("apps", "samples", "apks", "rows", "items", "entries"):
                    if isinstance(data.get(key), list):
                        rows = data[key]
                        break
                else:
                    for key, val in data.items():
                        if isinstance(val, dict):
                            row = dict(val)
                            row.setdefault("apk", key)
                            rows.append(row)
        else:
            with mp.open("r", encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
    except Exception as e:
        logger.warning(f"Manifest load failed ({mp}): {e}")
        return {}

    out: Dict[str, Dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = _manifest_first(
            row, ("apk_path", "path", "file", "filename", "apk", "name", "sample"))
        if not name:
            continue
        group = (_manifest_first(
            row, (group_column, "group", "label", "class", "category"))
            or "unlabeled")
        techniques = _manifest_first(
            row, ("expected_techniques", "techniques", "expected", "labels",
                  "obfuscation"))
        obf = _manifest_first(
            row, ("obfuscator", "tool", "obfuscation_tool", "protector"))
        if isinstance(techniques, (list, tuple, dict)):
            techniques = json.dumps(techniques, default=str)
        meta = {
            "group": str(group),
            "expected_techniques": str(techniques),
            "obfuscator": str(obf),
        }
        raw = str(name)
        p = Path(raw.replace("\\", "/"))
        keys = {raw, p.name, p.stem}
        try:
            keys.add(str(p.resolve()))
        except Exception:
            pass
        for key in keys:
            if key:
                out[key] = meta
    logger.info(f"Manifest loaded: {len(rows)} row(s), {len(out)} lookup key(s)")
    return out


def collect_tool_versions() -> Dict:
    versions: Dict = {}
    commands = {
        "java": ["-version"],
        "apktool": ["--version"],
        "zipalign": ["--version"],
        "apksigner": ["--version"],
        "keytool": ["-help"],
    }
    for name, args in commands.items():
        exe = _find_android_tool(name) or shutil.which(name)
        entry = {"path": exe or "", "version": ""}
        if exe:
            try:
                cp = subprocess.run(
                    [exe] + args, capture_output=True, text=True, timeout=10)
                text = (cp.stdout or "") + "\n" + (cp.stderr or "")
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                entry["version"] = lines[0][:240] if lines else ""
            except Exception as e:
                entry["error"] = str(e)
        versions[name] = entry

    try:
        from importlib import metadata
    except Exception:
        metadata = None
    if metadata is not None:
        for dist in ("androguard", "z3-solver", "z3", "lief", "triton",
                     "pyelftools"):
            try:
                versions[dist] = metadata.version(dist)
            except Exception:
                versions.setdefault(dist, "")
    return versions


def write_run_metadata(path: Path, apks: List[Path], all_R: List[Dict],
                       started_at: str, finished_at: str,
                       total_time: float, tool_versions: Dict):
    status_counts: Dict[str, int] = {}
    for r in all_R:
        st = str(r.get("rebuild_status", "?"))
        status_counts[st] = status_counts.get(st, 0) + 1

    inputs = []
    for p in apks:
        entry = {"path": str(p), "name": p.name, "sha256": "", "size": 0}
        try:
            entry["size"] = p.stat().st_size
            entry["sha256"] = apk_hash(p)
        except Exception as e:
            entry["error"] = str(e)
        inputs.append(entry)

    metadata = {
        "run_id": RUN_ID,
        "code_version": CODE_VERSION,
        "config_hash": CONFIG_HASH,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_sec": round(total_time, 3),
        "python_version": sys.version.split()[0],
        "platform": __import__("platform").platform(),
        "tools": tool_versions,
        "paths": {
            "input_dir": str(APK_DIR),
            "output_dir": str(OUTPUT_DIR),
            "db": str(DB_PATH),
            "manifest": str(MANIFEST_PATH) if MANIFEST_PATH else "",
        },
        "manifest": {
            "group_column": CONFIG.get("group_column", "group"),
            "lookup_keys": len(CONFIG.get("_manifest_map") or {}),
        },
        "apk_count": len(apks),
        "processed_count": len(all_R),
        "status_counts": status_counts,
        "config": {k: v for k, v in CONFIG.items() if not k.startswith("_")},
        "inputs": inputs,
    }
    path.write_text(json.dumps(metadata, indent=2, default=str),
                    encoding="utf-8")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    global APK_DIR, OUTPUT_DIR, DB_PATH, MANIFEST_PATH, RUN_ID, CONFIG_HASH

    parser = argparse.ArgumentParser(
        description="Conservative APK deobfuscation research pipeline (v3)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--input-dir", default=str(APK_DIR),
                        help="Directory containing input APKs")
    parser.add_argument("--output-dir", default=str(OUTPUT_DIR),
                        help="Directory for reports, rebuilt APKs and database")
    parser.add_argument("--db", default=None,
                        help="SQLite progress DB path (default: <output>/pipeline_progress.db)")
    parser.add_argument("--manifest", default="",
                        help="Optional CSV/JSON manifest with group metadata")
    parser.add_argument("--group-column", default="group",
                        help="Manifest column/key to use as the group label")
    parser.add_argument("--run-id", default=RUN_ID,
                        help="Run identifier recorded in metadata")
    parser.add_argument("--resume", action="store_true",
                        help="Skip APKs already completed with the same config")
    parser.add_argument("--force", action="store_true",
                        help="Reprocess APKs even with --resume")
    parser.add_argument("--no-rebuild", action="store_true",
                        help="Detect only; never build or sign an APK")
    parser.add_argument("--limit", type=int, default=0,
                        help="Process at most N APKs (0 = all)")
    parser.add_argument("--log-file", default="",
                        help="Optional run-scoped log file")
    args = parser.parse_args()

    APK_DIR = Path(args.input_dir).expanduser()
    OUTPUT_DIR = Path(args.output_dir).expanduser()
    DB_PATH = (Path(args.db).expanduser() if args.db
               else OUTPUT_DIR / "pipeline_progress.db")
    MANIFEST_PATH = Path(args.manifest).expanduser() if args.manifest else None
    RUN_ID = args.run_id
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    CONFIG.update({
        "input_dir": str(APK_DIR),
        "output_dir": str(OUTPUT_DIR),
        "db": str(DB_PATH),
        "manifest": str(MANIFEST_PATH) if MANIFEST_PATH else "",
        "group_column": args.group_column,
        "run_id": RUN_ID,
        "resume": bool(args.resume and not args.force),
        "force": bool(args.force),
        "no_rebuild": bool(args.no_rebuild),
        "limit": max(0, int(args.limit)),
        "log_file": args.log_file,
        "code_version": CODE_VERSION,
    })
    CONFIG["_manifest_map"] = load_manifest(MANIFEST_PATH, args.group_column)
    CONFIG_HASH = compute_config_hash(CONFIG)
    CONFIG["config_hash"] = CONFIG_HASH

    log_handler = None
    if args.log_file:
        try:
            lp = Path(args.log_file).expanduser()
            lp.parent.mkdir(parents=True, exist_ok=True)
            log_handler = logging.FileHandler(lp, encoding="utf-8")
            log_handler.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s"))
            logger.addHandler(log_handler)
            logger.info(f"Log file: {lp}")
        except Exception as e:
            logger.warning(f"Could not open log file: {e}")

    if not APK_DIR.exists():
        logger.error(f"Input directory does not exist: {APK_DIR}")
        if log_handler:
            logger.removeHandler(log_handler)
            log_handler.close()
        sys.exit(1)

    apks = sorted(
        (p for p in APK_DIR.iterdir()
         if p.is_file() and p.suffix.lower() == ".apk"),
        key=lambda p: p.name.lower())
    if args.limit > 0:
        apks = apks[:args.limit]
    if not apks:
        logger.error(f"No APK files found in: {APK_DIR}")
        if log_handler:
            logger.removeHandler(log_handler)
            log_handler.close()
        sys.exit(1)

    logger.info(f"\n{'='*62}")
    logger.info("  DRONE APK DEOBFUSCATION PIPELINE (v3 conservative)")
    logger.info("  Stage 1 : Androguard  — DEX parse + CFG build (100% of methods)")
    logger.info("  Screen  : Lightweight suspiciousness scoring (no Z3/Triton, "
                 "100% of methods)")
    logger.info(f"  Stage 2 : Z3 SMT      — opaque predicates + string decryption "
                 f"(score>={SUSPICION_SCORE_THRESHOLD}, capped at "
                 f"{MAX_DEEP_ANALYSIS_METHODS} methods)")
    logger.info("  Stage 3 : Triton+LIEF — ARM64 .so symbolic execution + ELF patch")
    logger.info("  Stage 4 : OLLVM/MBA   — pattern catalogue detection")
    logger.info("  Stage 5 : Z3 unknown  — novel pattern detection via UNSAT")
    logger.info("  Rebuild : only sound, method-scoped smali/native patches")
    try:
        from triton import TritonContext
        logger.info("  Triton   : AVAILABLE — native .so analysis enabled")
    except ImportError:
        logger.warning(
            "  Triton   : NOT INSTALLED — native .so analysis will be "
            "skipped. Run setup_pipeline.sh to build Triton from source.")
    logger.info(f"  APKs     : {len(apks)}")
    logger.info(f"  Input    : {APK_DIR}")
    logger.info(f"  Output   : {OUTPUT_DIR}")
    logger.info(f"  DB       : {DB_PATH}")
    logger.info(f"  Manifest : {MANIFEST_PATH or '(none)'}")
    logger.info(f"  Run ID   : {RUN_ID}")
    logger.info(f"  Config   : {CONFIG_HASH[:16]}")
    logger.info(f"  Resume   : {CONFIG['resume']}  Force: {CONFIG['force']}")
    logger.info(f"  Rebuild  : {'DISABLED' if args.no_rebuild else 'enabled'}")
    logger.info(f"{'='*62}")

    tool_versions = collect_tool_versions()
    started_at = datetime.now().isoformat(timespec="seconds")
    conn = None
    all_R: List[Dict] = []
    t_start = time.time()

    try:
        conn = init_db(DB_PATH)
        for i, apk in enumerate(apks, 1):
            logger.info(f"\n[{i}/{len(apks)}] {apk.name}")
            r = process_apk(apk, conn)
            if r:
                all_R.append(r)

        total_time = time.time() - t_start
        mp = OUTPUT_DIR / "master_report.html"
        master_report(all_R, mp, total_time)

        finished_at = datetime.now().isoformat(timespec="seconds")
        write_run_metadata(
            OUTPUT_DIR / "run_metadata.json", apks, all_R,
            started_at, finished_at, total_time, tool_versions)

        print(f"\n{'='*62}")
        print(f"  PIPELINE COMPLETE")
        print(f"  Total time   : {total_time:.1f}s")
        print(f"  APKs done    : {len(all_R)}")
        print(f"  Master report: {mp}")
        print(f"  JSONL/CSV    : {OUTPUT_DIR / 'master_results.jsonl'}")
        print(f"  Run metadata : {OUTPUT_DIR / 'run_metadata.json'}")
        print(f"{'='*62}")
        for r in sorted(all_R, key=lambda x: x.get("score", 0), reverse=True):
            dr_b = r.get("detection_before", {}).get("detection_rate_pct", 0)
            dr_a = r.get("detection_after", {}).get("detection_rate_pct")
            after = (f"{dr_a}%" if r.get("detection_after_valid")
                     else "unavailable")
            ok = "OK" if r.get("rebuilt") else "NO"
            print(
                f"  [{ok}] {r.get('apk_name', '?')[:42]:<42} "
                f"score={r.get('score', 0):4d}  "
                f"det={dr_b}%->{after}  "
                f"rebuild={r.get('rebuild_status', '?')}  "
                f"time={r.get('elapsed', 0):6.1f}s"
            )
        print(f"{'='*62}\n")
    finally:
        if conn is not None:
            conn.close()
        if log_handler is not None:
            logger.removeHandler(log_handler)
            log_handler.close()


if __name__ == "__main__":
    main()
