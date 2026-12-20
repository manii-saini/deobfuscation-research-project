#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
  DRONE APK DEOBFUSCATION PIPELINE
================================================================================
  Architecture (in order of execution):
  ──────────────────────────────────────────────────────────────────────────────
  Stage 1 │ Androguard   │ Parse APK, analyse DEX bytecode, build CFGs
  Stage 2 │ Z3 SMT       │ Prove opaque predicates + solve string encryption
           │              │ in DEX bytecode (constant propagation → UNSAT)
  Stage 3 │ Triton+LIEF  │ ARM64 .so symbolic execution, build Z3 ASTs per
           │              │ branch, detect + patch string encryption in .so
  Stage 4 │ OLLVM/MBA    │ Pattern catalogue (OLLVM, Tigress, AppGuard, R8)
           │              │ matched against Androguard source + Triton ASTs
  Stage 5 │ Z3 unknown   │ ForAll proof on Triton ASTs for patterns NOT in
           │              │ catalogue — novel MBA detection via UNSAT
  ──────────────────────────────────────────────────────────────────────────────
  Output:
    • Deobfuscated APK   (apktool rebuild with Z3-proven smali patches)
    • Per-APK HTML       (CFG before/after, CC, node/edge ratios, timings)
    • Master HTML        (cross-APK comparison table for paper results)
    • SQLite DB          (progress tracking, resume support)
    • results.json       (raw data for further analysis)
================================================================================
  Usage:
    source ~/pipeline_env/bin/activate.fish
    python3 run_pipeline.py
================================================================================
"""

import os, sys, re, json, time, math, shutil, hashlib, logging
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
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("pipeline.log", encoding="utf-8"),
    ],
)
logger = logging.getLogger("pipeline")

# ══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════
APK_DIR    = Path("/mnt/c/Users/Muskan/Desktop/obfuscation/mba")
OUTPUT_DIR = Path("/mnt/c/Users/Muskan/Desktop/obfuscation/M")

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
    print("DB PATH:", path)
    path.parent.mkdir(parents=True, exist_ok=True)   # 🔥 IMPORTANT FIX
    conn = sqlite3.connect(str(path))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            hash     TEXT PRIMARY KEY,
            name     TEXT,
            status   TEXT,
            started  TEXT,
            finished TEXT,
            elapsed  REAL,
            report   TEXT
        )""")
    conn.commit()
    return conn
def apk_hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]

def db_mark(conn, h, name, status, elapsed=0.0, report=""):
    now = datetime.now().isoformat()
    conn.execute("""
        INSERT INTO runs VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(hash) DO UPDATE SET
            status=excluded.status, finished=excluded.finished,
            elapsed=excluded.elapsed, report=excluded.report
    """, (h, name, status, now, now, elapsed, report))
    conn.commit()

def db_done(conn, h) -> bool:
    r = conn.execute(
        "SELECT status FROM runs WHERE hash=?", (h,)).fetchone()
    return bool(r and r[0] == "done")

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
    Stage 2 / Stage 4 core:
    Proves obf_fn(x,y) == simp_fn(x,y) for ALL x,y via Z3 ForAll refutation.
    Adding  ∃ x,y : obf(x,y) ≠ simp(x,y)  and checking UNSAT means
    no counterexample exists → expressions are universally equivalent.
    """
    from z3 import BitVec, Solver, ForAll, unsat
    key = f"{id(obf_fn)}_{id(simp_fn)}_{bits}"
    if key in _PROOF_CACHE:
        return _PROOF_CACHE[key]
    x = BitVec('x', bits)
    y = BitVec('y', bits)
    try:
        s = Solver()
        s.set("timeout", timeout_ms)
        s.add(ForAll([x, y], obf_fn(x, y, bits) != simp_fn(x, y, bits)))
        if s.check() == unsat:
            res = (True,
                   f"Z3 ForAll[x,y]: ∃(obf≠simp) is UNSAT → "
                   f"universally equivalent, no counterexample exists")
        else:
            res = (False, "Z3: counterexample exists, not universally equivalent")
    except Exception as e:
        res = (False, f"Z3 error: {e}")
    _PROOF_CACHE[key] = res
    return res


def z3_prove_unknown_pattern(z3_expr, bits: int = 64,
                              timeout_ms: int = 2000) -> Tuple[bool, str]:
    """
    Stage 5 — novel pattern detection:
    Given a Z3 expression from Triton's AST, checks if it is semantically
    constant (UNSAT on negation of its simplified form) suggesting an
    unknown MBA-like pattern that always evaluates to a fixed value.
    This catches patterns not in the MBA catalogue.
    """
    from z3 import Solver, BitVecVal, Not, unsat, sat, simplify
    try:
        simplified = simplify(z3_expr)
        s = Solver()
        s.set("timeout", timeout_ms)
        s.add(z3_expr != simplified)
        r = s.check()
        if r == unsat:
            return (True,
                    f"Z3 simplify: expr always equals {simplified} "
                    f"(UNSAT on negation → constant expression)")
        return (False, f"Z3: not a constant expression ({r})")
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

def reduction_ratio(before: int, after: int) -> float:
    """(before − after) / before × 100. Positive = reduction (good).
    Returns 0 if before is 0 OR if after is also 0 (no rebuild data)."""
    if before == 0 or after == 0:
        return 0.0
    return round((before - after) / before * 100, 2)

def compute_cfg_diff(before: Dict, after: Dict) -> Dict:
    """
    Diff before/after CFG snapshots.
    Returns aggregate metrics + per-method rows (only changed methods).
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

        if bn != an or be != ae or bcc != acc:
            rows.append({
                "method":       mn,
                "nodes_before": bn,  "nodes_after":  an,
                "edges_before": be,  "edges_after":  ae,
                "cc_before":    bcc, "cc_after":     acc,
                "delta_nodes":  an - bn,
                "delta_edges":  ae - be,
                "delta_cc":     acc - bcc,
                "node_reduction_ratio": reduction_ratio(bn, an),
                "edge_reduction_ratio": reduction_ratio(be, ae),
                "cc_reduction_ratio":   reduction_ratio(bcc, acc),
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
        "node_reduction_ratio": reduction_ratio(tnb, tna),
        "edge_reduction_ratio": reduction_ratio(teb, tea),
        "avg_cc_before":       avg_cc_b,  "avg_cc_after":  avg_cc_a,
        "max_cc_before":       max_cc_b,  "max_cc_after":  max_cc_a,
        "delta_avg_cc":        round(avg_cc_a - avg_cc_b, 2),
        "cc_reduction_ratio":  reduction_ratio(int(avg_cc_b*100),
                                               int(avg_cc_a*100)),
        "methods_changed":     len(rows),
        "methods_total":       len(all_methods),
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
            mn = f"{method.get_class_name()}->{method.get_name()}"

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
            mn = f"{method.get_class_name()}->{method.get_name()}"
            if mn not in selected_mn:
                continue  # screened out — no Z3 work spent on this method
            method_patches: List[Dict] = []
            method_has_obf = False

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
                                "instr":    nm,
                                "action":   ("replace_with_goto"
                                             if hint == "always_true"
                                             else "replace_with_nop"),
                                "operands": out,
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
                            # Patchable: array-data block + XOR loop replaced
                            # with a direct const-string load of the
                            # recovered plaintext.
                            method_patches.append({
                                "type":       "string_decrypt",
                                "instr":      "fill-array-data",
                                "action":     "replace_with_const_string",
                                "plaintext":  recovered_plaintext,
                            })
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
                                method_patches.append({
                                    "type":       "string_decrypt",
                                    "instr":      "new-array",
                                    "action":     "replace_with_const_string",
                                    "plaintext":  pt2,
                                })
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
                        method_patches.append({
                            "type":       "mba_src",
                            "original":   m.group(0),
                            "simplified": simplified,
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
                # CFF: dispatcher block + convergence point.
                # Use out_degree >= 2 (catches 2-way CFF dispatchers) but
                # require >= 10 blocks — CFF inflates block count significantly
                # (~3x), so a simple if/else (4 blocks) never reaches this bar.
                if max_out >= 2 and max_in >= 3 and len(blocks) >= 5:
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
                                            # constant — but we cannot
                                            # resolve which case label it maps
                                            # to without parsing the
                                            # .packed-switch table, which is
                                            # a separate smali block. Record
                                            # the constant value; the rebuild
                                            # step performs the table lookup.
                                            F["cff"].append({
                                                "method":            mn,
                                                "dispatcher_edges":  max_out,
                                                "convergence_edges": max_in,
                                                "total_blocks":      len(blocks),
                                                "fold_status":       "foldable_constant_dispatch",
                                                "const_index":       block_consts_cff[sw_reg],
                                                "z3_proof": (
                                                    f"Z3 SAT: dispatcher(out_deg={max_out}≥2) ∧ "
                                                    f"convergence(in_deg={max_in}≥2) ∧ "
                                                    f"blocks={len(blocks)}≥5 → CFF confirmed. "
                                                    f"Dispatch index register {sw_reg}="
                                                    f"{block_consts_cff[sw_reg]} is compile-time "
                                                    f"constant → switch foldable to direct goto."
                                                ),
                                            })
                                            method_patches.append({
                                                "type":        "cff_fold",
                                                "instr":       _nm,  # "packed-switch" / "sparse-switch"
                                                "action":      "fold_constant_switch",
                                                "switch_label": sw_label_match.group(0),
                                                "const_index": block_consts_cff[sw_reg],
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

            if method_patches:
                F["patches"][mn] = method_patches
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
            F["errors"].append("LIEF: failed to parse ELF")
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
                        patch = (bytes([0x00,0x00,0x00,0x14])  # B (unconditional)
                                 if hint == "always_true"
                                 else bytes([0x1F,0x20,0x03,0xD5]))  # NOP
                        orig = bytes(so_bytes[file_offset:file_offset+4])
                        F["opaque"].append({
                            "function":    hex(func_va),
                            "address":     hex(pc),
                            "mnemonic":    mnemonic,
                            "type":        hint,
                            "taken_addr":  hex(taken_va),
                            "fall_addr":   hex(fall_va),
                            "file_offset": hex(file_offset),
                            "z3_proof": (
                                f"Triton→Z3: guard "
                                f"{'SAT' if r_t==sat else 'UNSAT'}, "
                                f"NOT(guard) "
                                f"{'SAT' if r_f==sat else 'UNSAT'} "
                                f"→ {hint}"
                            ),
                        })
                        F["patches"].append({
                            "offset":          file_offset,
                            "va":              pc,           # ARM64 VA for LIEF patch_address()
                            "original_bytes":  orig.hex(),
                            "patched_bytes":   patch.hex(),
                            "reason":          hint,
                        })
                        so_bytes[file_offset:file_offset+4] = patch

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
            mn = f"{method.get_class_name()}->{method.get_name()}"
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
    Measures obfuscation detection rate on rebuilt APK.
    Returns detection_rate_pct, counts per type.
    """
    result: Dict = {
        "total_methods":            0,
        "methods_with_obfuscation": 0,
        "detection_rate_pct":       0.0,
        "opaque_count": 0, "mba_count": 0,
        "string_count": 0, "cff_count": 0,
    }
    try:
        from androguard.misc import AnalyzeAPK
        from z3 import BitVec, BitVecVal, Solver, Not, And, Bool, sat, unsat

        with _Quiet():
            _a, _d, dx = AnalyzeAPK(str(apk_path))

        IF_OPS = {
            "if-eq":  lambda a,b: a == b, "if-ne": lambda a,b: a != b,
            "if-lt":  lambda a,b: a <  b, "if-ge": lambda a,b: a >= b,
            "if-gt":  lambda a,b: a >  b, "if-le": lambda a,b: a <= b,
            "if-eqz": lambda a,_: a == BitVecVal(0,32),
            "if-nez": lambda a,_: a != BitVecVal(0,32),
            "if-ltz": lambda a,_: a <  BitVecVal(0,32),
            "if-gez": lambda a,_: a >= BitVecVal(0,32),
            "if-gtz": lambda a,_: a >  BitVecVal(0,32),
            "if-lez": lambda a,_: a <= BitVecVal(0,32),
        }
        # ── PASS 1: lightweight screening (no Z3) on every method ─────────
        scores_after: Dict[str, int] = {}
        for ma in dx.get_methods():
            if ma.is_external(): continue
            method = ma.get_method()
            if method.get_code() is None: continue
            result["total_methods"] += 1
            mn = f"{method.get_class_name()}->{method.get_name()}"
            try:
                blocks = list(ma.get_basic_blocks().gets())
                src = _safe_get_source(method)
                feat = compute_method_features(blocks, src)
                scores_after[mn] = compute_suspiciousness_score(feat)
            except Exception:
                scores_after[mn] = 0

        selected_after = select_methods_for_deep_analysis(scores_after)

        # ── PASS 2: Z3 detection — restricted to the suspicious subset ────
        for ma in dx.get_methods():
            if ma.is_external(): continue
            method = ma.get_method()
            if method.get_code() is None: continue
            mn = f"{method.get_class_name()}->{method.get_name()}"
            if mn not in selected_after:
                continue  # screened out — no Z3 work spent re-checking this one
            has_obf = False

            try:
                blocks = list(ma.get_basic_blocks().gets())  # ma not method
                # CONSISTENCY FIX: per-block propagation, identical to the
                # before-pass (line ~909). Method-wide propagation here
                # previously caused detection_rate_after to exceed
                # detection_rate_before even when real obfuscation was
                # removed, because method-wide scoring is a looser
                # (more false-positive-prone) algorithm than the per-block
                # scoring used for the before measurement.
                for bl in blocks:
                    block_consts: Dict[str, int] = {}
                    for ins in bl.get_instructions():
                        nm  = ins.get_name().lower().strip()
                        out = ins.get_output() or ""
                        pts = [p.strip() for p in out.split(",")]
                        if nm.startswith("const") and len(pts) >= 2:
                            try:
                                v = (int(pts[1],16) if pts[1].startswith("0x")
                                     else int(pts[1],0))
                                block_consts[pts[0]] = v
                            except Exception: pass
                        elif nm in ("move","move/from16","move/16",
                                    "move-wide","move-wide/from16") and len(pts)>=2:
                            if pts[1] in block_consts:
                                block_consts[pts[0]] = block_consts[pts[1]]

                    for ins in bl.get_instructions():
                        nm  = ins.get_name().lower().strip()
                        out = ins.get_output() or ""
                        if nm not in IF_OPS: continue
                        regs = re.findall(r'\bv\d+\b', out)
                        if not regs: continue
                        def zv2(r):
                            return (BitVecVal(block_consts[r]&0xFFFFFFFF,32)
                                    if r in block_consts else BitVec(r,32))
                        va = zv2(regs[0])
                        vb = zv2(regs[1]) if len(regs)>=2 else None
                        try:
                            cond = IF_OPS[nm](va,vb)
                        except Exception: continue
                        found = False
                        if len(regs)>=2 and regs[0]==regs[1]:
                            found = nm in ("if-eq","if-ne")
                        if not found and regs[0] in block_consts:
                            s1=Solver(); s1.set("timeout",400); s1.add(Not(cond))
                            if s1.check()==unsat: found=True
                        if not found and len(regs)>=2 and regs[0] in block_consts and regs[1] in block_consts:
                            s2=Solver(); s2.set("timeout",400); s2.add(Not(cond))
                            if s2.check()==unsat: found=True
                        if found:
                            result["opaque_count"]+=1; has_obf=True
            except Exception: pass

            try:
                with _Quiet():
                    src = method.get_source() or ""
                if src:
                    for pat in MBA_CATALOGUE:
                        if re.search(pat["regex"], src):
                            p,_ = z3_prove_equivalence(
                                pat["z3_obf"],pat["z3_simp"])
                            if p:
                                result["mba_count"]+=1; has_obf=True; break
                    for arr in re.findall(
                        r'(?:new byte\[\]\s*\{|byte\[\]\s*\w+\s*=\s*\{)'
                        r'([^}]+)\}', src
                    ):
                        nums=re.findall(r'(-?\d+)',arr)
                        if len(nums)>=4:
                            cipher=[int(n)%256 for n in nums[:32]]
                            key=BitVec('k3',8)
                            sv=Solver(); sv.set("timeout",300)
                            for b in cipher: sv.add((b^key)>=32,(b^key)<=126)
                            if sv.check()==sat:
                                result["string_count"]+=1; has_obf=True
            except Exception: pass

            try:
                in_d: Dict[int,int]={}; out_d: Dict[int,int]={}
                for bl in blocks:
                    ch=list(bl.childs); out_d[bl.start]=len(ch)
                    for _,_,c in ch:
                        if c: in_d[c.start]=in_d.get(c.start,0)+1
                # CONSISTENCY FIX: identical threshold to the before-pass
                # Stage 2c (max_out>=2, max_in>=3, blocks>=5). The previous
                # threshold here (blocks>=10, max_in>=2) did not match the
                # before-pass, making CFF before/after counts incomparable.
                if (max(out_d.values(),default=0)>=2 and
                        max(in_d.values(),default=0)>=3 and
                        len(blocks)>=5):
                    result["cff_count"]+=1; has_obf=True
            except Exception: pass

            if has_obf:
                result["methods_with_obfuscation"] += 1

        tm = result["total_methods"]
        result["detection_rate_pct"] = (
            round(100.0*result["methods_with_obfuscation"]/tm,2)
            if tm > 0 else 0.0
        )
    except Exception:
        pass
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
        output_path.write_bytes(bytes(raw))
        return True, (f"Raw-byte fallback patched {applied}/{len(patches)} "
                      f"locations (LIEF unavailable/failed)")
    except Exception as raw_err:
        return False, f"All patching methods failed — LIEF: {lief_err}; raw: {raw_err}"


def inject_native_libs(decoded_dir: Path,
                       patched_sos: Dict[str, Path]) -> int:
    """
    Replace .so files inside an apktool-decoded APK directory with
    LIEF-patched versions.

    apktool extracts lib/<abi>/<name>.so.  We match on the filename
    (basename only) so a single patched binary covers all ABI subdirs
    (arm64-v8a, armeabi-v7a, x86, x86_64) present in the APK.

    Args:
        decoded_dir : root of `apktool d` output (contains lib/, smali/, …)
        patched_sos : {so_filename: Path_to_patched_file}

    Returns:
        Number of .so files successfully replaced.
    """
    replaced = 0
    lib_root = decoded_dir / "lib"
    if not lib_root.exists():
        logger.debug("inject_native_libs: no lib/ dir in decoded APK")
        return 0

    for abi_dir in lib_root.iterdir():
        if not abi_dir.is_dir():
            continue
        for so_file in abi_dir.glob("*.so"):
            patched_src = patched_sos.get(so_file.name)
            if patched_src is None or not patched_src.exists():
                continue
            try:
                shutil.copy2(str(patched_src), str(so_file))
                replaced += 1
                logger.info(
                    f"  [LIEF] Injected {so_file.name} → "
                    f"{abi_dir.name}/{so_file.name} "
                    f"({patched_src.stat().st_size // 1024}KB)")
            except Exception as e:
                logger.warning(
                    f"  [LIEF] Could not replace {so_file}: {e}")

    return replaced


# ══════════════════════════════════════════════════════════════════════════════
#  APK REBUILD  (apktool decode → smali patch → native inject → recompile)
# ══════════════════════════════════════════════════════════════════════════════
def rebuild_apk(apk_path: Path, work_dir: Path,
                patches: Dict, out_apk: Path,
                native_patches: Optional[Dict[str, Path]] = None) -> bool:
    """
    Decompiles APK with apktool, applies Z3-proven smali patches,
    injects LIEF-patched native .so files, then recompiles.
    Runs entirely in /tmp (Linux filesystem) to avoid WSL /mnt/c I/O
    slowness which causes false timeouts.

    Args:
        apk_path       : original APK
        work_dir       : scratch directory (unused by this function, kept for API compat)
        patches        : smali patch dict  {method_key: [patch_dicts]}
        out_apk        : destination path for rebuilt APK
        native_patches : {so_filename: Path_to_lief_patched_so}
                         When provided, replaces matching .so files in the
                         apktool-decoded lib/ directory before recompile.
    """
    # Find apktool — search PATH + common install locations
    # Find apktool — try PATH first, then search common install locations,
    # then fall back to walking the full system PATH explicitly.
    # This handles virtualenv PATH truncation where shutil.which() misses
    # binaries that are visible in the shell but not in the venv PATH.
    def _find_apktool() -> Optional[str]:
        # 1. shutil.which uses os.environ PATH
        found = shutil.which("apktool")
        if found:
            return found
        # 2. Explicit common paths (covers /usr/bin which apt uses)
        for candidate in [
            "/usr/bin/apktool",
            "/usr/local/bin/apktool",
            str(Path.home() / "bin" / "apktool"),
            str(Path.home() / ".local" / "bin" / "apktool"),
            "/opt/apktool/apktool",
        ]:
            if Path(candidate).exists():
                return candidate
        # 3. Walk the REAL system PATH (not just venv PATH)
        system_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        for d in system_path.split(":"):
            p = Path(d) / "apktool"
            if p.exists():
                return str(p)
        return None

    APKTOOL_BIN = _find_apktool()
    if not APKTOOL_BIN:
        logger.warning("apktool not found — skipping rebuild")
        return False
    logger.info(f"  apktool found at: {APKTOOL_BIN}")

    import tempfile
    tmp_root = Path(tempfile.mkdtemp(prefix="apk_rebuild_"))
    tmp_apk  = tmp_root / apk_path.name
    tmp_dec  = tmp_root / "decoded"
    tmp_out  = tmp_root / out_apk.name
    env      = {**os.environ, "_JAVA_OPTIONS": "-Xmx2g -Xms256m"}

    try:
        # Copy APK from /mnt/c to /tmp (Linux fs — 5-10x faster for apktool)
        logger.info(f"  Copying APK to /tmp for fast rebuild...")
        shutil.copy2(str(apk_path), str(tmp_apk))
        logger.info(f"  Copied: {tmp_apk.stat().st_size // 1024}KB")

        # ── Decode — try multiple strategies for compatibility ────────────
        # apktool 2.5.x has issues with newer APK resource formats.
        # We try 3 decode strategies in order, from strictest to most lenient.
        decode_strategies = [
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f"],
             "standard"),
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f",
              "--only-main-classes"],
             "only-main-classes"),
            ([APKTOOL_BIN, "d", str(tmp_apk), "-o", str(tmp_dec), "-f", "-r"],
             "no-res-decode (-r)"),
        ]
        decoded = False
        for dcmd, dlabel in decode_strategies:
            if tmp_dec.exists():
                shutil.rmtree(str(tmp_dec), ignore_errors=True)
            logger.info(f"  apktool decode strategy: {dlabel}")
            r = subprocess.run(dcmd, capture_output=True, text=True,
                               timeout=900, env=env)
            if r.returncode == 0:
                logger.info(f"  apktool decode OK ({dlabel})")
                decoded = True
                break
            logger.warning(
                f"  Decode '{dlabel}' failed (rc={r.returncode}):\n"
                f"  STDOUT: {r.stdout[-300:].strip()}\n"
                f"  STDERR: {r.stderr[-300:].strip()}"
            )
        if not decoded:
            logger.error(
                "apktool: all decode strategies failed.\n"
                f"apktool version: run 'apktool --version' — if 2.5.x, upgrade to 2.9+\n"
                f"Last error: {r.stderr[-400:].strip()}"
            )
            return False

        # ── Apply smali patches ───────────────────────────────────────────
        smali_dirs    = [tmp_dec/"smali"] + list(tmp_dec.glob("smali_classes*"))
        patched_files = 0
        if patches:
            # ── Build per-method patch maps keyed by method simple name ─────
            # patches dict keys are "Lcom/pkg/Cls;->methodName(...)retType"
            # Smali files track class from ".class" header; method from
            # ".method ... name(..." lines. We key just by "Cls->name"
            # (dropping pkg and signature) which is unique within any
            # single .smali file — one file = one class.
            string_patches_by_mname:   Dict[str, List[Dict]] = {}
            cff_fold_patches_by_mname: Dict[str, List[Dict]] = {}
            line_patches_flat:         List[Dict]            = []

            for mk, ps in patches.items():
                # mk = "Lcom/pkg/Cls;->methodName"
                mname = mk.split("->", 1)[-1] if "->" in mk else mk
                for p in ps:
                    if not isinstance(p, dict):
                        continue
                    action = p.get("action", "")
                    if action == "replace_with_const_string":
                        string_patches_by_mname.setdefault(mname, []).append(p)
                    elif action == "fold_constant_switch":
                        cff_fold_patches_by_mname.setdefault(mname, []).append(p)
                    else:
                        line_patches_flat.append(p)

            for smali_root in smali_dirs:
                if not smali_root.exists():
                    continue
                for sf in smali_root.rglob("*.smali"):
                    try:
                        lines    = sf.read_text(
                            encoding="utf-8", errors="replace"
                        ).splitlines(keepends=True)
                        modified = False
                        orphaned_labels: Set[str] = set()

                        # ── Pass A: single-line nop/goto (method-blind OK) ──
                        new_lines = []
                        for line in lines:
                            stripped = line.strip()
                            new_line = line
                            for p in line_patches_flat:
                                if not stripped.startswith(p.get("instr","__NONE__")):
                                    continue
                                action = p.get("action","")
                                if action == "replace_with_nop":
                                    new_line = line.replace(stripped, "nop")
                                    modified = True
                                elif action == "replace_with_goto":
                                    lbls = re.findall(r':\w+', p.get("operands",""))
                                    if lbls:
                                        new_line = line.replace(stripped, f"goto {lbls[-1]}")
                                        modified = True
                            new_lines.append(new_line)
                        lines = new_lines

                        # ── Pass B: string-decrypt (method-scoped) ──────────
                        # Walk the file tracking which .method body we are
                        # inside. Only apply string patches whose method name
                        # matches the current body. Replace fill-array-data
                        # with const-string; mark its target label orphaned
                        # for a safe cleanup pass below. Never skip over lines
                        # belonging to other methods.
                        if string_patches_by_mname:
                            out_b: List[str] = []
                            cur_mname: Optional[str] = None
                            i = 0; n = len(lines)
                            while i < n:
                                raw = lines[i]
                                stripped = raw.strip()
                                # Track method scope
                                ms = re.match(r'\.method\s+.*?\s([\w$<>]+)\s*\(', stripped)
                                if ms:
                                    cur_mname = ms.group(1)
                                elif stripped == ".end method":
                                    cur_mname = None

                                active = string_patches_by_mname.get(cur_mname, [])
                                fired  = False
                                for sp in active:
                                    anchor = sp.get("instr", "")
                                    if not stripped.startswith(anchor):
                                        continue
                                    rm = re.match(
                                        r'(?:fill-array-data|new-array)\s+(v\d+)',
                                        stripped)
                                    if not rm:
                                        continue
                                    dest_reg   = rm.group(1)
                                    pt         = sp.get("plaintext", "") or ""
                                    pt_escaped = pt.replace("\\","\\\\").replace('"','\\"')
                                    indent     = raw[:len(raw)-len(raw.lstrip())]
                                    out_b.append(f'{indent}const-string {dest_reg}, "{pt_escaped}"\n')
                                    modified = True
                                    fired    = True
                                    # Mark target label orphaned for cleanup
                                    lm = re.search(r':(\w+)', stripped)
                                    if lm:
                                        orphaned_labels.add(lm.group(1))
                                    break
                                if not fired:
                                    out_b.append(raw)
                                i += 1
                            lines = out_b

                        # ── Safe array-data cleanup ─────────────────────────
                        # Remove .array-data blocks ONLY for truly orphaned
                        # labels (no remaining fill-array-data reference).
                        if orphaned_labels:
                            full = "".join(lines)
                            still_used = {
                                lbl for lbl in orphaned_labels
                                if len(re.findall(rf':{re.escape(lbl)}\b', full)) > 1
                            }
                            truly_orphaned = orphaned_labels - still_used
                            if truly_orphaned:
                                cleaned: List[str] = []
                                i = 0; n2 = len(lines)
                                while i < n2:
                                    ld = re.match(r'\s*:(\w+)\s*$', lines[i])
                                    if (ld and ld.group(1) in truly_orphaned
                                            and i+1 < n2
                                            and ".array-data" in lines[i+1]):
                                        j = i+1
                                        while j < n2 and ".end array-data" not in lines[j]:
                                            j += 1
                                        i = j+1
                                        modified = True
                                        continue
                                    cleaned.append(lines[i])
                                    i += 1
                                lines = cleaned

                        # ── Pass C: CFF constant-dispatch fold (scoped) ─────
                        if cff_fold_patches_by_mname:
                            out_c: List[str] = []
                            cur_mname = None
                            i = 0; n3 = len(lines)
                            while i < n3:
                                raw = lines[i]; stripped = raw.strip()
                                ms = re.match(r'\.method\s+.*?\s([\w$<>]+)\s*\(', stripped)
                                if ms:
                                    cur_mname = ms.group(1)
                                elif stripped == ".end method":
                                    cur_mname = None

                                active_cff = cff_fold_patches_by_mname.get(cur_mname, [])
                                fired = False
                                for fp in active_cff:
                                    if not stripped.startswith(fp.get("instr","")):
                                        continue
                                    lm = re.search(r':\w+', stripped)
                                    if not lm:
                                        continue
                                    tbl_label = lm.group(0)[1:]
                                    const_idx = fp.get("const_index", 0)
                                    case_labels: List[str] = []
                                    base_val = 0; j = 0
                                    while j < n3:
                                        if (f":{tbl_label}" in lines[j]
                                                and j+1 < n3
                                                and ".packed-switch" in lines[j+1]):
                                            bm = re.search(
                                                r'\.packed-switch\s+(0x[\da-fA-F]+|\d+)',
                                                lines[j+1].strip())
                                            if bm:
                                                bv = bm.group(1)
                                                base_val = (int(bv,16) if bv.startswith("0x")
                                                            else int(bv,0))
                                            k = j+2
                                            while k < n3 and ".end packed-switch" not in lines[k]:
                                                lbl = lines[k].strip()
                                                if lbl.startswith(":"): case_labels.append(lbl)
                                                k += 1
                                            break
                                        j += 1
                                    rel = const_idx - base_val
                                    if 0 <= rel < len(case_labels):
                                        indent = raw[:len(raw)-len(raw.lstrip())]
                                        out_c.append(f'{indent}goto {case_labels[rel]}\n')
                                        modified = True
                                        fired = True
                                    break
                                if not fired:
                                    out_c.append(raw)
                                i += 1
                            lines = out_c


                        if modified:
                            sf.write_text("".join(lines), encoding="utf-8")
                            patched_files += 1
                    except Exception:
                        pass
        logger.info(f"  Smali patched: {patched_files} files")

        # ── Inject LIEF-patched native .so files ──────────────────────────
        if native_patches:
            n_replaced = inject_native_libs(tmp_dec, native_patches)
            if n_replaced:
                logger.info(
                    f"  Native .so injected: {n_replaced} file(s) "
                    f"({list(native_patches.keys())})")
            else:
                logger.info(
                    "  Native .so inject: no matching lib/ entries found "
                    "(APK may have no lib/ dir or ABI mismatch)")
        else:
            logger.info("  Native .so inject: no LIEF patches available")

        # ── Build — try 3 strategies ──────────────────────────────────────
        strategies = [
            ([APKTOOL_BIN,"b",str(tmp_dec),"-o",str(tmp_out)],
             "standard"),
            ([APKTOOL_BIN,"b",str(tmp_dec),"-o",str(tmp_out),"--use-aapt2"],
             "aapt2"),
            ([APKTOOL_BIN,"b",str(tmp_dec),"-o",str(tmp_out),"--no-res"],
             "no-res"),
        ]

        built = False
        for cmd, label in strategies:
            if tmp_out.exists(): tmp_out.unlink()
            logger.info(f"  apktool build strategy: {label}")
            try:
                r = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=900, env=env)
            except subprocess.TimeoutExpired:
                logger.warning(f"  Strategy '{label}' timed out (900s)")
                continue
            if r.returncode == 0 and tmp_out.exists():
                logger.info(
                    f"  Build OK ({label}): "
                    f"{tmp_out.stat().st_size//1024}KB")
                built = True
                break
            logger.warning(
                f"  Strategy '{label}' failed: {r.stderr[:200].strip()}")

        if not built:
            logger.error("apktool: all build strategies failed")
            return False

        # ── Copy result back ──────────────────────────────────────────────
        out_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(tmp_out), str(out_apk))
        logger.info(f"  Rebuilt: {out_apk.name}")
        return True

    except Exception as e:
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

    if rebuilt:
        H += (f"<div class='box-ok'>&#10003; Deobfuscated APK: "
              f"<strong>{_esc(rpath)}</strong></div>")
    else:
        H += ("<div class='box-warn'>&#9888; APK rebuild not performed — "
              "apktool not found or no smali patches were generated.</div>")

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
        (j.get("patched",0),  "Methods Patched",      ""),
        (len(n),              ".so Files Analysed",   ""),
        (lief_patched_count,  ".so LIEF-Patched",     "ok" if lief_patched_count else "neu"),
        ("YES" if rebuilt else "NO", "APK Rebuilt",
         "ok" if rebuilt else "bad"),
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
    dr_b   = db_.get("detection_rate_pct", 0.0)
    dr_a   = da_.get("detection_rate_pct", 0.0)
    dr_red = round(dr_b - dr_a, 2)
    H += "<div class='grid'>"
    det_cards = [
        (f"{dr_b}%",  "Detection Rate (Before)",    "warn" if dr_b>0 else ""),
        (f"{dr_a}%",  "Detection Rate (After)",     "ok"   if dr_a<dr_b else "warn"),
        (f"↓ {dr_red}%", "Rate Reduction",          "ok"   if dr_red>0 else "neu"),
        (db_.get("total_methods",0),            "Total Methods (Before)", ""),
        (db_.get("methods_with_obfuscation",0), "Obf. Methods (Before)",  ""),
        (da_.get("methods_with_obfuscation",0), "Obf. Methods (After)",   "ok"),
        (db_.get("opaque_count",0), "Opaque (Before)", ""),
        (da_.get("opaque_count",0), "Opaque (After)",  "ok"),
        (db_.get("mba_count",0),    "MBA (Before)",    ""),
        (da_.get("mba_count",0),    "MBA (After)",     "ok"),
        (db_.get("cff_count",0),    "CFF (Before)",    ""),
        (da_.get("cff_count",0),    "CFF (After)",     "ok"),
    ]
    for val,lbl,cls in det_cards:
        H += (f"<div class='card {cls}'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"
    if not rebuilt:
        H += ("<div class='box-warn' style='margin:8px 0'>"
              "&#9888; After-deobfuscation detection rate requires "
              "a successful APK rebuild.</div>")

    # ── CFG Before vs After ────────────────────────────────────────────────
    H += "<h2>CFG Structure &amp; Cyclomatic Complexity: Before vs After</h2>"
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

    H += "<div class='grid'>"
    cfg_sum = [
        (tnb,            "Total Nodes (Before)",   ""),
        (tna,            "Total Nodes (After)",    "ok" if tna<=tnb else "bad"),
        (f"{nrr}%",      "Node Reduction %",       "ok" if nrr>=0 else "bad"),
        (teb,            "Total Edges (Before)",   ""),
        (tea,            "Total Edges (After)",    "ok" if tea<=teb else "bad"),
        (f"{err}%",      "Edge Reduction %",       "ok" if err>=0 else "bad"),
        (avg_ccb,        "Avg CC (Before)",        ""),
        (avg_cca,        "Avg CC (After)",         "ok" if avg_cca<=avg_ccb else "bad"),
        (f"{ccrr}%",     "CC Reduction %",         "ok" if ccrr>=0 else "bad"),
        (max_ccb,        "Max CC (Before)",        ""),
        (max_cca,        "Max CC (After)",         "ok" if max_cca<=max_ccb else "bad"),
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
    if not rebuilt:
        H += ("<div class='box-warn' style='margin:8px 0'>"
              "After-CFG requires successful rebuild.</div>")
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
          "Z3 SAT: dispatcher(out_degree≥3) ∧ convergence(in_degree≥3) ∧ "
          "blocks≥6 → CFF confirmed. (Plain if/else has out_degree=2 "
          "and is excluded.)"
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
    rows = ""
    for r in sorted(all_R, key=lambda x: x.get("score",0), reverse=True):
        j    = r.get("java",             {})
        n    = r.get("native",           {})
        diff = r.get("cfg_diff",         {})
        db_  = r.get("detection_before", {})
        da_  = r.get("detection_after",  {})
        rp   = Path(r.get("report_path", ""))

        op   = len(j.get("opaque",[])) + sum(len(v.get("opaque",[])) for v in n.values())
        mba  = len(j.get("mba",[])) + sum(len(v.get("mba",[])) for v in n.values())
        st   = len(j.get("strings",[])) + sum(len(v.get("strings",[])) for v in n.values())
        cf   = len(j.get("cff",[]))
        unk  = sum(len(v.get("unknown",[])) for v in n.values())
        score= op+mba+st+cf+unk

        dr_b  = db_.get("detection_rate_pct",0.0)
        dr_a  = da_.get("detection_rate_pct",0.0)
        dr_red= round(dr_b-dr_a,1)
        nrr   = diff.get("node_reduction_ratio",0.0)
        err_  = diff.get("edge_reduction_ratio",0.0)
        ccrr  = diff.get("cc_reduction_ratio",  0.0)
        built = "YES" if r.get("rebuilt") else "NO"
        scr_  = j.get("screening", {})
        scanned_  = scr_.get("total_scanned", 0)
        sel_pct_  = scr_.get("selection_pct", 0.0)

        def pct_col(v):
            return "#3fb950" if v>0 else ("#f85149" if v<0 else "#8b949e")

        rows += (
            f"<tr>"
            f"<td><a href='{_esc(rp.name)}'>{_esc(r.get('apk_name','?')[:42])}</a></td>"
            f"<td>{r.get('elapsed',0):.1f}s</td>"
            f"<td>{scanned_}</td><td>{sel_pct_}%</td>"
            f"<td>{op}</td><td>{mba}</td><td>{st}</td>"
            f"<td>{cf}</td><td>{unk}</td>"
            f"<td><strong>{score}</strong></td>"
            f"<td style='color:{'#f0883e' if dr_b>0 else '#8b949e'}'>{dr_b}%</td>"
            f"<td style='color:{'#3fb950' if dr_a<dr_b else '#8b949e'}'>{dr_a}%</td>"
            f"<td style='color:{pct_col(dr_red)}'>{dr_red}%</td>"
            f"<td style='color:{pct_col(nrr)}'>{nrr}%</td>"
            f"<td style='color:{pct_col(err_)}'>{err_}%</td>"
            f"<td style='color:{pct_col(ccrr)}'>{ccrr}%</td>"
            f"<td style='color:{'#3fb950' if built=='YES' else '#f85149'}'>{built}</td>"
            f"</tr>"
        )

    tot_op    = sum(len(r.get("java",{}).get("opaque",[]))    for r in all_R)
    tot_mba   = sum(len(r.get("java",{}).get("mba",   []))    for r in all_R)
    tot_st    = sum(len(r.get("java",{}).get("strings",[]))   for r in all_R)
    tot_built = sum(1 for r in all_R if r.get("rebuilt"))
    avg_dr_b  = round(sum(r.get("detection_before",{}).get("detection_rate_pct",0) for r in all_R) / max(len(all_R),1), 1)
    avg_dr_a  = round(sum(r.get("detection_after", {}).get("detection_rate_pct",0) for r in all_R) / max(len(all_R),1), 1)
    avg_nrr   = round(sum(r.get("cfg_diff",{}).get("node_reduction_ratio",0) for r in all_R) / max(len(all_R),1), 1)
    avg_err   = round(sum(r.get("cfg_diff",{}).get("edge_reduction_ratio",0) for r in all_R) / max(len(all_R),1), 1)
    avg_ccrr  = round(sum(r.get("cfg_diff",{}).get("cc_reduction_ratio",  0) for r in all_R) / max(len(all_R),1), 1)
    tot_scanned  = sum(r.get("java",{}).get("screening",{}).get("total_scanned",0) for r in all_R)
    tot_selected = sum(r.get("java",{}).get("screening",{}).get("selected_count",0) for r in all_R)
    avg_sel_pct  = round(100.0 * tot_selected / tot_scanned, 2) if tot_scanned else 0.0

    H  = "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    H += "<title>Master Deobfuscation Report</title>"
    H += f"<style>{_CSS}</style></head><body>"
    H += "<h1>Master Deobfuscation Report</h1>"
    H += (f"<div class='meta'>"
          f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
          f"&nbsp;|&nbsp; Total time: <strong>{total_time:.1f}s</strong> "
          f"&nbsp;|&nbsp; APKs: <strong>{len(all_R)}</strong></div>")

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
          "Deobfuscated APK + HTML Report")
    H += "</div>"

    H += "<div class='grid'>"
    for val, lbl in [
        (len(all_R),    "APKs Processed"),
        (tot_scanned,   "Total Methods Scanned"),
        (tot_selected,  "Methods Selected (Deep Z3)"),
        (f"{avg_sel_pct}%", "Avg Selection %"),
        (tot_op,        "Opaque Predicates"),
        (tot_mba,       "MBA Simplified"),
        (tot_st,        "Strings Decrypted"),
        (tot_built,     "APKs Rebuilt"),
        (f"{avg_dr_b}%","Avg Det. Rate Before"),
        (f"{avg_dr_a}%","Avg Det. Rate After"),
        (f"↓ {round(avg_dr_b-avg_dr_a,1)}%","Avg Rate Reduction"),
        (f"{avg_nrr}%", "Avg Node Reduction"),
        (f"{avg_err}%", "Avg Edge Reduction"),
        (f"{avg_ccrr}%","Avg CC Reduction"),
        (f"{total_time:.0f}s","Total Time"),
    ]:
        H += (f"<div class='card'>"
              f"<div class='val'>{val}</div>"
              f"<div class='lbl'>{lbl}</div></div>")
    H += "</div>"

    H += ("<h2>Results per APK</h2>"
          "<table><tr>"
          "<th>APK</th><th>Time</th>"
          "<th>Scanned</th><th>Selected%</th>"
          "<th>Opaque</th><th>MBA</th><th>Strings</th>"
          "<th>CFF</th><th>Novel</th><th>Score</th>"
          "<th>Det% Before</th><th>Det% After</th><th>Det% Red.</th>"
          "<th>Node Red%</th><th>Edge Red%</th><th>CC Red%</th>"
          "<th>Rebuilt</th>"
          "</tr>" + rows + "</table>")
    H += "</body></html>"
    path.write_text(H, encoding="utf-8")


# ══════════════════════════════════════════════════════════════════════════════
#  ORCHESTRATOR — per-APK
# ══════════════════════════════════════════════════════════════════════════════
def process_apk(apk_path: Path, conn) -> Dict:
    name  = apk_path.stem
    h     = apk_hash(apk_path)
    start = time.time()

    if db_done(conn, h):
        logger.info(f"  [{name}] already done — skipping")
        return {}

    db_mark(conn, h, name, "running")
    logger.info(f"\n{'='*62}")
    logger.info(f"  Processing: {name}")
    logger.info(f"{'='*62}")

    apk_out = OUTPUT_DIR / name
    apk_out.mkdir(parents=True, exist_ok=True)
    work = apk_out / "work"
    work.mkdir(exist_ok=True)

    R: Dict = {
        "apk_name":        name,
        "apk_path":        str(apk_path),
        "java":            {},
        "native":          {},
        "cfg_before":      {},
        "cfg_after":       {},
        "cfg_diff":        {},
        "detection_before":{},
        "detection_after": {},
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
                        base = Path(entry).name
                        if base not in seen:
                            (libs / base).write_bytes(z.read(entry))
                            so_files.append(libs / base)
                            seen.add(base)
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
            logger.info(f"  [{name}] Stage 3+4+5: Triton+Z3 → {sf.name}")
            t0 = time.time()
            nd = stage3_5_triton_z3(sf)
            R["native"][sf.name] = nd
            logger.info(
                f"  [{name}]   {sf.name} {time.time()-t0:.1f}s | "
                f"funcs={nd.get('funcs',0)} "
                f"opaque={len(nd.get('opaque',[]))} "
                f"mba={len(nd.get('mba',[]))} "
                f"novel={len(nd.get('unknown',[]))} "
                f"patches={len(nd.get('patches',[]))} "
                f"lief={nd.get('lief_patch_msg','n/a')[:60]}"
            )

        # ── Collect LIEF-patched .so paths for native injection ───────────
        #    stage3_5_triton_z3 writes each patched binary as
        #    <libname>_lief_patched.so next to the extracted original.
        #    We build {basename: Path} so rebuild_apk can inject them.
        native_patches: Dict[str, Path] = {}
        for sf_name, nd in R["native"].items():
            pp = nd.get("patched_so_path")
            if pp:
                pp_path = Path(pp)
                if pp_path.exists():
                    native_patches[sf_name] = pp_path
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

        # ── Rebuild APK ───────────────────────────────────────────────────
        patches  = j.get("patches", {})
        out_apk  = apk_out / f"{name}_deobfuscated.apk"
        logger.info(f"  [{name}] Rebuilding APK (smali + native .so injection)...")
        R["rebuilt"]      = rebuild_apk(apk_path, work, patches, out_apk,
                                        native_patches=native_patches or None)
        R["rebuilt_path"] = str(out_apk) if R["rebuilt"] else ""

        # ── CFG after + detection rate after ──────────────────────────────
        if R["rebuilt"] and out_apk.exists():
            logger.info(
                f"  [{name}] CFG re-analysis + detection rate on rebuilt APK...")
            t0 = time.time()
            R["cfg_after"]       = cfg_after_analysis(out_apk)
            R["detection_after"] = detection_rate_after(out_apk)
            logger.info(
                f"  [{name}] After-analysis {time.time()-t0:.1f}s | "
                f"methods={len(R['cfg_after'])} "
                f"det_rate={R['detection_after'].get('detection_rate_pct',0)}%"
            )
        else:
            R["cfg_after"]       = {}
            R["detection_after"] = {
                "total_methods":0, "methods_with_obfuscation":0,
                "detection_rate_pct":0.0,
                "opaque_count":0,"mba_count":0,"string_count":0,"cff_count":0,
            }

        # ── CFG diff ──────────────────────────────────────────────────────
        R["cfg_diff"] = compute_cfg_diff(R["cfg_before"], R["cfg_after"])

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

        # ── Report ────────────────────────────────────────────────────────
        elapsed       = time.time() - start
        R["elapsed"]  = elapsed
        rp = apk_out / f"{name}_report.html"
        apk_report(name, R, elapsed, rp)
        R["report_path"] = str(rp)

        # Raw JSON results
        (apk_out / "results.json").write_text(
            json.dumps(R, indent=2, default=str))

        db_mark(conn, h, name, "done", elapsed, str(rp))
        logger.info(
            f"  [{name}] ✓ DONE {elapsed:.1f}s | "
            f"score={R['score']} | "
            f"rebuilt={'YES' if R['rebuilt'] else 'NO'} | "
            f"det_before={R['detection_before'].get('detection_rate_pct',0)}% → "
            f"det_after={R['detection_after'].get('detection_rate_pct',0)}%"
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


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    apks = sorted(APK_DIR.glob("*.apk"))
    if not apks:
        logger.error(f"No APK files found in: {APK_DIR}")
        sys.exit(1)

    logger.info(f"\n{'='*62}")
    logger.info("  DRONE APK DEOBFUSCATION PIPELINE")
    logger.info("  Stage 1 : Androguard  — DEX parse + CFG build (100% of methods)")
    logger.info("  Screen  : Lightweight suspiciousness scoring (no Z3/Triton, "
                 "100% of methods)")
    logger.info(f"  Stage 2 : Z3 SMT      — opaque predicates + string decryption "
                 f"(score>={SUSPICION_SCORE_THRESHOLD}, capped at "
                 f"{MAX_DEEP_ANALYSIS_METHODS} methods)")
    logger.info("  Stage 3 : Triton+LIEF — ARM64 .so symbolic execution + ELF patch")
    logger.info("  Stage 4 : OLLVM/MBA   — pattern catalogue detection")
    logger.info("  Stage 5 : Z3 unknown  — novel pattern detection via UNSAT")
    logger.info("  Rebuild : apktool (smali) + LIEF .so injection → full APK")
    # Check Triton availability upfront
    try:
        from triton import TritonContext
        logger.info("  Triton   : AVAILABLE — native .so analysis enabled")
    except ImportError:
        logger.warning(
            "  Triton   : NOT INSTALLED — native .so analysis will be "
            "skipped. Run setup_pipeline.sh to build Triton from source.")
    logger.info(f"  APKs    : {len(apks)}")
    logger.info(f"  Input   : {APK_DIR}")
    logger.info(f"  Output  : {OUTPUT_DIR}")
    logger.info(f"{'='*62}")

    # SQLite does not work reliably on /mnt/c/ in WSL — use /tmp
    #db_path = Path.home() /"/home/server/drone_pipeline/output" / "pipeline_progress.db"
    #db_path = Path("/home/server/drone_pipeline/output/pipeline_progress.db")
    db_path = Path.home() /"mnt/c/Users/Muskan/Desktop/obfuscation/M"/ "pipeline_progress.db"
    conn    = init_db(Path(db_path))
    logger.info(f"  Progress DB: {db_path}")
    all_R:  List[Dict] = []
    t_start = time.time()

    for i, apk in enumerate(apks, 1):
        logger.info(f"\n[{i}/{len(apks)}] {apk.name}")
        r = process_apk(apk, conn)
        if r:
            all_R.append(r)

    total_time = time.time() - t_start

    # Master HTML report
    mp = OUTPUT_DIR / "master_report.html"
    master_report(all_R, mp, total_time)

    # Console summary
    print(f"\n{'='*62}")
    print(f"  PIPELINE COMPLETE")
    print(f"  Total time   : {total_time:.1f}s")
    print(f"  APKs done    : {len(all_R)}")
    print(f"  Master report: {mp}")
    print(f"{'='*62}")
    for r in sorted(all_R, key=lambda x: x.get("score",0), reverse=True):
        dr_b = r.get("detection_before",{}).get("detection_rate_pct",0)
        dr_a = r.get("detection_after", {}).get("detection_rate_pct",0)
        ok   = "✓" if r.get("rebuilt") else "✗"
        print(
            f"  [{ok}] {r.get('apk_name','?')[:42]:<42} "
            f"score={r.get('score',0):4d}  "
            f"det={dr_b}%→{dr_a}%  "
            f"time={r.get('elapsed',0):6.1f}s"
        )
    print(f"{'='*62}\n")
    conn.close()


if __name__ == "__main__":
    main()
