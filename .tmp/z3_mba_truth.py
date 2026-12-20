import json
from pathlib import Path

from z3 import BitVec, BitVecVal, Bool, ForAll, Solver, unsat, sat

OUT = Path(r"C:\Users\manish saini\Desktop\APK\.tmp\z3_truth.json")
B = 32
x = BitVec("x", B)
y = BitVec("y", B)
flag = Bool("flag")
zero = BitVecVal(0, B)
ones = BitVecVal(-1, B)
two = BitVecVal(2, B)

# DEX-derived values: deriveZero(long) -> (int)(0 & p) == 0;
# deriveOnes(long) -> ~deriveZero(p) == -1.
z = zero
m = ones

basic_obf = (x ^ y) + ((x & y) * two)
basic_orig = x + y

v2 = (x ^ z) | z
v3 = (y | z) ^ z
composed_obf = ~(~(((((((((((v2 & v3) & m) << BitVecVal(1, B)) + (v2 ^ v3)) ^ z) | z) & m) << z) >> z) >> z) - z))
composed_orig = x + y

lit_v0 = (x ^ BitVecVal(0, B)) | BitVecVal(0, B)
lit_v1 = (y | BitVecVal(0, B)) ^ BitVecVal(0, B)
literal_obf = ~(~(((((lit_v0 ^ lit_v1) + (((lit_v0 & lit_v1) & m) * two)) ^ BitVecVal(0, B)) | BitVecVal(0, B)) & m)) + BitVecVal(0, B)
literal_orig = x + y

# DEX: if flag == false -> (x|y)+(x&y); if flag == true -> (x^y)+2*(x&y)
branch_expr = (x ^ y) + ((x & y) * two)
branch_other = (x | y) + (x & y)

checks = {
    "mbaAddBasic": (basic_obf, basic_orig),
    "mbaComposed": (composed_obf, composed_orig),
    "mbaAddLiteralNeutral": (literal_obf, literal_orig),
    "mbaAddBranchGuarded_else_or_and": (branch_other, x + y),
    "mbaAddBranchGuarded_if_xor_and": (branch_expr, x + y),
}

# Prove each exact obfuscated expression universally equals x+y.
results = {}
for name, (obf, orig) in checks.items():
    s = Solver()
    s.set("timeout", 10000)
    s.add(ForAll([x, y], obf != orig))
    r = s.check()
    results[name] = {
        "z3_result": str(r),
        "proved_universally_equivalent": r == unsat,
        "obfuscated": str(obf),
        "original": str(orig),
        "bits": B,
    }

# Prove the whole branch-guarded method for either branch/flag.
from z3 import If
s = Solver()
s.set("timeout", 10000)
whole_expr = If(flag, branch_expr, branch_other)
s.add(ForAll([x, y, flag], whole_expr != (x + y)))
r = s.check()
results["mbaAddBranchGuarded_whole"] = {
    "z3_result": str(r),
    "proved_universally_equivalent": r == unsat,
    "obfuscated": str(whole_expr),
    "original": str(x + y),
    "bits": B,
}

# Compositional wrapper: guardedAdd(flag=false)->mbaAddBasic, true->mbaComposed.
s = Solver()
s.set("timeout", 10000)
wrapper = If(flag, composed_obf, basic_obf)
s.add(ForAll([x, y, flag], wrapper != (x + y)))
r = s.check()
results["guardedAdd_wrapper"] = {
    "z3_result": str(r),
    "proved_universally_equivalent": r == unsat,
    "obfuscated": str(wrapper),
    "original": str(x + y),
    "bits": B,
    "note": "dispatcher is not itself an MBA expression; proof is compositional",
}

OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
print(json.dumps(results, indent=2))
