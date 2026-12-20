import importlib.util
import json
import os
from pathlib import Path

APK = Path(r"C:\Users\manish saini\Desktop\APK\MBA_Test_Drone.apk")
PIPE = Path(r"C:\Users\manish saini\Desktop\APK\run_pipeline_FINAL_v2.py")
WORK = Path(r"C:\Users\manish saini\Desktop\APK\.tmp\pipeline_v2_run")
WORK.mkdir(parents=True, exist_ok=True)
os.chdir(WORK)

spec = importlib.util.spec_from_file_location("drone_pipeline_v2", PIPE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

F = mod.stage1_2_androguard_z3(APK, WORK)

opaque = F.get("opaque", [])
mba = F.get("mba", [])
strings = F.get("strings", [])
cff = F.get("cff", [])
native = {}
op = len(opaque) + sum(len(v.get("opaque", [])) for v in native.values())
mb = len(mba) + sum(len(v.get("mba", [])) for v in native.values())
st = len(strings) + sum(len(v.get("strings", [])) for v in native.values())
cf = len(cff)
unk = sum(len(v.get("unknown", [])) for v in native.values())
score = op + mb + st + cf + unk

summary = {
    "apk": str(APK),
    "apk_sha256_not_computed_by_pipeline": True,
    "pipeline_file": str(PIPE),
    "screening": F.get("screening"),
    "total_methods": F.get("total_methods"),
    "methods_with_obfuscation": F.get("methods_with_obfuscation"),
    "detection_rate_pct": F.get("detection_rate_pct"),
    "obf_methods": F.get("obf_methods"),
    "patched_methods": F.get("patched"),
    "patches": F.get("patches"),
    "opaque": opaque,
    "mba": mba,
    "strings": strings,
    "cff": cff,
    "errors": F.get("errors"),
    "diagnostics": F.get("_diag"),
    "score_breakdown": {
        "opaque": op,
        "mba": mb,
        "strings": st,
        "cff": cf,
        "novel_native": unk,
        "total_pipeline_score": score,
    },
}
out = WORK / "pipeline_v2_summary.json"
out.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
print(json.dumps(summary, indent=2, default=str))
