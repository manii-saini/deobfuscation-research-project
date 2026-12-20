import importlib.util
import json
import logging
import os
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
logging.disable(logging.CRITICAL)

APK = Path(r"C:\Users\manish saini\Desktop\APK\MBA_Test_Drone.apk")
PIPE = Path(r"C:\Users\manish saini\Desktop\APK\run_pipeline_FINAL_v2.py")
WORK = Path(r"C:\Users\manish saini\Desktop\APK\.tmp\pipeline_scores")
WORK.mkdir(parents=True, exist_ok=True)
os.chdir(WORK)

spec = importlib.util.spec_from_file_location("drone_pipeline_v2", PIPE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

from androguard.misc import AnalyzeAPK

a, ds, dx = AnalyzeAPK(str(APK))
rows = []
for ma in dx.get_methods():
    if ma.is_external():
        continue
    m = ma.get_method()
    if m.get_code() is None:
        continue
    mn = f"{m.get_class_name()}->{m.get_name()}"
    blocks = list(ma.get_basic_blocks().gets())
    src = mod._safe_get_source(m)
    feat = mod.compute_method_features(blocks, src)
    score = mod.compute_suspiciousness_score(feat)
    rows.append({"method": mn, "score": score, **feat})
rows.sort(key=lambda r: (-r["score"], r["method"]))
selected = {r["method"] for r in rows if r["score"] >= mod.SUSPICION_SCORE_THRESHOLD}
for r in rows:
    r["selected"] = r["method"] in selected
out = {"threshold": mod.SUSPICION_SCORE_THRESHOLD, "rows": rows,
       "selected": sorted(selected)}
Path(r"C:\Users\manish saini\Desktop\APK\.tmp\screening_scores.json").write_text(
    json.dumps(out, indent=2), encoding="utf-8")
print(json.dumps(out, indent=2))
