import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "pipeline_v3",
    str(Path(__file__).resolve().parents[1] / "run_pipeline_FINAL_v3_research.py"),
)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

from androguard.misc import AnalyzeAPK

apk = Path(__file__).resolve().parents[1] / "MBA_Test_Drone.apk"
with p._Quiet():
    _a, _d, dx = AnalyzeAPK(str(apk))

rows = []
for ma in dx.get_methods():
    if ma.is_external():
        continue
    method = ma.get_method()
    if method.get_code() is None:
        continue
    mn = p.method_key(method)
    try:
        blocks = list(ma.get_basic_blocks().gets())
    except Exception:
        continue
    src = p._safe_get_source(method)
    feat = p.compute_method_features(blocks, src)
    score = p.compute_suspiciousness_score(feat)
    rows.append((score, mn, len(blocks), len(src), feat))
selected = p.select_methods_for_deep_analysis({mn: s for s, mn, _, _, _ in rows})
for score, mn, nb, sl, feat in sorted(rows, reverse=True):
    if "mba" in mn.lower() or score >= 4:
        print(f"{score:3d} sel={mn in selected} blocks={nb:3d} src={sl:5d} {mn}")
        print("    ", {k: v for k, v in feat.items() if v})
print("threshold", p.SUSPICION_SCORE_THRESHOLD)
