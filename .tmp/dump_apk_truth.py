import hashlib
import json
import logging
import os
import warnings
import zipfile
from pathlib import Path

warnings.filterwarnings("ignore")
logging.disable(logging.CRITICAL)

APK = Path(r"C:\Users\manish saini\Desktop\APK\MBA_Test_Drone.apk")
OUT = Path(r"C:\Users\manish saini\Desktop\APK\.tmp\apk_truth.json")
OUT.parent.mkdir(parents=True, exist_ok=True)

from androguard.misc import AnalyzeAPK

sha = hashlib.sha256(APK.read_bytes()).hexdigest()
with zipfile.ZipFile(APK) as z:
    dex_entries = [(i.filename, i.file_size, hashlib.sha256(z.read(i.filename)).hexdigest())
                   for i in z.infolist() if i.filename.endswith(".dex")]

a, ds, dx = AnalyzeAPK(str(APK))
methods = []
for ma in dx.get_methods():
    if ma.is_external():
        continue
    m = ma.get_method()
    if m.get_code() is None:
        continue
    cls = m.get_class_name()
    name = m.get_name()
    desc = m.get_descriptor()
    mn = f"{cls}->{name}"
    blocks = list(ma.get_basic_blocks().gets())
    instrs = []
    for bl in blocks:
        for ins in bl.get_instructions():
            instrs.append({
                "name": ins.get_name(),
                "output": ins.get_output(),
                "idx": getattr(ins, "idx", None),
            })
    try:
        src = m.get_source() or ""
    except Exception as e:
        src = f"<source error: {e!r}>"
    methods.append({
        "method": mn,
        "descriptor": desc,
        "access": str(m.get_access_flags_string()),
        "blocks": len(blocks),
        "instruction_count": len(instrs),
        "instructions": instrs,
        "source": src,
    })

data = {
    "apk": str(APK),
    "apk_size": APK.stat().st_size,
    "apk_sha256": sha,
    "dex_entries": dex_entries,
    "method_count_with_code": len(methods),
    "methods": methods,
}
OUT.write_text(json.dumps(data, indent=2), encoding="utf-8")
print(json.dumps({
    "apk_sha256": sha,
    "apk_size": APK.stat().st_size,
    "dex_entries": dex_entries,
    "method_count_with_code": len(methods),
    "methods": [
        {"method": m["method"], "descriptor": m["descriptor"],
         "blocks": m["blocks"], "instruction_count": m["instruction_count"]}
        for m in methods
    ],
    "out": str(OUT),
}, indent=2))
