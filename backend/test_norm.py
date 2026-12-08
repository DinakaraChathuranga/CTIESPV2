import numpy as np
from services.matching.semantic_matcher import embed_one

cve = "Cisco NX-OS Software"
cv = np.array(embed_one(cve))

tests = [
    "Cisco N5K-C5548UP - NX-OS version 7.0(2)N1(1)",   # raw asset (as stored)
    "Cisco Nexus NX-OS",                                # cleaned
    "Cisco NX-OS",                                      # cleaned minimal
    "Cisco Nexus 5548 NX-OS",                           # cleaned w/ model family
]
for t in tests:
    tv = np.array(embed_one(t))
    sim = float(np.dot(cv, tv) / (np.linalg.norm(cv) * np.linalg.norm(tv)))
    print(f"  {sim:.3f}  {t!r}")
