import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("tools", "services/campus-ops", "services/nac-agent"):
    sys.path.insert(0, str(ROOT / p))
