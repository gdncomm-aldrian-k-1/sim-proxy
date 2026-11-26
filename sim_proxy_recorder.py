"""mitmdump entry: SessionLog, the writer of the per-simulator log file. Load it LAST so it logs the final response (see sim_proxy_front.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sim_proxy.addons import recorder_addons  # noqa: E402

addons = recorder_addons()
