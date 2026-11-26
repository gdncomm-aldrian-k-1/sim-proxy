"""mitmdump entry: Identity + Mock. Load it FIRST; load sim_proxy_recorder.py LAST.

    mitmdump -s sim_proxy_front.py -s sim_proxy_recorder.py --set sim_proxy_data_root=./data
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sim_proxy.addons import front_addons  # noqa: E402

addons = front_addons()
