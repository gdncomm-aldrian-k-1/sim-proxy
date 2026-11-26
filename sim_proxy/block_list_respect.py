"""Consult mitmproxy's own `block_list` instead of keeping a second one.

The rule is single source of truth: what the proxy is configured to block stays mitmproxy's decision. sim_proxy never answers a
request that mitmproxy's `BlockList` addon would block, and it keeps no allow or block list of its own. This module reads the
addon's already parsed `items` (re-parsed by `BlockList.configure` whenever the option changes), so sim_proxy cannot drift from
the live proxy configuration. It imports no mitmproxy, so the unit tests need none.
"""

from typing import Any, Optional


def matching_block_spec(block_list_addon: Any, flow: Any) -> Optional[Any]:
    """The `BlockList` spec that would answer `flow`, or None.

    Mirrors `BlockList.request`: a flow that already has a response or an error, or that is not live, is not blocked by it.
    A missing addon (for example under `mitmdump` with the addon removed) means nothing is blocked.
    """
    if block_list_addon is None:
        return None
    if getattr(flow, "response", None) is not None or getattr(flow, "error", None) is not None:
        return None
    if not getattr(flow, "live", True):
        return None
    for block_spec in getattr(block_list_addon, "items", ()):
        if block_spec.matches(flow):
            return block_spec
    return None
