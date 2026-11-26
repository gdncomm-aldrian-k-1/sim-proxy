"""sim_proxy: per-simulator rules, scripts and recording for one central mitmproxy (see ../DESIGN.md).

Everything in this package except the addons (Phase 2) is pure: standard library only, no mitmproxy imports, so it is
unit-tested without a running proxy.
"""
