"""`block_list` stays mitmproxy's decision: a request mitmproxy would block is never answered by sim_proxy.

The unit tests of the pure helper need no mitmproxy. The wiring tests stub the mitmproxy modules so `sim_proxy.addons` can be
imported, build a `Mock` around a recording engine, and assert that a blocked request never reaches the engine (while an
unblocked one does).
"""

import asyncio
import sys
import types
import unittest
from types import SimpleNamespace
from unittest import mock

from sim_proxy.block_list_respect import matching_block_spec
from tests.support import SIMULATOR_ONE


class FakeBlockSpec:
    def __init__(self, matches_result, status_code=418):
        self.matches_result = matches_result
        self.status_code = status_code

    def matches(self, flow):
        return self.matches_result


class FakeBlockListAddon:
    def __init__(self, items):
        self.items = items


class FakeHttpFlow:
    """Only what `block_list_respect` reads; the wiring tests use `build_http_flow` below instead."""

    def __init__(self, response=None, error=None, live=True):
        self.response = response
        self.error = error
        self.live = live


class MatchingBlockSpecTests(unittest.TestCase):
    def test_a_matching_spec_owns_the_request(self):
        block_spec = FakeBlockSpec(matches_result=True)
        self.assertIs(matching_block_spec(FakeBlockListAddon([block_spec]), FakeHttpFlow()), block_spec)

    def test_a_non_matching_spec_leaves_the_request(self):
        addon = FakeBlockListAddon([FakeBlockSpec(matches_result=False)])
        self.assertIsNone(matching_block_spec(addon, FakeHttpFlow()))

    def test_a_missing_addon_owns_nothing(self):
        self.assertIsNone(matching_block_spec(None, FakeHttpFlow()))

    def test_an_addon_without_parsed_items_owns_nothing(self):
        self.assertIsNone(matching_block_spec(SimpleNamespace(), FakeHttpFlow()))

    def test_a_flow_that_already_has_a_response_is_not_blocked(self):
        addon = FakeBlockListAddon([FakeBlockSpec(matches_result=True)])
        self.assertIsNone(matching_block_spec(addon, FakeHttpFlow(response=object())))

    def test_a_flow_with_an_error_is_not_blocked(self):
        addon = FakeBlockListAddon([FakeBlockSpec(matches_result=True)])
        self.assertIsNone(matching_block_spec(addon, FakeHttpFlow(error=object())))

    def test_a_flow_that_is_not_live_is_not_blocked(self):
        addon = FakeBlockListAddon([FakeBlockSpec(matches_result=True)])
        self.assertIsNone(matching_block_spec(addon, FakeHttpFlow(live=False)))


class RecordingEngine:
    def __init__(self):
        self.watch_hits_calls = 0
        self.decide_calls = 0

    def watch_hits(self, simulator_udid, view):
        self.watch_hits_calls += 1
        return []

    def decide(self, simulator_udid, view):
        self.decide_calls += 1
        return None


class FakeState:
    def __init__(self, engine):
        self.engine_instance = engine

    def engine(self):
        return self.engine_instance

    def locks(self):
        return SimpleNamespace(reconcile=lambda simulator_udid: None)


def fake_mitmproxy_modules():
    """The module attributes `sim_proxy.addons` imports; enough to import the addon without mitmproxy installed."""
    mitmproxy_module = types.ModuleType("mitmproxy")
    connection_module = types.ModuleType("mitmproxy.connection")
    ctx_module = types.ModuleType("mitmproxy.ctx")
    http_module = types.ModuleType("mitmproxy.http")
    tls_module = types.ModuleType("mitmproxy.tls")
    connection_module.Client = object
    http_module.HTTPFlow = object
    http_module.Response = object
    tls_module.ClientHelloData = object
    mitmproxy_module.connection = connection_module
    mitmproxy_module.ctx = ctx_module
    mitmproxy_module.http = http_module
    mitmproxy_module.tls = tls_module
    return {
        "mitmproxy": mitmproxy_module,
        "mitmproxy.connection": connection_module,
        "mitmproxy.ctx": ctx_module,
        "mitmproxy.http": http_module,
        "mitmproxy.tls": tls_module,
    }


def build_addons_context(block_list_addon, respect_block_list=True):
    return SimpleNamespace(
        options=SimpleNamespace(sim_proxy_respect_block_list=respect_block_list),
        master=SimpleNamespace(addons=SimpleNamespace(get=lambda addon_name: block_list_addon)),
    )


def build_http_flow():
    return SimpleNamespace(
        id="flow-1",
        metadata={"simulator_udid": SIMULATOR_ONE},
        response=None,
        error=None,
        live=True,
        request=SimpleNamespace(
            method="GET",
            pretty_host="api.example.com",
            path="/home?x=1",
            pretty_url="https://api.example.com/home?x=1",
        ),
    )


class MockBlockListWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules_patcher = mock.patch.dict(sys.modules, fake_mitmproxy_modules())
        cls.modules_patcher.start()
        sys.modules.pop("sim_proxy.addons", None)
        from sim_proxy import addons as addons_module

        cls.addons_module = addons_module

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop("sim_proxy.addons", None)
        cls.modules_patcher.stop()

    def build_mock(self, block_list_addon, respect_block_list=True):
        engine = RecordingEngine()
        mock_addon = self.addons_module.Mock(FakeState(engine))
        addons_context = build_addons_context(block_list_addon, respect_block_list)
        return mock_addon, engine, addons_context

    def test_a_blocked_request_never_reaches_the_engine(self):
        mock_addon, engine, addons_context = self.build_mock(FakeBlockListAddon([FakeBlockSpec(matches_result=True)]))
        flow = build_http_flow()
        with mock.patch.object(self.addons_module, "ctx", addons_context):
            asyncio.run(mock_addon.request(flow))
        self.assertEqual(engine.decide_calls, 0)
        self.assertEqual(engine.watch_hits_calls, 0)
        self.assertIsNone(flow.response)  # BlockList answers it later; sim_proxy does not

    def test_an_unblocked_request_reaches_the_engine(self):
        mock_addon, engine, addons_context = self.build_mock(FakeBlockListAddon([FakeBlockSpec(matches_result=False)]))
        with mock.patch.object(self.addons_module, "ctx", addons_context):
            asyncio.run(mock_addon.request(build_http_flow()))
        self.assertEqual(engine.decide_calls, 1)

    def test_turning_the_option_off_makes_the_mock_ignore_the_block_list(self):
        mock_addon, engine, addons_context = self.build_mock(
            FakeBlockListAddon([FakeBlockSpec(matches_result=True)]), respect_block_list=False
        )
        with mock.patch.object(self.addons_module, "ctx", addons_context):
            asyncio.run(mock_addon.request(build_http_flow()))
        self.assertEqual(engine.decide_calls, 1)


if __name__ == "__main__":
    unittest.main()
