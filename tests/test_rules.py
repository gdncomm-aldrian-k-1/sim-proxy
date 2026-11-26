import unittest

from sim_proxy.errors import ConfigurationError
from sim_proxy.rules import parse_rule
from tests.fake_filters import fake_filter_factory, make_request


def make_rule(**overrides):
    raw = {
        "name": "cart",
        "endpoint": {"method": "post", "host": "API.Example.com", "path": "/cart"},
        "response": {"status": 200, "body": {"json": {"items": []}}},
    }
    raw.update(overrides)
    return raw


def request(method="POST", host="api.example.com", path_and_query="/cart", headers=None, body=""):
    return make_request(method, path_and_query, host=host, headers=headers, body=body)


def parse_with_filters(raw):
    return parse_rule(raw, "rule", "default", None, filter_factory=fake_filter_factory)


class EndpointTests(unittest.TestCase):
    def test_method_and_host_are_case_insensitive_path_is_exact(self):
        rule = parse_rule(make_rule(), "rule", "default", None)
        self.assertTrue(rule.matches(request()))
        self.assertTrue(rule.matches(request(method="post", host="API.EXAMPLE.COM")))
        self.assertFalse(rule.matches(request(path_and_query="/cart/")))
        self.assertFalse(rule.matches(request(method="GET")))
        self.assertFalse(rule.matches(request(host="other.example.com")))

    def test_path_ignores_the_query_string_and_fragment(self):
        rule = parse_rule(make_rule(), "rule", "default", None)
        self.assertTrue(rule.matches(request(path_and_query="/cart?page=2#top")))

    def test_path_regex_is_a_full_match_on_the_path(self):
        rule = parse_rule(make_rule(endpoint={"path_regex": "/items/[0-9]+"}), "rule", "default", None)
        self.assertTrue(rule.matches(request(path_and_query="/items/42")))
        self.assertFalse(rule.matches(request(path_and_query="/items/42/extra")))
        self.assertFalse(rule.matches(request(path_and_query="/x/items/42")))

    def test_endpoint_validation(self):
        for endpoint, fragment in (
            ({}, "at least one of"),
            ({"method": "GET"}, "at least one of"),
            ({"path": "/a", "path_regex": "/a"}, "mutually exclusive"),
            ({"path": "cart"}, "must start with '/'"),
            ({"path_regex": "("}, "invalid regular expression"),
            ({"host": ""}, "non-empty string"),
            ({"host": "a", "port": 1}, "unknown key"),
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ConfigurationError) as caught:
                    parse_rule(make_rule(endpoint=endpoint), "rule", "default", None)
                self.assertIn(fragment, str(caught.exception))


class FilterTests(unittest.TestCase):
    def test_endpoint_and_filter_must_both_hold(self):
        rule = parse_with_filters(make_rule(filter="query.page=2 & header.x-channel=ios & body=GetCart"))
        good = dict(path_and_query="/cart?page=2", headers={"X-Channel": "ios"}, body='{"op":"GetCart"}')
        self.assertTrue(rule.matches(request(**good)))
        self.assertFalse(rule.matches(request(**{**good, "path_and_query": "/cart?page=3"})))
        self.assertFalse(rule.matches(request(**{**good, "headers": {"x-channel": "android"}})))
        self.assertFalse(rule.matches(request(**{**good, "headers": {}})))
        self.assertFalse(rule.matches(request(**{**good, "body": '{"op":"Other"}'})))
        self.assertFalse(rule.matches(request(**{**good, "path_and_query": "/other?page=2"})))  # the filter alone is not enough

    def test_a_rule_without_a_filter_ignores_the_flow(self):
        rule = parse_with_filters(make_rule())
        self.assertIsNone(rule.filter_expression)
        self.assertTrue(rule.matches(request(body="anything")))
        self.assertTrue(rule.matches(make_request("POST", "/cart", with_flow=False)))

    def test_a_filter_cannot_be_evaluated_without_a_flow(self):
        rule = parse_with_filters(make_rule(filter="query.page=2"))
        self.assertFalse(rule.matches(make_request("POST", "/cart?page=2", with_flow=False)))

    def test_an_invalid_filter_is_a_configuration_error_naming_the_filter(self):
        for filter_value, fragment in (("nonsense", "invalid filter"), ("a=b & ", "invalid filter"), ("", "non-empty"), (5, "non-empty")):
            with self.subTest(filter=filter_value):
                with self.assertRaises(ConfigurationError) as caught:
                    parse_with_filters(make_rule(filter=filter_value))
                self.assertIn("rule.filter", str(caught.exception))
                self.assertIn(fragment, str(caught.exception))

    def test_a_filter_without_a_factory_fails_to_load_with_a_clear_error(self):
        with self.assertRaises(ConfigurationError) as caught:
            parse_rule(make_rule(filter="query.page=2"), "rule", "default", None)
        self.assertIn("no filter factory", str(caught.exception))

    def test_signature_is_endpoint_plus_filter_and_the_endpoint_signature_ignores_the_filter(self):
        plain = parse_with_filters(make_rule())
        page_one = parse_with_filters(make_rule(filter="query.page=1"))
        page_two = parse_with_filters(make_rule(filter="query.page=2"))
        again_page_one = parse_with_filters(make_rule(name="other-name", filter="query.page=1"))
        self.assertEqual(len({plain.signature, page_one.signature, page_two.signature}), 3)
        self.assertEqual(page_one.signature, again_page_one.signature)
        self.assertEqual(plain.endpoint_signature, page_two.endpoint_signature)

    def test_the_old_match_block_is_an_unknown_key(self):
        for raw in (make_rule(match={"query": {}}), make_rule(extra=1)):
            with self.assertRaises(ConfigurationError) as caught:
                parse_with_filters(raw)
            self.assertIn("unknown key", str(caught.exception))


class ResponseTests(unittest.TestCase):
    def parse(self, response):
        return parse_rule(make_rule(response=response), "rule", "default", None).response

    def test_respond_defaults(self):
        response = self.parse({"body": {"text": "hi"}})
        self.assertEqual((response.kind, response.status, response.delay_milliseconds), ("respond", 200, 0))
        self.assertEqual(response.body.text, "hi")

    def test_every_kind(self):
        self.assertEqual(self.parse({"kind": "passthrough", "delay_ms": 300}).delay_milliseconds, 300)
        self.assertEqual(self.parse({"kind": "drop"}).kind, "drop")
        hang = self.parse({"kind": "hang"})
        self.assertEqual(hang.max_hold_milliseconds, 120_000)
        self.assertEqual(self.parse({"kind": "hang", "max_hold_ms": 5000}).max_hold_milliseconds, 5000)

    def test_validation(self):
        for response, fragment in (
            ({"kind": "explode"}, "must be one of"),
            ({"status": 99}, "100 to 599"),
            ({"status": "200"}, "100 to 599"),
            ({"status": True}, "100 to 599"),
            ({"headers": {"A": 1}}, "string to string"),
            ({"delay_ms": -1}, "non-negative integer"),
            ({"kind": "drop", "status": 500}, "only valid for kind 'respond'"),
            ({"kind": "passthrough", "body": {"text": "x"}}, "only valid for kind 'respond'"),
            ({"max_hold_ms": 10}, "only valid for kind 'hang'"),
            ({"kind": "hang", "max_hold_ms": 700_000}, "must be from 1 to"),
            ({"body": {"json": {}, "text": "x"}}, "exactly one of"),
            ({"body": {}}, "exactly one of"),
            ({"body": {"text": 5}}, "must be a string"),
        ):
            with self.subTest(response=response):
                with self.assertRaises(ConfigurationError) as caught:
                    self.parse(response)
                self.assertIn(fragment, str(caught.exception))

    def test_refuse_is_host_only_and_has_no_filter(self):
        rule = parse_rule(make_rule(endpoint={"host": "Down.Example.com"}, response={"kind": "refuse"}), "rule", "default", None)
        self.assertEqual(rule.endpoint.host, "down.example.com")
        for raw, fragment in (
            (make_rule(response={"kind": "refuse"}), "can only set 'host'"),
            (make_rule(endpoint={"path": "/x"}, response={"kind": "refuse"}), "can only set 'host'"),
            (make_rule(endpoint={"host": "a"}, filter="query.a=b", response={"kind": "refuse"}), "cannot have a filter"),
        ):
            with self.subTest(fragment=fragment):
                with self.assertRaises(ConfigurationError) as caught:
                    parse_rule(raw, "rule", "default", None)
                self.assertIn(fragment, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
