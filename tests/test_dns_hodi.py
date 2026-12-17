"""Tests for certbot_dns_hodi._internal.dns_hodi, against an in-memory Hodi API."""
import unittest
from unittest import mock
from typing import Any, Dict, List, Optional

from certbot import errors

from certbot_dns_hodi._internal.dns_hodi import _HodiClient


class FakeResponse:
    def __init__(self, status: int, data: Any) -> None:
        self.status_code = status
        self._data = data

    def json(self) -> Any:
        if self._data is None:
            raise ValueError("not json")
        return self._data


class FakeApi:
    """GET / PATCH /domains/{zone}/dns with the real API's rules: serial lock, 404."""

    def __init__(self, zones: List[str]) -> None:
        self.headers: Dict[str, str] = {}
        self.zones = {z: {"serial": 100, "records": []} for z in zones}
        self.calls: List[tuple] = []
        self.bump_before_next_patch = 0   # simulate concurrent changes
        self.fail_with: Optional[FakeResponse] = None

    def request(self, method: str, url: str, timeout: int = 0, params: Any = None,
                json: Any = None) -> FakeResponse:
        self.calls.append((method, url, params, json))
        if self.fail_with:
            return self.fail_with
        zone = url.split("/domains/")[1].split("/")[0]
        if zone.startswith("www."):   # like the real API
            zone = zone[4:]
        if zone not in self.zones:
            return FakeResponse(404, {"error": {"code": "not_found", "message": "unknown"}})
        z = self.zones[zone]
        if method == "GET":
            name = params["name"]
            short = "@" if name == zone else name[: -len(zone) - 1]
            recs = [r for r in z["records"] if r["name"] == short and r["type"] == params["type"]]
            return FakeResponse(200, {"zone": zone, "serial": str(z["serial"]), "records": recs})
        if self.bump_before_next_patch:
            self.bump_before_next_patch -= 1
            z["serial"] += 1
        if json["serial"] != str(z["serial"]):
            return FakeResponse(409, {"error": {"code": "conflict", "message": "stale"}})
        for c in json["changes"]:
            if c["action"] == "add":
                name = c["name"].rstrip(".")
                short = "@" if name == zone else name[: -len(zone) - 1]
                line = max([r["line_index"] for r in z["records"]] + [9]) + 1
                z["records"].append({"line_index": line, "name": short, "type": c["type"],
                                     "ttl": c["ttl"], "data": c["data"]})
            elif c["action"] == "remove":
                z["records"] = [r for r in z["records"] if r["line_index"] != c["line_index"]]
        z["serial"] += 1
        return FakeResponse(200, {"zone": zone, "serial": str(z["serial"])})


class HodiClientTest(unittest.TestCase):
    def setUp(self) -> None:
        patcher = mock.patch("certbot_dns_hodi._internal.dns_hodi.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.api = FakeApi(["example.com"])
        self.client = _HodiClient("hodi_sk_test", "https://api.test/v1", session=self.api)  # type: ignore[arg-type]

    def values(self, zone: str = "example.com") -> List[str]:
        return [r["data"][0] for r in self.api.zones[zone]["records"]]

    def test_auth_header(self) -> None:
        self.assertEqual(self.api.headers["Authorization"], "Bearer hodi_sk_test")

    def test_add_and_remove_apex(self) -> None:
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual(self.values(), ["v1"])
        self.assertEqual(self.api.zones["example.com"]["records"][0]["name"], "_acme-challenge")
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual(self.values(), [])

    def test_subdomain_finds_parent_zone(self) -> None:
        self.client.add_txt_record("www.example.com", "_acme-challenge.www.example.com", "v1")
        self.assertEqual(self.api.zones["example.com"]["records"][0]["name"], "_acme-challenge.www")
        tried = [c[1] for c in self.api.calls if c[0] == "GET"]
        self.assertIn("https://api.test/v1/domains/www.example.com/dns", tried)
        # The zone the API reported is used for the write, not the guess.
        patched = [c[1] for c in self.api.calls if c[0] == "PATCH"]
        self.assertEqual(patched, ["https://api.test/v1/domains/example.com/dns"])

    def test_two_values_same_name(self) -> None:
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "apex")
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "wild")
        self.assertEqual(sorted(self.values()), ["apex", "wild"])
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "apex")
        self.assertEqual(self.values(), ["wild"])

    def test_one_read_per_change(self) -> None:
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual([c[0] for c in self.api.calls], ["GET", "PATCH"])
        self.api.calls.clear()
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual([c[0] for c in self.api.calls], ["GET", "PATCH"])

    def test_add_is_idempotent(self) -> None:
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual(self.values(), ["v1"])

    def test_retries_on_conflict(self) -> None:
        self.api.bump_before_next_patch = 2
        self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertEqual(self.values(), ["v1"])

    def test_gives_up_when_zone_keeps_changing(self) -> None:
        self.api.bump_before_next_patch = 99
        with self.assertRaises(errors.PluginError):
            self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")

    def test_unknown_zone(self) -> None:
        with self.assertRaises(errors.PluginError) as cm:
            self.client.add_txt_record("other.org", "_acme-challenge.other.org", "v1")
        self.assertIn("No Hodi DNS zone", str(cm.exception))

    def test_bad_key_stops_search(self) -> None:
        self.api.fail_with = FakeResponse(401, {"error": {"code": "unauthorized", "message": "bad key"}})
        with self.assertRaises(errors.PluginError) as cm:
            self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")
        self.assertIn("unauthorized", str(cm.exception))

    def test_non_json_answer(self) -> None:
        self.api.fail_with = FakeResponse(403, None)
        with self.assertRaises(errors.PluginError):
            self.client.add_txt_record("example.com", "_acme-challenge.example.com", "v1")

    def test_cleanup_never_raises(self) -> None:
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "absent")
        self.client.del_txt_record("other.org", "_acme-challenge.other.org", "v1")
        self.api.fail_with = FakeResponse(500, None)
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "v1")

    def test_only_own_value_removed(self) -> None:
        self.api.zones["example.com"]["records"].append(
            {"line_index": 3, "name": "_acme-challenge", "type": "TXT", "ttl": 300, "data": ["other"]})
        self.client.del_txt_record("example.com", "_acme-challenge.example.com", "mine")
        self.assertEqual(self.values(), ["other"])


class AuthenticatorTest(unittest.TestCase):
    def test_entry_point_and_options(self) -> None:
        from importlib.metadata import entry_points
        eps = entry_points(group="certbot.plugins")
        self.assertIn("dns-hodi", [e.name for e in eps])


if __name__ == "__main__":
    unittest.main()
