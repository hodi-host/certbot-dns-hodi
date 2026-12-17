"""DNS Authenticator for Hodi (https://hodi.host)."""
import logging
import time
from typing import Any, Callable, List, Optional, Tuple

import requests
from certbot import errors
from certbot.plugins import dns_common
from certbot.plugins.dns_common import CredentialsConfiguration

from certbot_dns_hodi import __version__

logger = logging.getLogger(__name__)

DEFAULT_API_URL = "https://hodi.host/api/v1"
KEYS_URL = "https://hodi.host/api/keys/"
TTL = 300
RETRIES = 5


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for Hodi.

    Adds and removes the _acme-challenge TXT record through the Hodi REST API.
    """

    description = ("Obtain certificates using a DNS TXT record (if you are using Hodi "
                   "for DNS).")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[CredentialsConfiguration] = None

    @classmethod
    def add_parser_arguments(cls, add: Callable[..., None],
                             default_propagation_seconds: int = 60) -> None:
        # Hodi's name servers pick a change up within a minute.
        super().add_parser_arguments(add, default_propagation_seconds)
        add("credentials", help="Hodi credentials INI file.")

    def more_info(self) -> str:
        return ("This plugin configures a DNS TXT record to respond to a dns-01 challenge "
                "using the Hodi API.")

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            "credentials",
            "Hodi credentials INI file",
            {"api-key": "API key with change access, created on " + KEYS_URL},
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        self._client().add_txt_record(domain, validation_name, validation)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        self._client().del_txt_record(domain, validation_name, validation)

    def _client(self) -> "_HodiClient":
        if not self.credentials:  # pragma: no cover
            raise errors.Error("Plugin has not been prepared.")
        return _HodiClient(self.credentials.conf("api-key"),
                           self.credentials.conf("api-url") or DEFAULT_API_URL)


class _HodiApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.status = status
        self.code = code


class _HodiClient:
    """Calls GET and PATCH /domains/{domain}/dns of the Hodi API."""

    def __init__(self, api_key: str, api_url: str = DEFAULT_API_URL,
                 session: Optional[requests.Session] = None) -> None:
        self.api_url = api_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": f"certbot-dns-hodi/{__version__}",
        })

    def add_txt_record(self, domain: str, record_name: str, record_content: str) -> None:
        """Adds the TXT record, unless it is already there."""
        name = record_name.lower().rstrip(".")
        zone, listing = self._find_zone(domain, name)
        try:
            for attempt in range(RETRIES):
                # The zone lookup already read the records: only a retry reads them again.
                serial, records = listing if attempt == 0 else self._list(zone, name)
                if self._line_of(records, record_content) is not None:
                    logger.debug("TXT record already present")
                    return
                change = {"action": "add", "name": name + ".", "type": "TXT",
                          "data": [record_content], "ttl": TTL}
                if self._patch(zone, serial, change):
                    logger.debug("TXT record added to %s", zone)
                    return
                self._wait(attempt)
        except _HodiApiError as e:
            raise errors.PluginError(f"Error adding the TXT record to {zone}: {e}")
        raise errors.PluginError(f"The {zone} zone kept changing, giving up.")

    def del_txt_record(self, domain: str, record_name: str, record_content: str) -> None:
        """Removes the TXT record holding this value. Never fails: logs instead."""
        name = record_name.lower().rstrip(".")
        try:
            zone, listing = self._find_zone(domain, name)
            for attempt in range(RETRIES):
                serial, records = listing if attempt == 0 else self._list(zone, name)
                line = self._line_of(records, record_content)
                if line is None:
                    logger.debug("TXT record not found, nothing to remove")
                    return
                if self._patch(zone, serial, {"action": "remove", "line_index": line}):
                    logger.debug("TXT record removed from %s", zone)
                    return
                self._wait(attempt)
            logger.warning("Could not remove the TXT record %s: the zone kept changing", name)
        except (errors.PluginError, _HodiApiError) as e:
            logger.warning("Could not remove the TXT record %s: %s", name, e)

    def _find_zone(self, domain: str,
                   record_name: str) -> Tuple[str, Tuple[str, List[dict]]]:
        """The Hodi zone holding the record (the longest candidate the API knows), with the
        serial and TXT records of that name read on the way."""
        for guess in dns_common.base_domain_name_guesses(domain):
            if "." not in guess:
                continue
            try:
                data = self._request("GET", f"/domains/{guess}/dns",
                                     params={"type": "TXT", "name": record_name})
                # The API answers with the zone it really used (it drops a leading "www.").
                return str(data.get("zone") or guess), self._listing(data)
            except _HodiApiError as e:
                # not_found = not one of this key's zones; anything else stops the search.
                if e.code != "not_found":
                    raise errors.PluginError(f"Error looking up the zone of {domain}: {e}")
        raise errors.PluginError(
            f"No Hodi DNS zone found for {domain}. The domain must be registered at Hodi or "
            f"be the main domain of a Hodi hosting, use Hodi's name servers, and be "
            f"reachable with this API key.")

    def _list(self, zone: str, name: str) -> Tuple[str, List[dict]]:
        return self._listing(self._request("GET", f"/domains/{zone}/dns",
                                           params={"type": "TXT", "name": name}))

    @staticmethod
    def _listing(data: dict) -> Tuple[str, List[dict]]:
        serial = str(data.get("serial") or "")
        if not serial:
            raise _HodiApiError(0, "invalid_response", "no zone serial in the answer")
        return serial, data.get("records") or []

    @staticmethod
    def _line_of(records: List[dict], value: str) -> Optional[int]:
        for r in records:
            if r.get("type") == "TXT" and "".join(str(d) for d in r.get("data") or []) == value:
                return int(r["line_index"])
        return None

    def _patch(self, zone: str, serial: str, change: dict) -> bool:
        """True when written, False when the zone changed since it was read (409)."""
        try:
            self._request("PATCH", f"/domains/{zone}/dns",
                          json={"serial": serial, "changes": [change]})
            return True
        except _HodiApiError as e:
            if e.status == 409:
                logger.debug("Zone %s changed meanwhile, retrying", zone)
                return False
            raise

    def _request(self, method: str, path: str, **kwargs: Any) -> dict:
        try:
            r = self.session.request(method, self.api_url + path, timeout=60, **kwargs)
        except requests.RequestException as e:
            raise errors.PluginError(f"Could not reach the Hodi API ({self.api_url}): {e}")
        try:
            data = r.json()
        except ValueError:
            data = None
        if r.status_code >= 400 or not isinstance(data, dict):
            err = (data or {}).get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                raise _HodiApiError(r.status_code, str(err.get("code") or r.status_code),
                                    str(err.get("message") or ""))
            raise _HodiApiError(r.status_code, f"http_{r.status_code}",
                                "unexpected answer from the Hodi API")
        return data

    @staticmethod
    def _wait(attempt: int) -> None:
        time.sleep(1 + attempt)
