"""Optional MaxMind GeoLite2 lookup wrapper.

Kept separate from :mod:`flowflag.core` so the core logic has no hard
dependency on ``geoip2`` and stays trivially testable.
"""

from __future__ import annotations

import logging
import os
from typing import Optional, Tuple

from .core import HOME_FLAG, UNKNOWN_FLAG, country_code_to_flag, is_private_ip

log = logging.getLogger(__name__)


class GeoResolver:
    """Resolve an IP address to ``(country_name, flag_emoji)``.

    Falls back gracefully when the database is missing or ``geoip2`` is not
    installed, so the application keeps working (showing "Unknown") offline.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._reader = None
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.db_path):
            log.info(
                "No GeoIP database at %r; countries will show as Unknown.",
                self.db_path,
            )
            return
        try:
            import geoip2.database  # imported lazily so it stays optional

            self._reader = geoip2.database.Reader(self.db_path)
            log.info("GeoIP database loaded from %r", self.db_path)
        except ImportError:
            log.warning("geoip2 not installed; install it for country lookups.")
        except Exception as exc:  # pragma: no cover - depends on local db file
            log.warning("Could not load GeoIP database: %s", exc)

    @property
    def available(self) -> bool:
        return self._reader is not None

    def lookup(self, ip: str) -> Tuple[str, str]:
        if is_private_ip(ip):
            return "Private", HOME_FLAG
        if self._reader is None:
            return "Unknown", UNKNOWN_FLAG
        try:
            response = self._reader.country(ip)
            country = response.country.name or "Unknown"
            flag = country_code_to_flag(response.country.iso_code)
            return country, flag
        except Exception:
            # geoip2 raises AddressNotFoundError for IPs absent from the DB.
            return "Unknown", UNKNOWN_FLAG

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    def __enter__(self) -> "GeoResolver":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
