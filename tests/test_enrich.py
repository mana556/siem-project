import importlib
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import receiver.enrich as enrich


class GeoIPPathTests(unittest.TestCase):
    def test_environment_variable_overrides_default_database_path(self):
        configured_path = r"E:\siem\GeoLite2-City.mmdb"
        with patch.dict(os.environ, {"SIEM_GEOIP_DB_PATH": configured_path}):
            importlib.reload(enrich)
            resolved_path = enrich.GEOIP_DB_PATH

        importlib.reload(enrich)
        self.assertEqual(resolved_path, Path(configured_path))


class GeoIPLookupTests(unittest.TestCase):
    def test_public_ip_returns_country_name(self):
        reader = Mock()
        reader.city.return_value = SimpleNamespace(
            country=SimpleNamespace(name="United States", iso_code="US"),
            city=SimpleNamespace(name="Mountain View"),
            location=SimpleNamespace(latitude=37.4056, longitude=-122.0775),
        )

        with patch.object(enrich, "_get_reader", return_value=reader):
            result = enrich.lookup_ip("8.8.8.8")

        self.assertEqual(result["geo_country"], "United States")