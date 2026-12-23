import importlib
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import receiver.enrich as enrich


class GeoIPPathTests(unittest.TestCase):
    def test_environment_variable_overrides_default_database_path(self):
        configured_path = r"E:\siem\GeoLite2-City.mmdb"
        with patch.dict(os.environ, {"SIEM_GEOIP_DB_PATH": configured_path}):
            importlib.reload(enrich)
            resolved_path = enrich.GEOIP_DB_PATH

        importlib.reload(enrich)
        self.assertEqual(resolved_path, Path(configured_path))