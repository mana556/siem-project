import unittest

from receiver.enrich import enrich_event
from shared.schema import REQUIRED_FIELDS, validate


class SharedEventSchemaTests(unittest.TestCase):
    def _base_event(self):
        return {
            "agent_id": "test-agent",
            "seq": 1,
            "ts_utc": "2026-12-23T00:00:00Z",
            "source": "auth.log",
            "raw_msg": "test event",
        }

    def test_legacy_event_shape_remains_valid(self):
        event = validate(self._base_event())

        self.assertEqual(set(event.to_dict()), set(REQUIRED_FIELDS))

    def test_nginx_is_an_allowed_event_source(self):
        event = self._base_event()
        event["source"] = "nginx"

        self.assertEqual(validate(event).source, "nginx")

    def test_receiver_enrichment_fields_are_part_of_the_contract(self):
        event = self._base_event()
        event["raw_msg"] = "connection from 100.100.20.30"
        enriched = enrich_event(event)

        validated = validate(enriched).to_dict()

        self.assertEqual(validated["src_ip"], "100.100.20.30")
        self.assertEqual(validated["geo_country"], "private")

    def test_invalid_enrichment_fields_are_rejected(self):
        invalid_values = (
            ("src_ip", "not-an-ip"),
            ("geo_city", 42),
            ("geo_lat", 91),
            ("geo_lon", float("nan")),
        )
        for field, value in invalid_values:
            with self.subTest(field=field):
                event = self._base_event()
                event[field] = value
                with self.assertRaises(ValueError):
                    validate(event)

    def test_valid_coordinates_are_normalized_to_float(self):
        event = self._base_event()
        event.update(geo_lat=45, geo_lon=-73.5)

        validated = validate(event)

        self.assertEqual(validated.geo_lat, 45.0)
        self.assertEqual(validated.geo_lon, -73.5)
