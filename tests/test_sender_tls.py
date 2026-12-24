import ssl
import urllib.error
import unittest
from unittest.mock import MagicMock, patch

from agent.sender import Sender
from receiver.test_burst import require_secure_base_url


class SenderTlsTests(unittest.TestCase):
    def test_remote_http_urls_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "must use HTTPS"):
            Sender(None, "agent", "http://192.0.2.10:8000/ingest")

    def test_https_uses_hostname_and_certificate_verification(self):
        sender = Sender(None, "agent", "https://receiver.example/ingest")

        self.assertIsNotNone(sender.ssl_context)
        self.assertTrue(sender.ssl_context.check_hostname)
        self.assertEqual(sender.ssl_context.verify_mode, ssl.CERT_REQUIRED)

    def test_custom_ca_is_loaded_and_passed_to_https_request(self):
        context = MagicMock()
        response = MagicMock()
        response.status = 202
        response.__enter__.return_value = response

        with patch("agent.sender.ssl.create_default_context", return_value=context):
            sender = Sender(
                None,
                "agent",
                "https://receiver.example/ingest",
                tls_ca_file="private-ca.pem",
            )

        context.load_verify_locations.assert_called_once_with(
            cafile="private-ca.pem"
        )
        with patch(
            "agent.sender.urllib.request.urlopen",
            return_value=response,
        ) as urlopen:
            self.assertEqual(sender._post({"payload": {}}), "ok")

        self.assertIs(urlopen.call_args.kwargs["context"], context)

    def test_custom_ca_is_rejected_for_http_urls(self):
        with self.assertRaisesRegex(ValueError, "only be used with an HTTPS"):
            Sender(
                None,
                "agent",
                "http://localhost:8000/ingest",
                tls_ca_file="private-ca.pem",
            )

    def test_burst_client_rejects_remote_http(self):
        with self.assertRaisesRegex(ValueError, "must use HTTPS"):
            require_secure_base_url("http://192.0.2.10:8000")
        require_secure_base_url("https://receiver.example")
        require_secure_base_url("http://127.0.0.1:8000")

    def test_certificate_verification_failures_are_classified_as_tls_errors(self):
        sender = Sender(None, "agent", "https://receiver.example/ingest")
        error = urllib.error.URLError(ssl.SSLCertVerificationError("untrusted"))

        with patch("agent.sender.urllib.request.urlopen", side_effect=error):
            result = sender._post({"payload": {}})

        self.assertEqual(result, "tls")
