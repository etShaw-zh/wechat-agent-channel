import ssl
import unittest
import urllib.error
from unittest.mock import patch

from wechat_agent import tls


class UrlopenWithCaFallbackTests(unittest.TestCase):
    def test_retries_with_certifi_bundle_after_missing_issuer_error(self):
        request = object()
        expected_response = object()
        created_contexts = []
        calls = []

        def fake_urlopen(target, timeout, context=None):
            calls.append({"target": target, "timeout": timeout, "context": context})
            if context is None:
                raise ssl.SSLCertVerificationError(
                    1,
                    "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1081)",
                )
            return expected_response

        def fake_create_default_context(*, cafile=None):
            context = object()
            created_contexts.append({"cafile": cafile, "context": context})
            return context

        with (
            patch("wechat_agent.tls.urllib.request.urlopen", side_effect=fake_urlopen),
            patch("wechat_agent.tls.certifi.where", return_value="/tmp/certifi.pem"),
            patch("wechat_agent.tls.ssl.create_default_context", side_effect=fake_create_default_context),
        ):
            response = tls.urlopen_with_ca_fallback(request, timeout_s=15)

        self.assertIs(response, expected_response)
        self.assertEqual(len(calls), 2)
        self.assertIsNone(calls[0]["context"])
        self.assertIs(calls[1]["context"], created_contexts[0]["context"])
        self.assertEqual(created_contexts[0]["cafile"], "/tmp/certifi.pem")

    def test_reraises_non_certificate_errors(self):
        request = object()
        expected_error = ssl.SSLCertVerificationError(
            1,
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: hostname mismatch (_ssl.c:1081)",
        )

        with patch("wechat_agent.tls.urllib.request.urlopen", side_effect=expected_error):
            with self.assertRaises(ssl.SSLCertVerificationError) as raised:
                tls.urlopen_with_ca_fallback(request, timeout_s=15)

        self.assertIs(raised.exception, expected_error)

    def test_retries_when_urllib_wraps_certificate_error(self):
        request = object()
        expected_response = object()
        created_contexts = []
        calls = []

        def fake_urlopen(target, timeout, context=None):
            calls.append({"target": target, "timeout": timeout, "context": context})
            if context is None:
                raise urllib.error.URLError(
                    ssl.SSLCertVerificationError(
                        1,
                        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1081)",
                    )
                )
            return expected_response

        def fake_create_default_context(*, cafile=None):
            context = object()
            created_contexts.append({"cafile": cafile, "context": context})
            return context

        with (
            patch("wechat_agent.tls.urllib.request.urlopen", side_effect=fake_urlopen),
            patch("wechat_agent.tls.certifi.where", return_value="/tmp/certifi.pem"),
            patch("wechat_agent.tls.ssl.create_default_context", side_effect=fake_create_default_context),
        ):
            response = tls.urlopen_with_ca_fallback(request, timeout_s=15)

        self.assertIs(response, expected_response)
        self.assertEqual(len(calls), 2)
        self.assertIsNone(calls[0]["context"])
        self.assertIs(calls[1]["context"], created_contexts[0]["context"])
