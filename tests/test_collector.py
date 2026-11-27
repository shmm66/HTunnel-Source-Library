import base64
import json
import unittest

import collector


class CollectorTests(unittest.TestCase):
    def test_extract_supported_share_link(self):
        uri = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&type=tcp"
        self.assertEqual(collector.extract_uris("one\n" + uri + "\n"), [uri])

    def test_reject_vless_without_tls_or_reality(self):
        uri = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=none&type=ws"
        self.assertIsNone(collector.parse_config(uri))

    def test_accept_vless_reality(self):
        uri = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality&type=tcp"
        self.assertEqual(collector.parse_config(uri)["protocol"], "vless")

    def test_reject_explicit_insecure_tls(self):
        uri = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=tls&allowInsecure=1"
        self.assertIsNone(collector.parse_config(uri))

    def test_reject_private_ip_literal(self):
        uri = "vless://123e4567-e89b-42d3-a456-426614174000@192.168.1.2:443?security=tls"
        self.assertIsNone(collector.parse_config(uri))

    def test_decode_base64_subscription(self):
        raw = "vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality"
        encoded = base64.b64encode(raw.encode()).decode()
        self.assertEqual(collector.decode_subscription(encoded, "base64"), raw)

    def test_reject_malformed_vmess(self):
        self.assertIsNone(collector.decode_vmess("vmess://not-a-valid-payload"))

    def test_telegram_parser_extracts_message_text(self):
        page = '<div class="tgme_widget_message_text">vless://123e4567-e89b-42d3-a456-426614174000@example.com:443?security=reality</div>'
        parser = collector.TelegramTextExtractor()
        parser.feed(page)
        self.assertIn("vless://", "\n".join(parser.parts))


if __name__ == "__main__":
    unittest.main()
