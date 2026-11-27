import unittest

import telegram_proxy_collector as collector


class TelegramProxyCollectorTests(unittest.TestCase):
    def test_extracts_https_and_tg_links_from_html(self):
        html = (
            '<a href="https://t.me/proxy?server=proxy.example.org&amp;port=443&amp;'
            'secret=0123456789abcdef0123456789abcdef">connect</a> '
            'tg://proxy?server=proxy2.example.org&amp;port=8443&amp;'
            'secret=0123456789abcdef0123456789abcdef'
        )
        links = collector.extract_links(html)
        self.assertEqual(len(links), 2)

    def test_normalizes_https_proxy_link(self):
        raw = "https://t.me/proxy?server=proxy.example.org&port=443&secret=0123456789abcdef0123456789abcdef"
        item = collector.normalize_proxy_link(raw)
        self.assertIsNotNone(item)
        self.assertEqual(item["server"], "proxy.example.org")
        self.assertEqual(item["port"], 443)
        self.assertTrue(item["link"].startswith("https://t.me/proxy?"))
        self.assertTrue(item["deep_link"].startswith("tg://proxy?"))

    def test_normalizes_tg_deep_link(self):
        raw = "tg://proxy?server=proxy.example.org&port=443&secret=0123456789abcdef0123456789abcdef"
        item = collector.normalize_proxy_link(raw)
        self.assertIsNotNone(item)
        self.assertEqual(item["port"], 443)

    def test_rejects_private_ip(self):
        raw = "https://t.me/proxy?server=192.168.1.10&port=443&secret=0123456789abcdef0123456789abcdef"
        self.assertIsNone(collector.normalize_proxy_link(raw))

    def test_rejects_invalid_port(self):
        raw = "https://t.me/proxy?server=proxy.example.org&port=99999&secret=0123456789abcdef0123456789abcdef"
        self.assertIsNone(collector.normalize_proxy_link(raw))

    def test_rejects_short_secret(self):
        raw = "https://t.me/proxy?server=proxy.example.org&port=443&secret=abcd"
        self.assertIsNone(collector.normalize_proxy_link(raw))

    def test_rejects_non_proxy_url(self):
        raw = "https://t.me/s/mtproxies"
        self.assertIsNone(collector.normalize_proxy_link(raw))


if __name__ == "__main__":
    unittest.main()
