import unittest
from types import SimpleNamespace
from unittest import mock

from modules import tech_fingerprint as tf


class WpFeedVersionTests(unittest.TestCase):
    def test_feed_and_opml_generators(self):
        self.assertEqual(tf.wp_version_from("<generator>https://wordpress.org/?v=6.4.2</generator>"), "6.4.2")
        self.assertEqual(tf.wp_version_from('<!-- generator="WordPress/5.9.3" -->'), "5.9.3")
        self.assertIsNone(tf.wp_version_from("<generator>Hugo</generator>"))

    def test_probe_tries_the_feed_then_the_opml_export(self):
        pages = {"https://x.test/feed/": SimpleNamespace(status_code=404, text=""),
                 "https://x.test/wp-links-opml.php": SimpleNamespace(
                     status_code=200, text='<?xml?><!-- generator="WordPress/6.1.1" -->')}
        with mock.patch.object(tf, "fetch", lambda url, **kw: pages[url]):
            self.assertEqual(tf._wp_version_probe("https://x.test"), "6.1.1")

    def test_probe_gives_up_quietly(self):
        def boom(url, **kw):
            raise OSError("down")
        with mock.patch.object(tf, "fetch", boom):
            self.assertIsNone(tf._wp_version_probe("https://x.test"))


if __name__ == "__main__":
    unittest.main()
