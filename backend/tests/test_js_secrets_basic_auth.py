import unittest

from modules import js_secrets


def basic_auth_hits(text):
    return [h for h in js_secrets._scan_js(text, "https://acme.com/app.js") if h["type"] == "Basic Auth in URL"]


class BasicAuthInUrlTests(unittest.TestCase):
    def test_real_credentials_in_a_url_are_found(self):
        for text in ('var db = "https://admin:s3cr3tpw@db.acme.com/orders";',
                     "fetch('http://svc:pa55word@internal.acme.io:8080/x')",
                     "https://user:p%40ss@ftp.example.org"):
            self.assertEqual(len(basic_auth_hits(text)), 1, text)

    def test_json_ld_at_id_is_not_a_credential(self):
        """The old pattern matched from a URL across the path up to the next `@`."""
        jsonld = ('{"@context":"https://schema.org","@graph":[{"@type":"WebPage",'
                  '"url":"https://www.acme.com/blog/post:1","@id":"https://www.acme.com/blog/#webpage"}]}')
        self.assertEqual(basic_auth_hits(jsonld), [])

    def test_a_path_with_a_colon_and_an_at_sign_is_not_a_credential(self):
        for text in ("https://cdn.acme.com/img/a:b@2x.png",
                     'href="https://acme.com/user:name" data-x="@handle"',
                     "https://acme.com/a:b, see mail me@acme.com"):
            self.assertEqual(basic_auth_hits(text), [], text)

    def test_the_value_is_still_redacted(self):
        hit = basic_auth_hits('x = "https://admin:s3cr3tpw@db.acme.com/o"')[0]
        self.assertNotIn("s3cr3tpw", hit["snippet"])


if __name__ == "__main__":
    unittest.main()
