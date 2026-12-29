import json
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tortoise import Tortoise

import main
from db import Company, Domain
from modules import manifests, port_scan, tech_fingerprint, version_probe, vuln_feeds


def template(text: str) -> str:
    return textwrap.dedent(text).lstrip()


SAFE = template("""
    id: acme-cms-detect
    info:
      name: Acme CMS Detection
      severity: info
      metadata:
        max-request: 1
        product: acme_cms
    http:
      - method: GET
        path:
          - "{{BaseURL}}/version.txt"
        extractors:
          - type: regex
            group: 1
            regex:
              - 'Acme ([0-9.]+)'
""")

PLUGIN = template("""
    id: wordpress-akismet
    info:
      name: Akismet Detection
      severity: info
      metadata:
        plugin_namespace: akismet
    http:
      - method: GET
        path:
          - "{{BaseURL}}/wp-content/plugins/akismet/readme.txt"
        payloads:
          last_version: helpers/wordpress/plugins/akismet.txt
        extractors:
          - type: regex
            name: detected_version
            group: 1
            regex:
              - '(?i)Stable.tag:\\s?([\\w.]+)'
""")

RAW_GET = template("""
    id: microsoft-iis-version
    info:
      name: Microsoft IIS version detect
      severity: info
    http:
      - raw:
          - |
            GET / HTTP/1.1
            Host: {{Hostname}}
        extractors:
          - type: kval
            kval:
              - server
""")

POST = template("""
    id: widget-detect
    info:
      name: Widget Detect
      severity: info
    http:
      - method: POST
        path:
          - "{{BaseURL}}/api"
        body: "{}"
        extractors:
          - type: regex
            regex:
              - '[0-9.]+'
""")

OOB = template("""
    id: gadget-detect
    info:
      name: Gadget Detect
      severity: info
    http:
      - method: GET
        path:
          - "{{BaseURL}}/?x={{interactsh-url}}"
        extractors:
          - type: regex
            regex:
              - '[0-9.]+'
""")

NO_EXTRACTOR = template("""
    id: thing-detect
    info:
      name: Thing Detect
      severity: info
    http:
      - method: GET
        path:
          - "{{BaseURL}}"
        matchers:
          - type: word
            words: [thing]
""")

WORDLIST = template("""
    id: sprocket-detect
    info:
      name: Sprocket Detect
      severity: info
    http:
      - method: GET
        path:
          - "{{BaseURL}}/{{path}}"
        payloads:
          path: wordlists/paths.txt
        extractors:
          - type: regex
            regex:
              - '[0-9.]+'
""")


class TemplateIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        for name, text in {"acme.yaml": SAFE, "wp/akismet.yaml": PLUGIN, "iis.yaml": RAW_GET,
                           "post.yaml": POST, "oob.yaml": OOB, "none.yaml": NO_EXTRACTOR,
                           "list.yaml": WORDLIST, "broken.yaml": "id: [unclosed"}.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.idx = version_probe.build_index([root])

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self):
        return {e["id"] for entries in self.idx.values() for e in entries}

    def test_only_read_only_templates_that_extract_something_are_kept(self):
        self.assertEqual(self.ids(), {"acme-cms-detect", "wordpress-akismet", "microsoft-iis-version"})

    def test_templates_answer_for_their_product_id_and_name(self):
        self.assertEqual([e["id"] for e in self.idx["acmecms"]], ["acme-cms-detect"])
        self.assertIn("akismetwpplugin", self.idx)
        self.assertNotIn("akismet", self.idx)    # a plugin answers only for the plugin name

    def test_pick_uses_the_fingerprint_spellings(self):
        picked = version_probe.pick(["IIS", "Acme CMS", "akismet (WP plugin)", "Unknown"], self.idx)
        self.assertEqual(set(picked), {"microsoft-iis-version", "acme-cms-detect", "wordpress-akismet"})
        self.assertEqual(picked["microsoft-iis-version"]["techs"], ["IIS"])

    def test_pick_stops_at_the_limit(self):
        self.assertEqual(len(version_probe.pick(["IIS", "Acme CMS", "akismet (WP plugin)"], self.idx, limit=2)), 2)


class ProbeOutputTests(unittest.TestCase):
    def test_version_from_extracted_results(self):
        self.assertEqual(version_probe.version_from(["Apache/2.4.41 (Ubuntu)"]), "2.4.41")
        self.assertEqual(version_probe.version_from(["trunk", "5.3.2"]), "5.3.2")
        self.assertIsNone(version_probe.version_from(["Apache"]))

    def test_output_maps_back_to_the_technologies_that_asked(self):
        out = "\n".join([
            json.dumps({"template-id": "wordpress-akismet", "extracted-results": ["5.3.2"]}),
            json.dumps({"template-id": "apache-detect", "extracted-results": ["Apache"]}),
            "[INF] noise",
        ])
        self.assertEqual(version_probe.parse_output(out, {"wordpress-akismet": ["akismet (WP plugin)"],
                                                          "apache-detect": ["Apache"]}),
                         {"akismet (WP plugin)": {"version": "5.3.2", "template": "wordpress-akismet"}})

    def test_run_passes_only_the_chosen_templates_without_interactsh(self):
        calls = []

        def fake_run(name, args, timeout, input_text=None):
            calls.append(args)
            return json.dumps({"template-id": "php-detect", "extracted-results": ["8.1.2"]}), "", 0

        idx = {"php": [{"id": "php-detect", "path": "/t/php-detect.yaml"}]}
        with mock.patch.object(version_probe, "index", return_value=idx), \
                mock.patch.object(version_probe.tools_runner, "which_tool", return_value="/bin/nuclei"), \
                mock.patch.object(version_probe.tools_runner, "run_tool", fake_run):
            found, status = version_probe.run("https://x.test", ["PHP", "Cloudflare"])
        self.assertEqual((found, status), ({"PHP": {"version": "8.1.2", "template": "php-detect"}}, "ok"))
        args = calls[0]
        self.assertEqual(args[:2], ["-u", "https://x.test"])
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "-t"], ["/t/php-detect.yaml"])
        self.assertIn("-ni", args)
        self.assertIn("-duc", args)

    def test_nothing_to_probe_runs_nothing(self):
        with mock.patch.object(version_probe, "index", return_value={}), \
                mock.patch.object(version_probe.tools_runner, "which_tool", return_value="/bin/nuclei"), \
                mock.patch.object(version_probe.tools_runner, "run_tool") as run_tool:
            self.assertEqual(version_probe.run("https://x.test", ["Cloudflare"]), ({}, "no_templates"))
            self.assertEqual(version_probe.run("https://x.test", []), ({}, "skipped"))
        run_tool.assert_not_called()

    def test_without_nuclei_it_is_skipped(self):
        with mock.patch.object(version_probe.tools_runner, "which_tool", return_value=None):
            self.assertEqual(version_probe.run("https://x.test", ["PHP"]), ({}, "skipped"))


class FingerprintProbeTests(unittest.TestCase):
    HTML = ('<html><link href="/wp-content/themes/astra/style.css">'
            '<script src="/wp-content/plugins/akismet/a.js"></script>'
            '<script src="/wp-content/plugins/forms/f.js?ver=2.1.0"></script>'
            '<script src="/wp-content/plugins/hidden/h.js"></script>wp-content</html>')

    def detect(self, probed):
        resp = SimpleNamespace(headers={"Server": "Apache"}, text=self.HTML,
                               cookies=SimpleNamespace(jar=[]), status_code=200)
        seen = {}

        def fake_probe(url, techs):
            seen["techs"] = techs
            return probed, "ok"

        with mock.patch.object(tech_fingerprint, "fetch", return_value=resp), \
                mock.patch.object(tech_fingerprint, "_httpx_enrich", return_value=({}, "skipped")), \
                mock.patch.object(tech_fingerprint.browser_detect, "detect", return_value=({}, "skipped")), \
                mock.patch.object(tech_fingerprint, "_wp_version_probe", return_value=None), \
                mock.patch.object(tech_fingerprint.version_probe, "run", fake_probe):
            return tech_fingerprint._detect("x.test"), seen["techs"]

    def test_missing_versions_and_loaded_plugins_are_probed(self):
        _, asked = self.detect({})
        self.assertIn("Apache", asked)
        self.assertIn("WordPress", asked)
        self.assertIn("akismet (WP plugin)", asked)
        self.assertIn("astra (WP theme)", asked)
        self.assertNotIn("forms (WP plugin)", asked)    # its ?ver= already said it

    def test_a_probed_version_fills_in_and_says_where_it_came_from(self):
        result, _ = self.detect({"Apache": {"version": "2.4.58", "template": "apache-detect"},
                                 "akismet (WP plugin)": {"version": "5.3.2", "template": "wordpress-akismet"}})
        self.assertEqual(result["versions"]["Apache"], "2.4.58")
        self.assertEqual(result["versions_from"]["akismet (WP plugin)"], "nuclei:wordpress-akismet")
        self.assertIn("akismet (WP plugin)", result["technologies"])
        self.assertNotIn("hidden (WP plugin)", result["technologies"])   # loaded, but no version read
        self.assertEqual(result["version_probe"], "ok")


class BannerTests(unittest.TestCase):
    def services(self, *ports):
        return [(s["port"], s["product"], s["version"])
                for s in port_scan.banner_services([{"port": p, "banner": b} for p, b in ports])]

    def test_banners_name_product_and_version(self):
        self.assertEqual(self.services(
            (22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"),
            (2222, "SSH-2.0-dropbear_2019.78"),
            (21, "220 (vsFTPd 3.0.3)"),
            (2121, "220 ProFTPD 1.3.5e Server (Debian) [::ffff:10.0.0.1]"),
            (25, "220 mx.acme.com ESMTP Exim 4.94.2 Tue, 29 Dec 2026"),
            (587, "220 mail.acme.com ESMTP Postfix (Ubuntu)"),
            (143, "* OK [CAPABILITY IMAP4rev1] Dovecot (Ubuntu) ready."),
            (110, "+OK Dovecot ready."),
            (993, "* OK IMAP4rev1 SmarterMail"),
            (3306, "Ej\x04Host '1.2.3.4' is not allowed to connect to this MySQL server"),
        ), [(22, "OpenSSH", "8.9p1"), (2222, "Dropbear SSH", "2019.78"), (21, "vsftpd", "3.0.3"),
            (2121, "ProFTPD", "1.3.5e"), (25, "Exim", "4.94.2"), (587, "Postfix", None),
            (143, "Dovecot", None), (110, "Dovecot", None), (993, "SmarterMail", None),
            (3306, "MySQL", None)])

    def test_mysql_and_mariadb_handshakes(self):
        self.assertEqual(self.services(
            (3306, "J\x00\x00\x00\n8.0.36\x00\x08\x00\x00\x00"),
            (3307, "Y\x00\x00\x00\n5.5.5-10.5.12-MariaDB-0ubuntu0.21.04.1\x00"),
            (3308, "Y\x00\x00\x00\n11.2.2-MariaDB-1:11.2.2+maria~ubu2204\x00"),
            (3309, "Y\x00\x00\x00\n5.7.33-log\x00"),
        ), [(3306, "MySQL", "8.0.36"), (3307, "MariaDB", "10.5.12"), (3308, "MariaDB", "11.2.2"),
            (3309, "MySQL", "5.7.33")])

    def test_http_server_header_on_alternate_ports_only(self):
        self.assertEqual(self.services(
            (8080, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n"),
            (8443, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\n"),
            (80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n"),
        ), [(8080, "Apache", "2.4.41"), (8443, "Nginx", None)])

    def test_silent_and_unknown_services_name_nothing(self):
        self.assertEqual(self.services((6379, ""), (9999, "hello"), (21, "220 Microsoft FTP Service")), [])


class ManifestTests(unittest.TestCase):
    def test_composer_lock_production_first(self):
        text = json.dumps({"content-hash": "x", "packages": [{"name": "laravel/framework", "version": "v8.83.1"}],
                           "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.10"}]})
        self.assertEqual(manifests.parse("/composer.lock", text), [
            {"package": "laravel/framework", "version": "8.83.1", "ecosystem": "composer"},
            {"package": "phpunit/phpunit", "version": "9.5.10", "ecosystem": "composer"}])

    def test_ranges_are_not_versions(self):
        text = json.dumps({"dependencies": {"lodash": "4.17.20", "react": "^18.2.0", "next": "latest"},
                           "devDependencies": {"jest": "~29.0.0"}})
        self.assertEqual(manifests.parse("/package.json", text),
                         [{"package": "lodash", "version": "4.17.20", "ecosystem": "npm"}])
        text = json.dumps({"require": {"php": "8.1.0", "ext-json": "*", "guzzlehttp/guzzle": "7.4.1",
                                       "monolog/monolog": "^2.0"}})
        self.assertEqual([p["package"] for p in manifests.parse("/composer.json", text)], ["guzzlehttp/guzzle"])

    def test_package_lock_takes_the_direct_dependencies(self):
        v3 = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"axios": "^0.21.0"}, "devDependencies": {"@babel/core": "^7.0.0"}},
            "node_modules/axios": {"version": "0.21.1"},
            "node_modules/@babel/core": {"version": "7.12.3"},
            "node_modules/follow-redirects": {"version": "1.14.0"}}})
        self.assertEqual({p["package"]: p["version"] for p in manifests.parse("/package-lock.json", v3)},
                         {"axios": "0.21.1", "@babel/core": "7.12.3"})
        v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
            "axios": {"version": "0.21.1"}, "jest": {"version": "26.0.0", "dev": True}}})
        self.assertEqual([p["package"] for p in manifests.parse("/package-lock.json", v1)], ["axios"])

    def test_yarn_lock(self):
        text = ('# yarn lockfile v1\n\n"@babel/code-frame@^7.0.0":\n  version "7.12.13"\n'
                '  resolved "https://x"\n\nlodash@^4.17.15, lodash@^4.17.19:\n  version "4.17.21"\n')
        self.assertEqual({p["package"]: p["version"] for p in manifests.parse("/yarn.lock", text)},
                         {"@babel/code-frame": "7.12.13", "lodash": "4.17.21"})

    def test_anything_else_gives_nothing(self):
        self.assertEqual(manifests.parse("/package.json", "<html>"), [])
        self.assertEqual(manifests.parse("/package.json", "[1]"), [])
        self.assertEqual(manifests.parse("/.env", "A=1"), [])

    def test_tech_names_round_trip(self):
        self.assertEqual(manifests.parse_tech(manifests.tech_name("laravel/framework", "composer")),
                         ("laravel/framework", "composer"))
        self.assertIsNone(manifests.parse_tech("akismet (WP plugin)"))


class DependencyMatchTests(unittest.TestCase):
    TECHS = {"laravel/framework (composer)", "lodash (npm)", "@angular/core (npm)", "jQuery"}

    def match(self, vendor, product, package="", collection=""):
        return [t for t, _ in vuln_feeds.match_product(vendor, product, self.TECHS, package, collection)]

    def test_same_package_in_its_registry(self):
        self.assertEqual(self.match("", "", "lodash", "https://registry.npmjs.org"), ["lodash (npm)"])
        self.assertEqual(self.match("", "", "@angular/core", "https://www.npmjs.com"), ["@angular/core (npm)"])
        self.assertEqual(self.match("", "", "lodash", "https://pypi.org"), [])

    def test_composer_vendor_and_product(self):
        self.assertEqual(self.match("laravel", "framework"), ["laravel/framework (composer)"])
        self.assertEqual(self.match("symfony", "framework"), [])

    def test_npm_product_name(self):
        self.assertEqual(self.match("lodash", "lodash"), ["lodash (npm)"])
        self.assertEqual(self.match("google", "core"), [])


class AssetCandidateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await Tortoise.init(db_url="sqlite://:memory:", modules={"models": ["db"]})
        await Tortoise.generate_schemas()
        self.dom = await Domain.create(domain="acme.com", company=await Company.create(name="Acme"))

    async def asyncTearDown(self):
        await Tortoise.close_connections()

    def wanted(self, modules):
        w = main._extract_asset_candidates(self.dom, {"domain": "acme.com", "kind": "full", "modules": modules})
        return {k[1]: v for k, v in w.items() if k[0] == "technology"}

    async def test_banner_services_and_manifest_packages_join_the_inventory(self):
        techs = self.wanted({
            "ports": {"open_ports": [], "services": [
                {"port": 22, "product": "OpenSSH", "version": "8.9p1", "source": "banner:22"},
                {"port": 25, "product": "Postfix", "version": None, "source": "banner:25"}]},
            "exposed": {"exposed": [{"path": "/composer.lock", "packages": [
                {"package": "laravel/framework", "version": "8.83.1", "ecosystem": "composer"}]}]},
        })
        self.assertEqual(techs["OpenSSH"], {"category": "service", "version": "8.9p1", "source": "banner:22",
                                            "detected_by": ["banner:22"]})
        self.assertEqual(techs["Postfix"], {"category": "service", "detected_by": ["banner:25"]})
        self.assertEqual(techs["laravel/framework (composer)"],
                         {"category": "dependency", "version": "8.83.1", "source": "/composer.lock",
                          "detected_by": ["/composer.lock"]})

    async def test_a_banner_fills_in_but_never_replaces_the_web_version(self):
        techs = self.wanted({
            "tech": {"technologies": ["Apache", "Nginx"], "versions": {"Nginx": "1.24.0"}},
            "ports": {"services": [{"port": 8080, "product": "Apache", "version": "2.4.41", "source": "banner:8080"},
                                   {"port": 8443, "product": "Nginx", "version": "1.18.0", "source": "banner:8443"}]},
        })
        self.assertEqual(techs["Apache"]["version"], "2.4.41")
        self.assertEqual(techs["Nginx"]["version"], "1.24.0")


if __name__ == "__main__":
    unittest.main()
