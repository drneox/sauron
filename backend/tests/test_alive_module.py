import socket
import unittest
from unittest import mock

from modules import alive
from modules.common import SSRFBlocked


class Resp:
    def __init__(self, code):
        self.status_code = code


def addrinfo(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]


class AliveModuleTests(unittest.TestCase):
    def run_with(self, infos=None, fetches=()):
        side = infos if isinstance(infos, Exception) else None
        with mock.patch.object(alive.socket, "getaddrinfo", side_effect=side, return_value=None if side else infos), \
                mock.patch.object(alive, "fetch", side_effect=list(fetches)):
            return alive.run("Host.Example.com")

    def test_an_answer_of_any_kind_is_up(self):
        out = self.run_with(addrinfo("1.2.3.4", "1.2.3.4"), [Resp(502)])
        self.assertEqual((out["alive"], out["http_status"], out["scheme"], out["reason"]), (True, 502, "https", "ok"))
        self.assertEqual(out["ips"], ["1.2.3.4"])

    def test_https_failing_falls_back_to_http(self):
        out = self.run_with(addrinfo("1.2.3.4"), [OSError("tls"), Resp(200)])
        self.assertEqual((out["alive"], out["scheme"]), (True, "http"))

    def test_no_dns_is_down_with_that_reason(self):
        out = self.run_with(socket.gaierror("nx"))
        self.assertEqual((out["alive"], out["dns"], out["reason"], out["status"]), (False, False, "no_dns", "ok"))

    def test_resolving_but_silent_is_down(self):
        out = self.run_with(addrinfo("1.2.3.4"), [OSError("t"), OSError("t")])
        self.assertEqual((out["alive"], out["dns"], out["reason"]), (False, True, "no_response"))

    def test_a_private_address_is_not_probed_and_says_so(self):
        out = self.run_with(addrinfo("10.0.0.5"), [SSRFBlocked("private")])
        self.assertEqual((out["alive"], out["reason"]), (False, "non_public"))


if __name__ == "__main__":
    unittest.main()
