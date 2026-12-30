import asyncio
import unittest
from unittest import mock

import main


class TimingMiddlewareTests(unittest.TestCase):
    def run_app(self, delay: float):
        async def inner(scope, receive, send):
            await asyncio.sleep(delay)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        sent = []

        async def send(message):
            sent.append(message)

        async def receive():
            return {"type": "http.request"}

        scope = {"type": "http", "method": "GET", "path": "/api/x", "query_string": b"host=a.example.com"}
        asyncio.run(main.TimingMiddleware(inner)(scope, receive, send))
        return sent

    def test_adds_server_timing_and_keeps_the_body(self):
        sent = self.run_app(0)
        headers = dict(sent[0]["headers"])
        self.assertTrue(headers[b"server-timing"].startswith(b"app;dur="))
        self.assertEqual(sent[1]["body"], b"ok")

    def test_logs_only_slow_requests_and_only_the_path(self):
        with mock.patch.object(main, "SLOW_REQUEST_SECONDS", 0.05), mock.patch.object(main.logger, "warning") as warn:
            self.run_app(0)
            warn.assert_not_called()
            self.run_app(0.06)
            warn.assert_called_once()
            self.assertNotIn("example.com", str(warn.call_args))
            self.assertIn("/api/x", str(warn.call_args))


if __name__ == "__main__":
    unittest.main()
