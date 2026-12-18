import unittest
from unittest import mock

import httpx

from modules import api_exposure as ae


def fake_response(status=200, body="", ct=""):
    headers = {"content-type": ct} if ct else {}
    return httpx.Response(status, content=body.encode(), headers=headers, request=httpx.Request("GET", "http://x/"))


class LooksLikeExposureTests(unittest.TestCase):
    def test_an_empty_200_is_never_an_exposed_spec(self):
        for path, _label, _sev in ae._SWAGGER_PATHS:
            self.assertFalse(ae._looks_like_exposure(path, ""), path)
            self.assertFalse(ae._looks_like_exposure(path, "  \n"), path)

    def test_real_specs_and_uis_are_kept(self):
        self.assertTrue(ae._looks_like_exposure("/openapi.json", '{"openapi": "3.0.1", "paths": {}}'))
        self.assertTrue(ae._looks_like_exposure("/v2/api-docs", '{"swagger":"2.0","info":{}}'))
        self.assertTrue(ae._looks_like_exposure("/openapi.yaml", "openapi: 3.0.0\npaths: {}"))
        self.assertTrue(ae._looks_like_exposure("/swagger-ui.html", "<html><title>Swagger UI</title>"))
        self.assertTrue(ae._looks_like_exposure("/redoc", "<redoc spec-url='x'></redoc> ReDoc"))

    def test_an_unrelated_200_body_is_not_a_spec(self):
        self.assertFalse(ae._looks_like_exposure("/openapi.json", "<html>Welcome</html>"))
        self.assertFalse(ae._looks_like_exposure("/swagger.json", '{"message": "ok"}'))

    def test_actuator_postman_and_api_roots_need_their_own_proof(self):
        self.assertTrue(ae._looks_like_exposure("/actuator", '{"_links": {"self": {}}}'))
        self.assertTrue(ae._looks_like_exposure("/actuator/env", '{"activeProfiles": [], "propertySources": []}'))
        self.assertFalse(ae._looks_like_exposure("/actuator", "OK"))
        self.assertTrue(ae._looks_like_exposure("/postman_collection.json", '{"info": {"_postman_id": "1"}, "item": []}'))
        self.assertFalse(ae._looks_like_exposure("/postman_collection.json", '{"hello": 1}'))
        self.assertTrue(ae._looks_like_exposure("/api/v1/", '{"status": "up"}'))
        self.assertFalse(ae._looks_like_exposure("/api/v1/", "<html>app</html>"))
        self.assertFalse(ae._looks_like_exposure("/api/v1/", "plain text"))


class ProbeTests(unittest.IsolatedAsyncioTestCase):
    async def probe(self, response, path="/openapi.json"):
        with mock.patch.object(ae, "afetch", mock.AsyncMock(return_value=response)):
            import asyncio
            return await ae._probe_swagger(None, asyncio.Semaphore(1), "http://h.example.com", path, "OpenAPI spec", "high")

    async def test_http_200_with_no_body_and_no_content_type_is_not_reported(self):
        self.assertIsNone(await self.probe(fake_response(200, "", "")))

    async def test_a_real_spec_is_reported(self):
        out = await self.probe(fake_response(200, '{"openapi":"3.0.0"}', "application/json"))
        self.assertEqual(out["path"], "/openapi.json")
        self.assertEqual(out["status"], 200)


if __name__ == "__main__":
    unittest.main()
