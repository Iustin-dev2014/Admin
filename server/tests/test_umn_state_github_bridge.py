import pathlib
import sys
import unittest
from unittest.mock import patch

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))
import umn_state_github_bridge as bridge


class AdminStateBridgeRetryTests(unittest.TestCase):
    class Response:
        def __init__(self, status, payload=None):
            self.status_code = status
            self._payload = payload or {}

        def json(self):
            return self._payload

    def test_write_retries_transient_github_contents_500(self):
        client = bridge.GitHub(123456, object())
        with patch.object(client, "headers", return_value={}), \
             patch.object(bridge.requests, "get", side_effect=[
                 self.Response(500), self.Response(404), self.Response(404)
             ]) as get, \
             patch.object(bridge.requests, "put", side_effect=[
                 self.Response(500), self.Response(201, {"content": {"sha": "done"}})
             ]) as put, \
             patch.object(bridge.time, "sleep"):
            result = client.put(".umn-state-bridge/responses/test.json", b"encrypted-response", "test")
        self.assertEqual(result["content"]["sha"], "done")
        self.assertEqual(get.call_count, 3)
        self.assertEqual(put.call_count, 2)

    def test_identical_existing_state_file_is_not_committed_twice(self):
        import base64
        raw = b"encrypted-response"
        existing = {"sha": "abc123", "content": base64.b64encode(raw).decode()}
        client = bridge.GitHub(123456, object())
        with patch.object(client, "headers", return_value={}), \
             patch.object(bridge.requests, "get", return_value=self.Response(200, existing)), \
             patch.object(bridge.requests, "put") as put:
            result = client.put(".umn-state-bridge/responses/test.json", raw, "test")
        self.assertEqual(result["sha"], "abc123")
        put.assert_not_called()

    def test_response_read_retries_transient_github_contents_500(self):
        client = bridge.GitHub(123456, object())
        with patch.object(client, "headers", return_value={}), \
             patch.object(bridge.requests, "get", side_effect=[
                 self.Response(500), self.Response(200, {"sha": "response-sha"})
             ]) as get, \
             patch.object(bridge.time, "sleep"):
            result = client.get(".umn-state-bridge/responses/test.json")
        self.assertEqual(result["sha"], "response-sha")
        self.assertEqual(get.call_count, 2)


if __name__ == "__main__":
    unittest.main()
