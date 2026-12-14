# SPDX-License-Identifier: AGPL-3.0-or-later

import unittest
from unittest.mock import patch

from prepare_chat_shell_fixture import prepare


class PrepareChatShellFixtureTests(unittest.TestCase):
    base = "http://127.0.0.1:18388/api/v1"
    gateway = "ws://127.0.0.1:18388/gateway?v=1&encoding=json"
    account = {"login": "synthetic-ordinary", "password": "fixture-unused-password"}

    @patch("prepare_chat_shell_fixture.request")
    @patch("prepare_chat_shell_fixture.Socket")
    def test_prepares_read_message_and_signs_out(self, socket, request):
        socket.return_value.identify.return_value = {"d": {"user": {"id": "50"}}}
        request.side_effect = [
            {"status": 200, "body": {"token": "mock-session", "user_id": "50"}},
            *[{"status": 200, "body": []}] * 3,
            {"status": 200, "body": {"id": "10", "system_channel_id": "20"}},
            {"status": 200, "body": {"id": "30"}},
            {"status": 200, "body": {"read_states": [{"id": "20", "last_message_id": "30"}]}},
            {"status": 204, "body": None},
        ]
        fixture = prepare(self.base, self.gateway, self.account)
        socket.assert_called_once_with(self.gateway)
        socket.return_value.identify.assert_called_once_with("mock-session")
        socket.return_value.close.assert_called_once()
        self.assertEqual(fixture, {"scope": "disposable-stock-chat-shell", "account": self.account,
                                   "guild": "10", "channel": "20", "message": "30"})
        self.assertEqual(request.call_args_list[-2].args,
                         (self.base, "POST", "/read-states/ack", "mock-session", {"read_states": [{"channel_id": "20", "message_id": "30"}]}))
        request.assert_called_with(self.base, "POST", "/auth/logout", "mock-session")

    @patch("prepare_chat_shell_fixture.request")
    def test_existing_guild_refuses_to_seed_and_signs_out(self, request):
        request.side_effect = [
            {"status": 200, "body": {"token": "mock-session"}},
            {"status": 200, "body": [{"id": "90"}]},
            {"status": 204, "body": None},
        ]
        with self.assertRaisesRegex(ValueError, "Use a new disposable account"):
            prepare(self.base, self.gateway, self.account)
        self.assertEqual(request.call_count, 3)
        request.assert_called_with(self.base, "POST", "/auth/logout", "mock-session")


if __name__ == "__main__":
    unittest.main()
