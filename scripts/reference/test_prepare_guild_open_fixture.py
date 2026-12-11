# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from prepare_guild_open_fixture import SOURCE_MARKER, TARGET_MARKER, TARGET_NAME, prepare


class PrepareGuildOpenFixtureTests(unittest.TestCase):
    origin = "http://127.0.0.1:18391"

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.input = Path(directory.name) / "fixture.json"
        self.account = {"login": "synthetic-ordinary", "password": "unused-fixture-password"}
        self.input.write_text(json.dumps({
            "scope": "disposable-stock-chat-shell", "account": self.account,
            "guild": "20", "channel": "21", "message": "22",
        }), encoding="utf-8")
        self.input.chmod(0o600)
        self.gateway = Mock()
        self.gateway.identify.return_value = {"d": {"user": {"id": "10", "username": self.account["login"]}}}
        self.input_channels = [{"id": "21", "name": "general", "type": 0}]
        self.login = {"token": "inert-session", "user_id": "10"}

    def test_verifies_two_distinct_read_positions_and_runner_schema(self):
        results = [
            self.login, {"owner_id": "10"}, self.input_channels, [{"id": "22", "content": SOURCE_MARKER}],
            {"id": "23", "type": 0, "name": TARGET_NAME},
            {"id": "24", "channel_id": "23", "content": TARGET_MARKER}, [{"id": "24"}],
            {"read_states": [{"id": "21", "last_message_id": "22"}, {"id": "23", "last_message_id": "24"}]},
        ]
        with patch("prepare_guild_open_fixture.Socket", return_value=self.gateway) as socket, \
                patch("prepare_guild_open_fixture.request", return_value={"status": 204}) as cleanup, \
                patch("prepare_guild_open_fixture.response", side_effect=results) as api:
            actual = prepare(self.origin, self.input)
        self.assertEqual(actual, {
            "scope": "disposable-stock-guild-open", "account": self.account, "guild": "20",
            "start": {"channel": "21", "name": "general", "message": "22"},
            "target": {"channel": "23", "name": TARGET_NAME, "message": "24"},
        })
        socket.assert_called_once_with("ws://127.0.0.1:18391/gateway?v=1&encoding=json")
        self.gateway.close.assert_called_once()
        self.assertEqual(api.call_args.args[-1], {"read_states": [
            {"channel_id": "21", "message_id": "22"}, {"channel_id": "23", "message_id": "24"},
        ]})
        cleanup.assert_called_once_with(self.origin + "/api/v1", "POST", "/auth/logout", "inert-session")

    def test_existing_target_is_rejected_before_any_guild_write_and_session_is_revoked(self):
        results = [self.login, {"owner_id": "10"}, [*self.input_channels, {"id": "45", "name": TARGET_NAME, "type": 0}]]
        with patch("prepare_guild_open_fixture.Socket", return_value=self.gateway), \
                patch("prepare_guild_open_fixture.request", return_value={"status": 204}) as cleanup, \
                patch("prepare_guild_open_fixture.response", side_effect=results) as api:
            with self.assertRaisesRegex(ValueError, "refusing to create a duplicate"):
                prepare(self.origin, self.input)
        self.assertEqual([call.args[1] for call in api.call_args_list], ["POST", "GET", "GET"])
        cleanup.assert_called_once_with(self.origin + "/api/v1", "POST", "/auth/logout", "inert-session")


if __name__ == "__main__":
    unittest.main()
