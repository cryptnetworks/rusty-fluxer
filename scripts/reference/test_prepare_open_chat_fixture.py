# SPDX-License-Identifier: AGPL-3.0-or-later

import unittest
from unittest.mock import patch

from compare_attachments import CheckFailed
from prepare_open_chat_fixture import MESSAGE, close_for_reopen, prepare


class PrepareOpenChatFixtureTests(unittest.TestCase):
    base = "http://127.0.0.1:18391/api/v1"
    gateway = "ws://127.0.0.1:18391/gateway?v=1&encoding=json"
    actor = {"login": "actor_fixture", "password": "synthetic-fixture-value"}
    peer = {"login": "peer_fixture", "password": "synthetic-fixture-value"}
    actor_profile = {"id": "11", "username": "actor_fixture", "discriminator": "0000"}
    peer_profile = {"id": "22", "username": "peer_fixture", "discriminator": "0000"}

    def api(self, responses):
        def send(base, method, path, token=None, body=None):
            self.assertEqual(base, self.base)
            key = (method, path, token)
            self.assertIn(key, responses)
            response = responses[key]
            if callable(response):
                response = response(body)
            return {"status": 200, "body": response}
        return send

    def initial_responses(self):
        return {
            ("POST", "/auth/login", None): lambda body: {"token": body["login"], "user_id": "11" if body["login"] == "actor_fixture" else "22"},
            ("POST", "/auth/logout", "actor_fixture"): None,
            ("POST", "/auth/logout", "peer_fixture"): None,
            ("GET", "/users/@me", "actor_fixture"): self.actor_profile,
            ("GET", "/users/@me", "peer_fixture"): self.peer_profile,
            ("GET", "/users/@me/relationships", "actor_fixture"): [],
            ("GET", "/users/@me/relationships", "peer_fixture"): [],
        }

    def test_consensual_fixture_has_shared_history_and_restores_preference(self):
        actor_lane = {"type": 1, "id": "44", "recipients": [self.peer_profile]}
        peer_lane = {"type": 1, "id": "44", "recipients": [self.actor_profile]}
        item = {"id": "55", "channel_id": "44", "type": 0, "content": MESSAGE, "author": self.peer_profile}
        actor_channels = iter(([], [actor_lane]))
        peer_channels = iter(([], [peer_lane]))
        action = []

        def preference(body):
            action.append(body["friend_source_flags"])
            return body

        responses = self.initial_responses()
        responses.update({
            ("GET", "/users/@me/channels", "actor_fixture"): lambda _: next(actor_channels),
            ("GET", "/users/@me/channels", "peer_fixture"): lambda _: next(peer_channels),
            ("GET", "/users/@me/settings", "peer_fixture"): {"friend_source_flags": 3},
            ("PATCH", "/users/@me/settings", "peer_fixture"): preference,
            ("POST", "/users/@me/relationships", "actor_fixture"): {"id": "22", "type": 4, "user": self.peer_profile},
            ("PUT", "/users/@me/relationships/11", "peer_fixture"): {"id": "11", "type": 1, "user": self.actor_profile},
            ("POST", "/users/@me/channels", "actor_fixture"): actor_lane,
            ("POST", "/users/@me/channels", "peer_fixture"): peer_lane,
            ("POST", "/channels/44/messages", "peer_fixture"): item,
            ("GET", "/channels/44/messages", "actor_fixture"): [item],
            ("GET", "/channels/44/messages", "peer_fixture"): [item],
            ("POST", "/read-states/ack", "actor_fixture"): {"read_states": [{"id": "44", "last_message_id": "55"}]},
        })
        with patch("prepare_open_chat_fixture.request", side_effect=self.api(responses)) as request, \
                patch("prepare_open_chat_fixture.socket_for") as identify:
            result = prepare(self.base, self.gateway, self.actor, self.peer)
        self.assertEqual(identify.call_args.args[1:], (self.gateway, ("peer_fixture", "22"), "synthetic history author"))
        self.assertEqual(result["scope"], "disposable-stock-dm")
        self.assertEqual((result["channel"], result["message"], result["actorUnread"]), ("44", "55", False))
        self.assertEqual(action, [7, 3])
        request.assert_any_call(self.base, "POST", "/auth/logout", "peer_fixture")
        request.assert_called_with(self.base, "POST", "/auth/logout", "actor_fixture")

    def test_rejects_nonfresh_account_before_writes_and_logs_out(self):
        responses = self.initial_responses()
        responses[("GET", "/users/@me/relationships", "actor_fixture")] = [{"id": "22", "type": 1}]
        responses[("GET", "/users/@me/channels", "actor_fixture")] = []
        with patch("prepare_open_chat_fixture.request", side_effect=self.api(responses)) as request:
            with self.assertRaisesRegex(CheckFailed, "Use fresh disposable accounts"):
                prepare(self.base, self.gateway, self.actor, self.peer)
        self.assertEqual(request.call_count, 8)
        request.assert_called_with(self.base, "POST", "/auth/logout", "actor_fixture")

    def test_reopen_reset_closes_only_the_fixture_actor_directory(self):
        actor_lane = {"type": 1, "id": "44", "recipients": [self.peer_profile]}
        peer_lane = {"type": 1, "id": "44", "recipients": [self.actor_profile]}
        marker = {"id": "55", "channel_id": "44", "type": 0, "content": MESSAGE, "author": self.peer_profile}
        directories = iter(([actor_lane], []))
        responses = self.initial_responses()
        responses.update({
            ("GET", "/users/@me/channels", "actor_fixture"): lambda _: next(directories),
            ("GET", "/users/@me/channels", "peer_fixture"): [peer_lane],
            ("GET", "/channels/44/messages", "actor_fixture"): [marker],
            ("GET", "/channels/44/messages", "peer_fixture"): [marker],
        })
        fixture = {"actor": self.actor, "peer": self.peer, "channel": "44", "message": "55"}

        def send(base, method, path, token=None, body=None):
            if method == "DELETE":
                self.assertEqual((base, path, token), (self.base, "/channels/44", "actor_fixture"))
                return {"status": 204}
            return self.api(responses)(base, method, path, token, body)

        with patch("prepare_open_chat_fixture.request", side_effect=send) as request:
            close_for_reopen(self.base, fixture)
        self.assertEqual([call.args for call in request.call_args_list if call.args[1] == "DELETE"],
                         [(self.base, "DELETE", "/channels/44", "actor_fixture")])

        responses[("GET", "/channels/44/messages", "actor_fixture")] = [{**marker, "id": "56"}]
        with patch("prepare_open_chat_fixture.request", side_effect=send) as request:
            with self.assertRaisesRegex(CheckFailed, "exact synthetic history"):
                close_for_reopen(self.base, fixture)
        self.assertTrue(all(call.args[1] != "DELETE" for call in request.call_args_list))


if __name__ == "__main__":
    unittest.main()
