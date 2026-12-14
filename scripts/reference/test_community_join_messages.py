# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP regression-checker tests, not Rust/database execution."""
import copy
import unittest
from check_community_join_messages import api_url, roundtrip


class CommunityJoinMessageReadback(unittest.TestCase):
    def check_model(self, mutate):
        state = {"id": "123", "name": "Synthetic", "system_channel_flags": 0,
                 "system_channel_id": "456", "features": []}
        def call(method, body=None):
            if method == "PATCH":
                state.update(body)
                mutate(state)
            return {"status": 200, "body": copy.deepcopy(state)}
        return roundtrip(call)

    def test_existing_url_helper_receives_the_http_scheme_and_returns_a_base_string(self):
        self.assertEqual(api_url("http://127.0.0.1:18390/api/v1/"), "http://127.0.0.1:18390/api/v1")

    def test_normal_enable_disable_and_complete_neighbor_preservation(self):
        result = self.check_model(lambda state: None)
        self.assertEqual(result["flags"], [0, 1, 0])
        self.assertFalse(result["browserAndRestartTested"])

    def test_unrelated_setting_change_is_not_persistence_success(self):
        with self.assertRaises(RuntimeError):
            self.check_model(lambda state: state.update(name="Changed"))

    def test_ignored_write_is_not_persistence_success(self):
        with self.assertRaises(RuntimeError):
            self.check_model(lambda state: state.update(system_channel_flags=0))


if __name__ == "__main__":
    unittest.main()
