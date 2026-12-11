# SPDX-License-Identifier: AGPL-3.0-or-later

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread
import unittest


SCRIPT = Path(__file__).with_name('check_authenticated_flow.py')
PASSWORD = 'DisposablePassphrase123!'


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def common_response(self, status, body=None):
        encoded = b'' if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(encoded)

    def session_token(self):
        raw = self.headers.get('Authorization', '')
        return raw.removeprefix('Bearer ')

    def denied(self):
        self.common_response(401, {'code': 'UNAUTHORIZED', 'message': 'Unauthorized.'})

    def do_GET(self):
        token = self.session_token()
        if token not in self.server.tokens:
            if not (self.server.accept_tampering and token.startswith('flx_') and len(token) == 40):
                self.denied()
                return
        if self.path == '/v1/users/@me':
            self.common_response(200, {
                **self.server.profile,
                'password_last_changed_at': self.server.timestamp,
                'terms_agreed_at': None,
                'email': None,
            })
        elif self.path == '/v1/auth/sessions':
            rows = [
                {
                    'id_hash': base64.urlsafe_b64encode(hashlib.sha256(stored.encode()).digest()).rstrip(b'=').decode(),
                    'current': stored == token,
                    'client_info': {'platform': 'browser', 'device': 'desktop'},
                    'masked_ip': '127.0.0.0',
                    'approx_last_used_at': self.server.timestamp,
                }
                for stored in reversed(self.server.tokens)
            ]
            self.common_response(200, rows)
        else:
            self.common_response(404, {'code': 'NOT_FOUND'})

    def do_POST(self):
        if self.path == '/v1/auth/login':
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if data.get('password') != PASSWORD or data.get('login') != 'test-account':
                self.common_response(400, {'code': 'INVALID_FORM_BODY', 'message': 'Invalid Form Body'})
                return
            self.server.next_token += 1
            token = f'flx_{self.server.label * 33}{self.server.next_token:03d}'
            self.server.tokens.append(token)
            self.common_response(200, {
                'token': token,
                'user_id': self.server.profile['id'],
                'user': self.server.profile,
                'device_proof': f'private-proof-{self.server.label}',
            })
        elif self.path == '/v1/auth/logout':
            token = self.session_token()
            if token in self.server.tokens:
                self.server.tokens.remove(token)
                self.common_response(204)
            else:
                self.denied()
        else:
            self.common_response(404, {'code': 'NOT_FOUND'})


@contextmanager
def fixture(label, accept_tampering=False):
    with ThreadingHTTPServer(('127.0.0.1', 0), FixtureHandler) as server:
        server.label = label
        server.accept_tampering = accept_tampering
        server.next_token = 0
        server.tokens = []
        server.profile = {'id': str(ord(label)), 'username': 'test-account'}
        server.timestamp = '2026-12-10T01:00:00Z' if label == 'R' else '2026-12-10T01:00:01Z'
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/v1', server
        finally:
            server.shutdown()
            thread.join()


class AuthenticatedFlowTests(unittest.TestCase):
    def run_flow(self, reference, candidate, env=None, *flags):
        return subprocess.run(
            [sys.executable, '-B', str(SCRIPT), '--reference', reference, '--candidate', candidate, *flags],
            env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=20,
        )

    def test_login_tokens_are_checked_and_cleaned_up(self):
        with fixture('R') as (reference, reference_server), fixture('C') as (candidate, candidate_server):
            credentials = {
                f'FLUXER_{side}_{key}': value
                for side in ('REFERENCE', 'CANDIDATE')
                for key, value in (('LOGIN', 'test-account'), ('PASSWORD', PASSWORD))
            }
            result = self.run_flow(reference, candidate, credentials, '--mode', 'login')
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('independent session after logout', result.stdout)
            self.assertNotIn('flx_', result.stdout + result.stderr)
            self.assertNotIn(PASSWORD, result.stdout + result.stderr)
            self.assertFalse(reference_server.tokens or candidate_server.tokens)

    def test_tampered_token_success_breaks_the_gate(self):
        with fixture('R') as (reference, reference_server), fixture('C', True) as (candidate, candidate_server):
            reference_server.tokens = ['flx_' + 'A' * 36]
            candidate_server.tokens = ['flx_' + 'B' * 36]
            env = {
                'FLUXER_REFERENCE_TOKEN': reference_server.tokens[0],
                'FLUXER_CANDIDATE_TOKEN': candidate_server.tokens[0],
            }
            result = self.run_flow(reference, candidate, env, '--profile-only')
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('tampered session) candidate: HTTP 200, expected 401', result.stderr)
            self.assertNotIn('flx_', result.stdout + result.stderr)
            self.assertEqual(len(reference_server.tokens), 1)
            self.assertEqual(len(candidate_server.tokens), 1)

    def test_public_or_dns_targets_are_rejected_before_loading_credentials(self):
        result = self.run_flow('http://example.com/v1', 'http://127.0.0.1:1/v1')
        self.assertEqual(result.returncode, 1)
        self.assertIn('numeric loopback', result.stderr)


if __name__ == '__main__':
    unittest.main()
