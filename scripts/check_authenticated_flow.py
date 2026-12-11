#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare Fluxer authentication and account reads on two disposable loopback APIs."""

import argparse
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import sys
from urllib.parse import urlsplit


TOKEN_PATTERN = re.compile(r'flx_[A-Za-z0-9]{36}')
USER_ID_PATTERN = re.compile(r'[1-9][0-9]{0,19}')
SESSION_ID_PATTERN = re.compile(r'[A-Za-z0-9_-]{43}')
MAX_RESPONSE_BYTES = 1024 * 1024
USER_AGENT = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
)
CONTRACT_HEADERS = (
    'content-type', 'cache-control', 'vary', 'www-authenticate', 'location',
    'access-control-allow-origin', 'access-control-expose-headers',
    'access-control-allow-credentials', 'x-content-type-options', 'x-ratelimit-limit',
)
PROFILE_TIMESTAMPS = ('password_last_changed_at', 'terms_agreed_at', 'privacy_agreed_at')
UNAUTHORIZED = {'code': 'UNAUTHORIZED', 'message': 'Unauthorized.'}


class CheckFailure(ValueError):
    """The test configuration or observed HTTP behavior failed a check."""


def require(condition, reason):
    if not condition:
        raise CheckFailure(reason)


def read_env(instance, name):
    env_name = f'FLUXER_{instance.upper()}_{name}'
    value = os.environ.get(env_name)
    require(value is not None and value != '', f'set {env_name} for the disposable account')
    return value


def unique_json_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'response contains a repeated JSON field')
        result[key] = value
    return result


def reject_json_constant(_constant):
    raise CheckFailure('response contains a non-finite JSON constant')


@dataclass(frozen=True)
class Response:
    status: int
    headers: Message
    body: bytes

    def document(self):
        require(self.headers.get_content_type() == 'application/json', 'expected a JSON content type')
        try:
            return json.loads(self.body, object_pairs_hook=unique_json_keys, parse_constant=reject_json_constant)
        except CheckFailure:
            raise
        except (ValueError, RecursionError) as error:
            raise CheckFailure('response body is invalid JSON') from error

    def comparable_headers(self):
        values = {}
        for name in CONTRACT_HEADERS:
            raw = self.headers.get_all(name, ())
            if name in ('vary', 'access-control-expose-headers'):
                values[name] = tuple(sorted(item.strip().lower() for line in raw for item in line.split(',')))
            else:
                values[name] = tuple(raw)
        return values


@dataclass
class Instance:
    name: str
    scheme: str
    host: str
    port: int | None
    prefix: str
    forwarded_loopback: bool = False
    user_agent: str = USER_AGENT
    client_properties: str | None = None
    issued_tokens: list[str] = field(default_factory=list, repr=False)

    @classmethod
    def from_url(cls, name, url):
        try:
            parsed = urlsplit(url)
            address = ipaddress.ip_address(parsed.hostname or '')
            port = parsed.port
        except ValueError as error:
            raise CheckFailure(f'{name} needs an HTTP(S) URL with a numeric loopback address') from error
        require(
            parsed.scheme in ('http', 'https') and address.is_loopback and '%' not in str(address)
            and parsed.username is None and not parsed.query and not parsed.fragment and port != 0,
            f'{name} needs an HTTP(S) numeric loopback URL without credentials, query or fragment',
        )
        return cls(name, parsed.scheme, str(address), port, parsed.path.rstrip('/'))

    def request(self, method, path, authorization=None, payload=None):
        headers = {'Accept': 'application/json', 'Accept-Language': 'en-US', 'User-Agent': self.user_agent}
        if self.client_properties is not None:
            headers['X-Fluxer-Client-Properties'] = self.client_properties
        if self.forwarded_loopback:
            headers['X-Forwarded-For'] = self.host
        if authorization is not None:
            headers['Authorization'] = authorization
        body = None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        connection_type = http.client.HTTPSConnection if self.scheme == 'https' else http.client.HTTPConnection
        connection = connection_type(self.host, self.port, timeout=10)
        try:
            connection.request(method, self.prefix + path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(MAX_RESPONSE_BYTES + 1)
        except (http.client.HTTPException, OSError, ValueError) as error:
            raise CheckFailure(f'{self.name} {method} {path} failed ({type(error).__name__})') from error
        finally:
            connection.close()
        require(len(data) <= MAX_RESPONSE_BYTES, f'{self.name} {method} {path} response exceeds the size limit')
        return Response(response.status, response.headers, data)


def difference(reference, candidate, path='$'):
    if type(reference) is not type(candidate):
        return f'different JSON types at {path}'
    if isinstance(reference, dict):
        if reference.keys() != candidate.keys():
            return f'different JSON fields at {path}'
        for key, value in reference.items():
            component = key if re.fullmatch(r'[A-Za-z_]{1,50}', key) else '<key>'
            mismatch = difference(value, candidate[key], f'{path}.{component}')
            if mismatch:
                return mismatch
    elif isinstance(reference, list):
        if len(reference) != len(candidate):
            return f'different array lengths at {path}'
        for index, (left, right) in enumerate(zip(reference, candidate)):
            mismatch = difference(left, right, f'{path}[{index}]')
            if mismatch:
                return mismatch
    elif reference != candidate:
        return f'different JSON values at {path}'
    return None


def assert_status(response, expected):
    require(response.status == expected, f'HTTP {response.status}, expected {expected}')
    if expected == 204:
        require(not response.body, '204 response includes a body')


def compare(label, reference, candidate, expected, documents=None):
    for name, response in (('reference', reference), ('candidate', candidate)):
        try:
            assert_status(response, expected)
        except CheckFailure as error:
            raise CheckFailure(f'{label} {name}: {error}') from error
    if expected != 204:
        bodies = documents if documents is not None else (reference.document(), candidate.document())
        mismatch = difference(*bodies)
        require(mismatch is None, f'{label}: {mismatch}')
    candidate_headers = candidate.comparable_headers()
    for name, value in reference.comparable_headers().items():
        require(value == candidate_headers[name], f'{label}: different {name} headers')
    print(f'PASS {label}')


def timestamps(row, fields):
    for key in fields:
        if row.get(key) is None:
            continue
        try:
            value = row[key]
            require(isinstance(value, str) and value.endswith('Z'), f'{key} must be a UTC timestamp')
            require(datetime.fromisoformat(value).tzinfo == timezone.utc, f'{key} must be a UTC timestamp')
        except ValueError as error:
            raise CheckFailure(f'{key} must be a UTC timestamp') from error
        row[key] = '<timestamp>'


def user_id(value):
    require(isinstance(value, str) and USER_ID_PATTERN.fullmatch(value), 'expected a decimal user ID string')
    return value


def profile_document(response, expected_id):
    profile = response.document()
    require(isinstance(profile, dict), 'expected a user profile object')
    account_id = user_id(profile.get('id'))
    require(expected_id is None or expected_id == account_id, 'profile and sign-in identify different users')
    require(isinstance(profile.get('username'), str) and profile['username'], 'expected a username')
    result = {**profile, 'id': '<user>'}
    timestamps(result, PROFILE_TIMESTAMPS)
    return account_id, result


def session_document(response, token):
    sessions = response.document()
    require(isinstance(sessions, list) and sessions, 'expected a nonempty session list')
    expected = base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).rstrip(b'=').decode()
    seen = set()
    normal = []
    for session in sessions:
        require(isinstance(session, dict), 'expected a session object')
        digest = session.get('id_hash')
        require(
            isinstance(digest, str) and SESSION_ID_PATTERN.fullmatch(digest) and digest not in seen,
            'expected unique unpadded base64url session ID hashes',
        )
        seen.add(digest)
        require(session.get('current') is (digest == expected), 'session current marker disagrees with the token hash')
        row = {**session, 'id_hash': '<session>'}
        timestamps(row, ('approx_last_used_at',))
        normal.append(row)
    require(expected in seen, 'current session token hash is missing from the session list')
    return normal


def auth_response(instance, response, hidden):
    assert_status(response, 200)
    body = response.document()
    require(isinstance(body, dict), 'expected a login response object')
    token = body.get('token')
    if isinstance(token, str) and token:
        hidden.add(token)
    require(isinstance(token, str) and TOKEN_PATTERN.fullmatch(token), 'login must issue an ordinary session token')
    instance.issued_tokens.append(token)
    account_id = user_id(body.get('user_id'))
    profile = body.get('user')
    require(isinstance(profile, dict) and profile.get('id') == account_id, 'login user and user_id disagree')
    compared = {**body, 'token': '<token>', 'user_id': '<user>', 'user': {**profile, 'id': '<user>'}}
    if 'device_proof' in body:
        proof = body['device_proof']
        require(isinstance(proof, str) and proof, 'when supplied, device proof must be an opaque string')
        hidden.add(proof)
        compared['device_proof'] = '<device-proof>'
    return token, account_id, compared


def login(instances, credentials, identifier_field, hidden, label):
    responses = []
    live_tokens = []
    account_ids = []
    documents = []
    for instance, (identifier, password) in zip(instances, credentials):
        response = instance.request('POST', '/auth/login', payload={identifier_field: identifier, 'password': password})
        try:
            token, account_id, body = auth_response(instance, response, hidden)
        except CheckFailure as error:
            raise CheckFailure(f'{label} {instance.name}: {error}') from error
        responses.append(response)
        live_tokens.append(token)
        account_ids.append(account_id)
        documents.append(body)
    compare(label, *responses, 200, documents)
    return live_tokens, account_ids


def request_pair(instances, method, path, tokens):
    return [instance.request(method, path, token) for instance, token in zip(instances, tokens)]


def check_denial(instances, method, path, tokens, variant):
    responses = request_pair(instances, method, path, tokens)
    label = f'{method} {path} ({variant})'
    for instance, response in zip(instances, responses):
        try:
            assert_status(response, 401)
            require(response.document() == UNAUTHORIZED, 'unexpected unauthorized response')
        except CheckFailure as error:
            raise CheckFailure(f'{label} {instance.name}: {error}') from error
    compare(label, *responses, 401)


def check_reads(instances, tokens, account_ids, paths):
    for path in paths:
        for label, values in (
            ('raw session', tokens), ('Bearer session', [f'Bearer {token}' for token in tokens]),
        ):
            responses = request_pair(instances, 'GET', path, values)
            documents = []
            for index, response in enumerate(responses):
                try:
                    assert_status(response, 200)
                    if path == '/users/@me':
                        account_ids[index], body = profile_document(response, account_ids[index])
                    else:
                        body = session_document(response, tokens[index])
                except CheckFailure as error:
                    raise CheckFailure(f'GET {path} ({label}) {instances[index].name}: {error}') from error
                documents.append(body)
            compare(f'GET {path} ({label})', *responses, 200, documents)
        invalid_tokens = [token[:-1] + ('Z' if token[-1] != 'Z' else 'Y') for token in tokens]
        for variant, values in (
            ('missing session', (None, None)),
            ('tampered session', invalid_tokens),
            ('invalid OAuth bearer', ('Bearer not-an-oauth-token',) * 2),
            ('wrong scheme case', [f'bearer {token}' for token in tokens]),
        ):
            check_denial(instances, 'GET', path, values, variant)


def run_flow(args, instances, hidden):
    if args.mode == 'login':
        credentials = [(read_env(instance.name, 'LOGIN'), read_env(instance.name, 'PASSWORD')) for instance in instances]
        hidden.update(value for pair in credentials for value in pair)
        wrong_password = secrets.token_urlsafe(24)
        if wrong_password in {password for _, password in credentials}:
            raise CheckFailure('the generated wrong-password fixture collided with a supplied password')
        responses = [
            instance.request('POST', '/auth/login', payload={args.identifier_field: identifier, 'password': wrong_password})
            for instance, (identifier, _) in zip(instances, credentials)
        ]
        for instance, response in zip(instances, responses):
            try:
                assert_status(response, 400)
                document = response.document()
                require(
                    isinstance(document, dict) and document.get('code') == 'INVALID_FORM_BODY',
                    'expected INVALID_FORM_BODY',
                )
            except CheckFailure as error:
                raise CheckFailure(f'POST /auth/login (wrong password) {instance.name}: {error}') from error
        compare('POST /auth/login (wrong password)', *responses, 400)
        unknown = 'parity_' + secrets.token_hex(8)
        unknown_rows = [
            instance.request('POST', '/auth/login', payload={args.identifier_field: unknown, 'password': password})
            for instance, (_, password) in zip(instances, credentials)
        ]
        compare('POST /auth/login (unknown user)', *unknown_rows, 400)
        for wrong, absent in zip(responses, unknown_rows):
            require(wrong.document() == absent.document(), 'unknown and wrong-password results differ')
        tokens, account_ids = login(instances, credentials, args.identifier_field, hidden, 'POST /auth/login')
    else:
        tokens = [read_env(instance.name, 'TOKEN') for instance in instances]
        hidden.update(tokens)
        require(all(TOKEN_PATTERN.fullmatch(token) for token in tokens), 'use valid-format disposable Fluxer session tokens')
        account_ids = [None, None]
    paths = ('/users/@me',) if args.profile_only else ('/users/@me', '/auth/sessions')
    check_reads(instances, tokens, account_ids, paths)
    if args.mode == 'login':
        other_tokens, other_ids = login(instances, credentials, args.identifier_field, hidden, 'POST /auth/login (second session)')
        require(other_ids == account_ids, 'the second login changed account identity')
        require(all(first != second for first, second in zip(tokens, other_tokens)), 'the second login reused a session token')
        if not args.profile_only:
            listed = request_pair(instances, 'GET', '/auth/sessions', other_tokens)
            for response in listed:
                assert_status(response, 200)
            rows = [session_document(response, token) for response, token in zip(listed, other_tokens)]
            require(all(len(items) == 2 for items in rows), 'expected two independently active sessions')
            compare('GET /auth/sessions (two active sessions)', *listed, 200, rows)
        check_denial(instances, 'POST', '/auth/logout', [None, None], 'missing session')
        revoked = request_pair(instances, 'POST', '/auth/logout', [f'Bearer {token}' for token in tokens])
        compare('POST /auth/logout (Bearer session)', *revoked, 204)
        check_denial(instances, 'GET', '/users/@me', tokens, 'revoked session')
        check_denial(instances, 'POST', '/auth/logout', tokens, 'already revoked')
        remaining = request_pair(instances, 'GET', '/users/@me', other_tokens)
        for response in remaining:
            assert_status(response, 200)
        profiles = [profile_document(response, expected_id)[1] for response, expected_id in zip(remaining, account_ids)]
        compare('GET /users/@me (independent session after logout)', *remaining, 200, profiles)
        if not args.profile_only:
            listed = request_pair(instances, 'GET', '/auth/sessions', other_tokens)
            for response in listed:
                assert_status(response, 200)
            rows = [session_document(response, token) for response, token in zip(listed, other_tokens)]
            require(all(len(items) == 1 for items in rows), 'revoked session remains in the list')
            compare('GET /auth/sessions (revoked session removed)', *listed, 200, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, help='pinned upstream API base, including any mount prefix')
    parser.add_argument('--candidate', required=True, help='candidate API base, including any mount prefix')
    parser.add_argument('--mode', choices=('token', 'login'), default='token', help='login mode creates and revokes its own sessions')
    parser.add_argument('--identifier-field', choices=('login', 'email'), default='login', help='identifier field in login mode')
    parser.add_argument('--profile-only', action='store_true', help='limit read checks to the stock client profile route')
    parser.add_argument('--reference-forwarded-loopback', action='store_true',
                        help='supply the loopback client IP required by the pinned API test adapters')
    parser.add_argument('--user-agent', default=USER_AGENT, help='user agent to capture in the created sessions')
    parser.add_argument('--client-properties', help='base64 native client properties fixture')
    parser.epilog = (
        'Use matching disposable accounts. Set FLUXER_REFERENCE_TOKEN and FLUXER_CANDIDATE_TOKEN in token mode, '
        'or set FLUXER_REFERENCE_LOGIN, FLUXER_REFERENCE_PASSWORD, FLUXER_CANDIDATE_LOGIN and '
        'FLUXER_CANDIDATE_PASSWORD in login mode.'
    )
    args = parser.parse_args()
    instances = []
    hidden = set()
    failures = []
    try:
        instances = [Instance.from_url('reference', args.reference), Instance.from_url('candidate', args.candidate)]
        instances[0].forwarded_loopback = args.reference_forwarded_loopback
        for instance in instances:
            instance.user_agent = args.user_agent
            instance.client_properties = args.client_properties
        identity = lambda instance: (instance.scheme, instance.host, instance.port, instance.prefix)
        require(identity(instances[0]) != identity(instances[1]), 'use separate API bases for reference and candidate')
        run_flow(args, instances, hidden)
    except CheckFailure as error:
        failures.append(str(error))
    finally:
        for instance in instances:
            for token in dict.fromkeys(instance.issued_tokens):
                try:
                    cleanup = instance.request('POST', '/auth/logout', token)
                    if cleanup.status not in (204, 401):
                        failures.append(f'{instance.name} login cleanup returned HTTP {cleanup.status}')
                except CheckFailure as error:
                    failures.append(str(error))
    for failure in failures:
        for credential in sorted(hidden, key=len, reverse=True):
            failure = failure.replace(credential, '<redacted>')
        print(f'FAIL {failure}', file=sys.stderr)
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
