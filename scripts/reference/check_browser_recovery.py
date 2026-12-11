#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check recovery and private-operator session revocation on a disposable browser setup."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import sys
from urllib.parse import urlencode

from compare_attachments import Api, CheckFailed, check, load_json, snowflake
from compare_guild_messaging import Socket, local_url
from check_read_states import save


KIT = '/users/@me/recovery-kit'
RECOVER = '/auth/recover'
STATUS = '/admin/api/status'
KEY = re.compile(r'(?:[0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}')
PRODUCT = 'Rusty Wizard Verification'


def private_credentials(path):
    check(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4096,
          'Use a private synthetic credential file')
    check(os.name == 'nt' or not path.stat().st_mode & 0o077, 'Credential file permissions are too broad')
    source = load_json(path, 'synthetic browser owner credentials')
    username, password = source.get('username'), source.get('password')
    check(isinstance(username, str) and re.fullmatch(r'[a-z][a-z0-9_]{2,31}', username)
          and isinstance(password, str) and 12 <= len(password) <= 128, 'Invalid synthetic username or password')
    return username, password


def validated_origin(raw):
    url = local_url(raw, 'http')
    check(url.hostname == '127.0.0.1' and 18300 <= url.port <= 18999 and url.path in {'', '/'},
          'Use a new 127.0.0.1 test project on ports 18300 through 18999')
    return f'http://127.0.0.1:{url.port}'


def login(api, origin, username, password, expected=200):
    status, body = api.json('POST', '/auth/login', headers={'Origin': origin},
                            body={'login': username, 'password': password})
    check(status == expected, f'Chat sign-in returned HTTP {status} rather than {expected}')
    if status == 200:
        check(isinstance(body.get('token'), str), 'Chat sign-in omitted its session')
        return body['token'], snowflake(body.get('user_id'))
    return status


def operator_login(api, origin, username, password, expected=303):
    status, headers, _ = api.request('POST', '/admin/login', headers={'Origin': origin},
                                     body=urlencode({'username': username, 'password': password}).encode(),
                                     content_type='application/x-www-form-urlencoded')
    check(status == expected, f'Private operator sign-in returned HTTP {status} rather than {expected}')
    if status == 303:
        cookie = headers.get('Set-Cookie', '').split(';', 1)[0]
        check(cookie and '=' in cookie, 'Private operator sign-in omitted its session')
        check(api.request('GET', STATUS, headers={'Cookie': cookie})[0] == 200,
              'Private operator could not read its own status')
        return cookie
    return status


def key_of(body):
    key = body.get('recovery_key')
    check(isinstance(key, str) and KEY.fullmatch(key), 'Recovery response omitted its exact key shape')
    return key


def run(args):
    origin = validated_origin(args.web)
    private_origin = validated_origin(args.operator)
    check(origin != private_origin, 'The private operator port must be separate')
    app = Api(origin + '/api/v1')
    operator = Api(private_origin)
    public = Api(origin)
    status, discovery = public.json('GET', '/.well-known/fluxer')
    check(status == 200 and discovery['app_public']['branding']['product_name'] == PRODUCT
          and discovery['app_public']['setup']['configured'] is True
          and discovery['features']['account_identity'] == 'username',
          'Use the completed disposable username wizard created by stock_setup_check.cjs')
    username, original_password = private_credentials(Path(args.credentials))
    session, identity = login(app, origin, username, original_password)
    status, kit_status = app.json('GET', KIT, session)
    check(status == 200 and kit_status['has_recovery_kit'] is True
          and isinstance(kit_status['created_at'], str), 'The stock browser did not leave a persistent recovery kit')
    if args.phase == 'verify':
        operator_login(operator, private_origin, username, original_password)
        app.json('POST', '/auth/logout', session, headers={'Origin': origin})
        return {'phase': 'verify', 'chatSignIn': 200, 'privateOperator': 303, 'kitPersisted': True}

    with ExitStack() as resources:
        private_cookie = operator_login(operator, private_origin, username, original_password)
        endpoint = origin.replace('http:', 'ws:', 1) + '/gateway?v=1&encoding=json'
        gateway = Socket(endpoint)
        resources.callback(gateway.close)
        check(gateway.identify(session)['d']['user']['id'] == identity, 'Gateway did not identify the synthetic owner')
        status, _ = app.json('GET', KIT)
        check(status == 401, 'Anonymous recovery kit status was not denied')
        status, error = app.json('POST', KIT, session, headers={'Origin': origin}, body={})
        check(status == 403 and error['code'] == 'SUDO_MODE_REQUIRED', 'Key rotation must require password proof')
        status, kit = app.json('POST', KIT, session, headers={'Origin': origin}, body={'password': original_password})
        check(status == 200, 'Could not rotate the synthetic recovery kit through its password proof')
        original_key = key_of(kit)
        temporary_password = secrets.token_urlsafe(28) + 'Aa1!'

        def recover(key, password, expected):
            status, payload = app.json('POST', RECOVER, headers={'Origin': origin},
                                       body={'login': username, 'password': password, 'recovery_key': key})
            check(status == expected, f'Account recovery returned HTTP {status} rather than {expected}')
            if status == 200:
                check(payload['user_id'] == identity and isinstance(payload.get('token'), str)
                      and isinstance(payload.get('recovery_kit_created_at'), str), 'Recovery omitted the authenticated account')
            return payload

        recovered = recover(original_key, temporary_password, 200)
        updated_key = key_of(recovered)
        check(updated_key != original_key, 'Recovery did not rotate its key')
        revoked = gateway.take(lambda frame: frame.get('op') == 9, 'revoked Gateway session', seconds=8)
        check(revoked.get('d') is False, 'Reset did not invalidate the active Gateway session')
        check(app.json('GET', '/users/@me', session)[0] == 401, 'The pre-reset chat session remained active')
        check(operator.request('GET', STATUS, headers={'Cookie': private_cookie})[0] == 401,
              'The linked private operator session remained active')
        error = recover(original_key, temporary_password, 400)
        check(error.get('code') == 'INVALID_FORM_BODY'
              and any(field.get('code') == 'INVALID_RECOVERY_KEY' for field in error.get('errors', [])),
              'A used key did not return the expected ordinary recovery error')
        login(app, origin, username, original_password, 400)
        operator_login(operator, private_origin, username, original_password, 401)
        login(app, origin, username, temporary_password)
        operator_login(operator, private_origin, username, temporary_password)

        restored = recover(updated_key, original_password, 200)
        check(key_of(restored) != updated_key, 'The second recovery did not reissue a key')
        app.json('POST', '/auth/logout', restored['token'], headers={'Origin': origin})
    return {'phase': 'rotate', 'anonymousKit': 401, 'missingProof': 403, 'keyCreated': 200,
            'recovery': 200, 'chatSessionRevoked': 401, 'privateSessionRevoked': 401,
            'gatewayInvalidSession': True, 'usedKey': 400, 'oldChatPassword': 400,
            'oldOperatorPassword': 401, 'newChatPassword': 200, 'newOperatorPassword': 303,
            'fixturePasswordRestored': True}


def compare_pinned(result, path):
    oracle = load_json(Path(path), 'sanitized pinned setup report')
    check(oracle.get('pinned') == '59c8ccd2b5ea59df175581c3d1a70713b4d854fc', 'Unexpected pinned revision')
    cases = {
        'missingProof': 'needsSudo', 'keyCreated': 'createKit', 'recovery': 'recover',
        'chatSessionRevoked': 'oldSession', 'usedKey': 'usedRecoveryKey',
    }
    for candidate, reference in cases.items():
        check(result[candidate] == oracle['username'][reference]['status'],
              f'{candidate} returned a different status from pinned upstream')
    result['samePinnedStatuses'] = list(cases.values())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('phase', choices=['rotate', 'verify'])
    cli.add_argument('--web', required=True)
    cli.add_argument('--operator', required=True)
    cli.add_argument('--credentials', required=True)
    cli.add_argument('--report', required=True)
    cli.add_argument('--reference', help='sanitized actual pinned HTTP oracle report for rotate')
    args = cli.parse_args()
    try:
        check(not Path(args.report).exists(), 'Use a fresh path for the sanitized report')
        check(not args.reference or args.phase == 'rotate', 'Use a pinned comparison with rotate')
        result = run(args)
        if args.reference:
            compare_pinned(result, args.reference)
        save(Path(args.report), result)
    except CheckFailed as error:
        print(f'Recovery verification failed. {error}', file=sys.stderr)
        return 1
    except (KeyError, OSError, RuntimeError, ValueError) as error:
        print(f'Recovery verification failed ({type(error).__name__}).', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
