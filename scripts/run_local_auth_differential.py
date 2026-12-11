#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the Rust auth slice beside a running disposable upstream reference."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


SESSION_CLIENTS = {
    'electron': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                 'Chrome/142.0.0.0 Safari/537.36 Electron/39.0.0', None),
    'android': ('Fluxer Android/1.0', {'os': 'android'}),
}


def wait_for_port(process, log):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'Rust candidate exited at startup with status {process.returncode}')
        match = re.search(r'listening on 127\.0\.0\.1:([0-9]+)', log.read_text(encoding='utf-8'))
        if match:
            return int(match[1])
        time.sleep(0.1)
    raise RuntimeError('Rust candidate did not report its loopback port within 15 seconds')


def compare(args):
    reference = args.reference_scratch.resolve(strict=True)
    reference_port = int((reference / 'reference.port').read_text(encoding='utf-8'))
    if not 1 <= reference_port <= 65535:
        raise ValueError('invalid reference port')
    seed = json.loads((reference / 'reference-seed.json').read_text(encoding='utf-8'))
    candidate_binary = args.candidate_bin.resolve(strict=True)
    check = Path(__file__).with_name('check_authenticated_flow.py')
    with tempfile.TemporaryDirectory(prefix='fluxer-auth-candidate-') as scratch:
        root = Path(scratch)
        accounts = root / 'accounts.json'
        accounts.write_text(json.dumps([{'profile': seed['profile'], 'password_hash': seed['password_hash']}]),
                            encoding='utf-8')
        log = root / 'candidate.log'
        process_env = {
            **os.environ,
            'FLUXER_DISCOVERY_FILE': str(reference / 'reference-discovery.json'),
            'FLUXER_LOCAL_ACCOUNTS_FILE': str(accounts),
            'FLUXER_LOCAL_SESSIONS_DB': str(root / 'sessions.redb'),
            'FLUXER_RUST_LISTEN': '127.0.0.1:0',
            'FLUXER_LOCAL_TEST_SESSION_LOCATION': 'Stockholm, Stockholm County, Sweden',
        }
        with log.open('w', encoding='utf-8') as output:
            candidate = subprocess.Popen(
                [candidate_binary], cwd=root, env=process_env, stdout=subprocess.DEVNULL, stderr=output,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
            )
            try:
                candidate_port = wait_for_port(candidate, log)
                credentials = {
                    f'FLUXER_{server}_{key}': seed[field]
                    for server in ('REFERENCE', 'CANDIDATE')
                    for key, field in (('LOGIN', 'login'), ('PASSWORD', 'password'))
                }
                prefix = '' if args.unversioned else '/v1'
                selected = [] if args.include_sessions else ['--profile-only']
                if args.client != 'browser':
                    user_agent, properties = SESSION_CLIENTS[args.client]
                    selected += ['--user-agent', user_agent]
                    if properties is not None:
                        encoded = base64.b64encode(json.dumps(properties).encode()).decode()
                        selected += ['--client-properties', encoded]
                return subprocess.run([
                    sys.executable, '-B', check, '--mode', 'login', '--reference-forwarded-loopback', *selected,
                    '--identifier-field', args.identifier_field,
                    '--reference', f'http://127.0.0.1:{reference_port}{prefix}',
                    '--candidate', f'http://127.0.0.1:{candidate_port}{prefix}',
                ], env={**os.environ, **credentials}, check=False, timeout=90).returncode
            finally:
                if candidate.poll() is None:
                    candidate.terminate()
                    try:
                        candidate.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        candidate.kill()
                        candidate.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-scratch', type=Path, required=True)
    parser.add_argument('--candidate-bin', type=Path, required=True)
    parser.add_argument('--identifier-field', choices=('login', 'email'), default='login')
    parser.add_argument('--unversioned', action='store_true')
    parser.add_argument('--include-sessions', action='store_true')
    parser.add_argument('--client', choices=('browser', *SESSION_CLIENTS), default='browser')
    try:
        return compare(parser.parse_args())
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        print(f'FAIL {detail}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
