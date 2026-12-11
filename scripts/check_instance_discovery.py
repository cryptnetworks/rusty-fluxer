#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare Fluxer instance discovery against an isolated upstream deployment."""

import argparse
from email.message import Message
from email.utils import parsedate_to_datetime
import json
import re
import ssl
import sys
from dataclasses import dataclass
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


DISCOVERY_PATHS = ('/.well-known/fluxer', '/v1/.well-known/fluxer')
ORIGIN = 'https://discovery-check.invalid'
STALE_ETAG = '"non-matching-discovery-validator"'
STALE_DATE = 'Thu, 01 Jan 1970 00:00:00 GMT'
ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e\x80-\xff]*"')
OBJECTS = ('endpoints', 'captcha', 'features', 'gif', 'sso', 'registration', 'community',
           'services', 'limits', 'push', 'app_public', 'age_policy')
ENDPOINTS = ('api', 'api_client', 'api_public', 'gateway', 'media', 'static_cdn', 'marketing',
             'admin', 'invite', 'gift', 'webapp')
APP_OBJECTS = ('branding', 'setup', 'legal', 'registration')
CORS_HEADERS = ('Access-Control-Allow-Origin', 'Access-Control-Allow-Credentials',
                'Access-Control-Allow-Methods', 'Access-Control-Allow-Headers',
                'Access-Control-Expose-Headers', 'Access-Control-Max-Age', 'Vary')
# These stamps identify a particular build or an instance's badge catalogue.
VARIABLE_STAMPS = ('version', 'custom_badges_version')


class CheckFailure(ValueError):
    """An observed response did not match the discovery contract."""


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Response:
    status: int
    headers: Message
    body: bytes


def take_response(opener, url, method='GET', headers=None):
    request = Request(url, headers={'Accept': 'application/json', 'Origin': ORIGIN, **(headers or {})}, method=method)
    try:
        result = opener.open(request, timeout=10)
    except HTTPError as error:
        result = error
    with result:
        return Response(result.code, result.headers, result.read())


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def origin_and_suffix(url, schemes=('http', 'https')):
    parsed = urlsplit(url)
    require(parsed.scheme in schemes and parsed.hostname is not None and parsed.username is None,
            f'expected a URL with scheme {" or ".join(schemes)} and no credentials: {url!r}')
    host = parsed.hostname
    if ':' in host:
        host = f'[{host}]'
    port = parsed.port
    default_port = 443 if parsed.scheme in ('https', 'wss') else 80
    if port is not None and port != default_port:
        host = f'{host}:{port}'
    return f'{parsed.scheme}://{host}', parsed


def build_base(value):
    origin, parsed = origin_and_suffix(value)
    require(not parsed.query and not parsed.fragment, 'base URLs cannot include a query or fragment')
    return origin + parsed.path.rstrip('/'), origin


def make_origin_maps(reference_origin, candidate_origin, pairs):
    reference_map, candidate_map = {}, {}
    for index, pair in enumerate((f'{reference_origin}={candidate_origin}', *pairs)):
        left, separator, right = pair.partition('=')
        require(separator and left and right, 'origin maps must use REFERENCE_ORIGIN=CANDIDATE_ORIGIN')
        for raw, side in ((left, reference_map), (right, candidate_map)):
            origin, parsed = origin_and_suffix(raw)
            require(parsed.path in ('', '/') and not parsed.query and not parsed.fragment,
                    'origin maps cannot include paths, queries, or fragments')
            websocket_origin = 'ws' + origin[4:]
            for key, transport in ((origin, 'http'), (websocket_origin, 'ws')):
                require(key not in side, f'duplicate origin map for {key}')
                side[key] = f'{transport}://instance-origin-{index}.invalid'
    return reference_map, candidate_map


def read_document(response):
    require(response.headers.get_content_type() == 'application/json', 'expected a JSON content type')
    document = json.loads(response.body)
    require(isinstance(document, dict), 'expected a JSON object')
    require(type(document.get('api_code_version')) is int, 'api_code_version must be an integer')
    for key in OBJECTS:
        require(isinstance(document.get(key), dict), f'{key} must be an object')
    for key in APP_OBJECTS:
        require(isinstance(document['app_public'].get(key), dict), f'app_public.{key} must be an object')
    endpoints = document['endpoints']
    for key in ENDPOINTS:
        require(isinstance(endpoints.get(key), str), f'endpoints.{key} must be a URL string')
        origin_and_suffix(endpoints[key], ('ws', 'wss') if key == 'gateway' else ('http', 'https'))
    require(endpoints['api'] == endpoints['api_client'], 'endpoints.api must alias endpoints.api_client')
    for key in VARIABLE_STAMPS:
        require(key not in document or isinstance(document[key], str), f'{key} must be a string when present')
    return document


def normalized_document(document, origin_map):
    def normalize(value):
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, str) and value.startswith(('http://', 'https://', 'ws://', 'wss://')):
            try:
                origin, parsed = origin_and_suffix(value, ('http', 'https', 'ws', 'wss'))
            except ValueError:
                return value
            if origin in origin_map:
                return origin_map[origin] + parsed._replace(scheme='', netloc='').geturl()
        return value

    return normalize({key: '<instance-specific>' if key in VARIABLE_STAMPS else value
                      for key, value in document.items()})


def first_difference(expected, actual, path='$'):
    if type(expected) is not type(actual):
        return f'{path} has type {type(actual).__name__}, expected {type(expected).__name__}'
    if isinstance(expected, dict):
        absent = sorted(expected.keys() - actual.keys())
        extra = sorted(actual.keys() - expected.keys())
        if absent or extra:
            return f'{path} has missing keys {absent!r} and extra keys {extra!r}'
        for key, value in expected.items():
            difference = first_difference(value, actual[key], f'{path}.{key}')
            if difference:
                return difference
    elif isinstance(expected, list):
        if len(expected) != len(actual):
            return f'{path} has {len(actual)} entries, expected {len(expected)}'
        for index, (left, right) in enumerate(zip(expected, actual)):
            difference = first_difference(left, right, f'{path}[{index}]')
            if difference:
                return difference
    elif expected != actual:
        return f'{path} is {actual!r}, expected {expected!r}'
    return None


def header_tokens(response, name):
    return frozenset(token.strip().lower() for line in response.headers.get_all(name, ())
                     for token in line.split(',') if token.strip())


def capture(opener, url, route_only):
    response = take_response(opener, url)
    require(response.status == 200, f'GET returned {response.status}, expected 200')
    document = read_document(response)
    etag = response.headers.get('ETag', '')
    modified = response.headers.get('Last-Modified', '')
    require(ETAG.fullmatch(etag), 'GET did not return a valid ETag')
    try:
        valid_date = parsedate_to_datetime(modified).tzinfo is not None
    except ValueError:
        valid_date = False
    require(valid_date, 'GET did not return a valid Last-Modified date')

    cases = (
        ('GET', 'unconditional', {}, 200),
        ('HEAD', 'unconditional', {}, 200),
        ('GET', 'matching ETag', {'If-None-Match': etag}, 304),
        ('GET', 'matching date', {'If-Modified-Since': modified}, 304),
        ('GET', 'stale ETag', {'If-None-Match': STALE_ETAG}, 200),
        ('GET', 'stale date', {'If-Modified-Since': STALE_DATE}, 200),
    )
    if not route_only:
        cases += (
            ('GET', 'weak ETag', {'If-None-Match': 'W/' + etag.removeprefix('W/')}, None),
            ('GET', 'ETag list', {'If-None-Match': f'{STALE_ETAG}, {etag}'}, None),
            ('GET', 'wildcard ETag', {'If-None-Match': '*'}, None),
            ('GET', 'ETag precedence', {'If-None-Match': STALE_ETAG, 'If-Modified-Since': modified}, None),
            ('HEAD', 'matching ETag', {'If-None-Match': etag}, None),
            ('OPTIONS', 'preflight', {'Access-Control-Request-Method': 'GET',
                                      'Access-Control-Request-Headers': 'If-None-Match, If-Modified-Since'}, None),
            ('POST', 'unsupported method', {}, None),
        )

    observations = {}
    for method, label, headers, expected in cases:
        name = f'{method} {label}'
        result = response if name == 'GET unconditional' else take_response(opener, url, method, headers)
        if expected is not None:
            require(result.status == expected, f'{name} returned {result.status}, expected {expected}')
        if method in ('GET', 'HEAD'):
            require(result.status in (200, 304), f'{name} returned unexpected status {result.status}')
            require(result.headers.get('ETag') == etag, f'{name} changed or omitted the ETag')
            require(result.headers.get('Last-Modified') == modified, f'{name} changed or omitted Last-Modified')
            require(header_tokens(result, 'Access-Control-Allow-Origin') == {'*'}, f'{name} must allow any origin')
        if method == 'HEAD' or result.status in (204, 304):
            require(not result.body, f'{name} unexpectedly returned a body')
        elif method == 'GET':
            require(read_document(result) == document, f'{name} returned a changed discovery document')
        if method == 'OPTIONS':
            require(200 <= result.status < 300, f'{name} returned {result.status}')
            require(header_tokens(result, 'Access-Control-Allow-Origin') == {'*'}, f'{name} must allow any origin')
            methods = header_tokens(result, 'Access-Control-Allow-Methods')
            require('get' in methods or '*' in methods, f'{name} must allow GET')
            allowed = header_tokens(result, 'Access-Control-Allow-Headers')
            require({'if-none-match', 'if-modified-since'} <= allowed or '*' in allowed,
                    f'{name} must allow both conditional request headers')
        if method == 'POST':
            require(result.status in (404, 405), f'{name} returned {result.status}, expected 404 or 405')

        observations[name] = [result.status]
        if not route_only:
            observations[name].extend(tuple(sorted(header_tokens(result, header))) for header in CORS_HEADERS)
            observations[name].append(tuple(sorted(header_tokens(result, 'Allow'))))
            observations[name].append(tuple(sorted(header_tokens(result, 'Cache-Control'))))
            observations[name].append(result.headers.get_content_type() if result.headers.get('Content-Type') else None)

    return document, observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, help='base URL of the pinned upstream test deployment')
    parser.add_argument('--candidate', required=True, help='base URL of the candidate test deployment')
    parser.add_argument('--path', action='append', help='discovery path to check, repeat to override the defaults')
    parser.add_argument('--origin-map', action='append', default=[], metavar='REFERENCE=CANDIDATE',
                        help='pair of additional fixture origins to treat as equivalent, repeat as needed')
    parser.add_argument('--ca-file', help='PEM trust bundle for private HTTPS fixtures')
    parser.add_argument('--route-only', action='store_true', help='check GET, HEAD, conditional replies, and payload; '
                        'skip preflight and other middleware parity')
    args = parser.parse_args()
    try:
        reference_base, reference_origin = build_base(args.reference)
        candidate_base, candidate_origin = build_base(args.candidate)
        reference_map, candidate_map = make_origin_maps(reference_origin, candidate_origin, args.origin_map)
        context = ssl.create_default_context(cafile=args.ca_file)
        opener = build_opener(RejectRedirect(), HTTPSHandler(context=context))
        for path in args.path or DISCOVERY_PATHS:
            require(path.startswith('/') and not path.startswith('//') and '?' not in path and '#' not in path,
                    'discovery paths must begin with a single slash and omit queries and fragments')
            results = []
            for name, base in (('reference', reference_base), ('candidate', candidate_base)):
                try:
                    results.append(capture(opener, base + path, args.route_only))
                except (OSError, ValueError) as error:
                    raise CheckFailure(f'{name} {path}: {error}') from error
            (reference, reference_behavior), (candidate, candidate_behavior) = results
            difference = first_difference(normalized_document(reference, reference_map),
                                          normalized_document(candidate, candidate_map))
            require(difference is None, f'{path} payload mismatch: {difference}')
            for case, expected in reference_behavior.items():
                headers = ('status', *CORS_HEADERS, 'Allow', 'Cache-Control', 'Content-Type')
                for header, old, new in zip(headers, expected, candidate_behavior[case]):
                    require(old == new, f'{path} {case} {header} is {new!r}, expected {old!r}')
            scope = 'route behavior' if args.route_only else 'strict HTTP behavior'
            print(f'PASS {path} ({scope} and discovery payload)')
    except (OSError, ValueError) as error:
        print(f'FAIL {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
