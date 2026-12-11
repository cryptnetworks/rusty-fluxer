# SPDX-License-Identifier: AGPL-3.0-or-later
"""Probe synthetic HTTPS from inside the disposable proxy's network namespace."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
import math
import socket
import ssl
import time


def request(context, host, path, host_header=None):
    with socket.create_connection(("127.0.0.1", 8443), timeout=3) as tcp:
        with context.wrap_socket(tcp, server_hostname=host) as tls:
            client = HTTPConnection(host, 8443, timeout=3)
            client.sock = tls
            client.request("GET", path, headers={"Host": host_header or host, "Connection": "close"})
            response = client.getresponse()
            return response.status, response.read()


def check_tls(args):
    context = ssl.create_default_context(cafile=args.certificate)
    status, body = request(context, args.host, "/.well-known/fluxer")
    discovery = json.loads(body)
    public = f"https://{args.host}"
    if status != 200 or discovery["endpoints"]["api_client"] != public:
        raise RuntimeError("The TLS proxy did not serve the expected instance discovery.")
    status, body = request(context, args.host, "/openapi.json")
    if status != 200 or json.loads(body)["servers"][0]["url"] != public + "/v1":
        raise RuntimeError("The TLS proxy did not serve the configured OpenAPI server URI.")
    if request(context, args.host, "/.well-known/fluxer", "other.example.test")[0] != 404:
        raise RuntimeError("A mismatched HTTP Host escaped the named router.")
    if request(context, args.host, "/dashboard/")[0] != 404 or request(context, args.host, "/ping")[0] != 404:
        raise RuntimeError("The dashboard or the proxy health handler is publicly routed.")
    # Disable only client-side hostname matching for this negative check so the
    # server must refuse the unrecognized SNI. The certificate trust check stays on.
    unknown_sni = ssl.create_default_context(cafile=args.certificate)
    unknown_sni.check_hostname = False
    try:
        request(unknown_sni, "other.example.test", "/.well-known/fluxer")
    except ssl.SSLError as error:
        if "UNRECOGNIZED_NAME" not in (error.reason or ""):
            raise
    else:
        raise RuntimeError("The proxy accepted unknown TLS SNI.")
    print(json.dumps({"check_tls": "pass", "discovery_status": 200, "openapi_status": 200,
                      "wrong_host_status": 404, "dashboard_and_ping_status": 404,
                      "unknown_sni": "rejected"}), flush=True)
    return context


def workload(context, host, seconds, rate):
    def fetch(path):
        start = time.monotonic()
        try:
            status, body = request(context, host, path)
            return ((time.monotonic() - start) * 1000, status, len(body), None)
        except (OSError, HTTPException, ValueError) as error:
            return ((time.monotonic() - start) * 1000, None, 0, type(error).__name__)

    start = time.monotonic()
    pending = set()
    skipped = 0
    submitted = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for index in range(seconds * rate):
            time.sleep(max(0, start + index / rate - time.monotonic()))
            pending = {item for item in pending if not item.done()}
            if len(pending) == 4:
                skipped += 1
                continue
            path = "/openapi.json" if index % 8 == 7 else "/.well-known/fluxer"
            future = pool.submit(fetch, path)
            pending.add(future)
            submitted.append(future)
        results = [future.result() for future in submitted]
    time.sleep(max(0, start + seconds - time.monotonic()))
    elapsed = time.monotonic() - start
    good = sorted(latency for latency, status, size, error in results if status == 200 and size and not error)
    return {"offered": seconds * rate, "fulfilled": len(good), "skipped": skipped,
            "errors": len(results) - len(good), "requests_per_second": round(len(good) / elapsed, 3),
            "p95_ms": round(good[math.ceil(0.95 * len(good)) - 1], 3) if good else None,
            "requests": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--workload", action="store_true")
    args = parser.parse_args()
    if not args.host.endswith(".test"):
        parser.error("Use the synthetic .test certificate name.")
    context = check_tls(args)
    result = 0
    if args.workload:
        for name, seconds, rate in (("idle", 10, 0), ("normal", 20, 8), ("burst", 10, 16),
                                    ("sustained", 30, 8), ("recovery", 10, 0)):
            print(json.dumps({"start_phase": name}), flush=True)
            outcome = workload(context, args.host, seconds, rate)
            print(json.dumps({"phase": name, **outcome}), flush=True)
            result |= int(outcome["fulfilled"] != outcome["offered"])
        recovery = request(context, args.host, "/.well-known/fluxer")[0]
        print(json.dumps({"recovery_status": recovery}), flush=True)
        result |= int(recovery != 200)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
