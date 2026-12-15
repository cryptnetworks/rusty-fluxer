# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the actual SMTP transport with a temporary implicit TLS loopback sink."""
import email.policy
import json
import logging
import secrets
import socket
import ssl
import subprocess
import tempfile
from email.parser import BytesParser
from pathlib import Path

from aiosmtpd.controller import Controller

HERE = Path(__file__).resolve().parent
SENDER = "verify@example.invalid"
RECIPIENT = "member@example.invalid"
ORIGIN = "https://app.example.invalid"


class Capture:
    def __init__(self):
        self.count = 0
        self.rejected = 0
        self.token = secrets.token_urlsafe(48)

    async def handle_RCPT(self, server, session, envelope, address, options):
        if address != RECIPIENT:
            self.rejected += 1
            return "550 Recipient unavailable"
        envelope.rcpt_tos.append(address)
        return "250 Accepted"

    async def handle_DATA(self, server, session, envelope):
        message = BytesParser(policy=email.policy.default).parsebytes(envelope.content)
        if (envelope.mail_from != SENDER or envelope.rcpt_tos != [RECIPIENT]
                or message["To"] != RECIPIENT or message["From"] != SENDER
                or message.get_content().strip().splitlines()[-1] != ORIGIN + "/verify#token=" + self.token):
            return "554 Unexpected verification message"
        self.count += 1
        return "250 Captured"


def main():
    logging.disable(logging.CRITICAL)
    capture = Capture()
    with tempfile.TemporaryDirectory() as directory:
        key, cert = (Path(directory) / name for name in ("key", "cert"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
                       stderr=subprocess.DEVNULL, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = Controller(capture, hostname="127.0.0.1", port=port, ssl_context=context)
        server.start()
        try:
            for recipient, trust, expected in [(RECIPIENT, False, 1), ("absent@example.invalid", True, 1),
                                               (RECIPIENT, True, 0)]:
                config = dict(host="127.0.0.1", port=port, sender=SENDER, origin=ORIGIN)
                if trust:
                    config["ca"] = cert.read_text()
                config_file = Path(directory) / "sender.json"
                config_file.write_text(json.dumps(config))
                config_file.chmod(0o600)
                result = subprocess.run(["node", "send.cjs", config_file], cwd=HERE,
                                        input=json.dumps(dict(recipient=recipient, token=capture.token)),
                                        capture_output=True, text=True, timeout=20)
                expected_error = "Verification delivery not confirmed\n" if expected else ""
                if result.returncode != expected or result.stdout or result.stderr != expected_error:
                    raise RuntimeError("Unexpected transport status or output")

            if (capture.count, capture.rejected) != (1, 1):
                raise RuntimeError("Unexpected capture totals")
        finally:
            server.stop()
    print("TLS trust failure, recipient rejection, single accepted envelope and fragment verified")


if __name__ == "__main__":
    main()
