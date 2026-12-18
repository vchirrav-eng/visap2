"""
Decode a JWT copied out of Wireshark, to show that base64url is encoding, not
encryption. JWTs nested inside it (checkout_jwt, payment_mandate) are decoded too.
The signature is NOT checked.

Run:
    uv run python decode_jwt.py eyJhbGciOiJFUzI1NiIs...
"""

import json
import sys

from common import b64url_decode


def decode(token: str) -> dict:
    header, payload, signature = token.strip().strip('"').split(".")
    body = json.loads(b64url_decode(payload))
    for key, value in body.items():
        if isinstance(value, str) and value.startswith("eyJ") and value.count(".") == 2:
            body[key] = decode(value)
    return {"header": json.loads(b64url_decode(header)), "payload": body, "signature": signature}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for arg in sys.argv[1:]:
        print(json.dumps(decode(arg), indent=2))
