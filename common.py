"""
Shared plumbing for the AP2 demo. There is no AP2 logic in here: the AP2 steps
live in merchant.py, credential_provider.py and shopping_agent.py.

  - one ES256 key pair per role, kept in .keys/
  - JWT signing and verification (ES256 = ECDSA on curve P-256 with SHA-256)
  - base64url(SHA-256) hashes, which AP2 uses to bind objects together
  - a tiny A2A server and client: JSON-RPC 2.0 "message/send" over plain HTTP
"""

import base64
import datetime
import hashlib
import itertools
import json
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


# A2A extension URI that AP2 agents advertise in their Agent Card and that
# clients activate with the X-A2A-Extensions HTTP header.
AP2_EXTENSION = "https://github.com/google-agentic-commerce/ap2/v1"

# DataPart keys the AP2 v0.2 samples use to carry the two mandates.
CHECKOUT_MANDATE_KEY = "ap2.mandates.CheckoutMandateSdJwt"
PAYMENT_MANDATE_KEY = "ap2.mandates.PaymentMandateSdJwt"

MERCHANT_URL = "http://127.0.0.1:8003"
CREDENTIAL_PROVIDER_URL = "http://127.0.0.1:8004"

KEY_DIR = Path(__file__).parent / ".keys"


# ---- Keys -------------------------------------------------------------------
def private_key(name: str):
    """Load this role's signing key. Create it, and publish its public half, on first use."""
    KEY_DIR.mkdir(exist_ok=True)
    path = KEY_DIR / f"{name}.pem"
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    (KEY_DIR / f"{name}.pub.pem").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return key


def public_key(name: str):
    """Load another role's PUBLIC key. Real AP2 gets these from enrollment or a trust list."""
    path = KEY_DIR / f"{name}.pub.pem"
    if not path.exists():
        raise VerificationError("invalid_credential", f"no public key enrolled for '{name}'")
    return serialization.load_pem_public_key(path.read_bytes())


# ---- base64url, hashes, JWTs ------------------------------------------------
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_b64url(text: str) -> str:
    """base64url(SHA-256(text)). AP2 uses this for checkout_hash, transaction_id and receipt references."""
    return b64url(hashlib.sha256(text.encode()).digest())


def sign_jwt(payload: dict, key, kid: str) -> str:
    """Return a compact JWS: base64url(header).base64url(payload).base64url(signature)."""
    header = {"alg": "ES256", "typ": "JWT", "kid": kid}
    signing_input = (
        f"{b64url(json.dumps(header, separators=(',', ':')).encode())}."
        f"{b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    )
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def decode_jwt(token: str) -> dict:
    """Read a JWT's payload WITHOUT checking the signature. For display only."""
    return json.loads(b64url_decode(token.split(".")[1]))


class VerificationError(Exception):
    """A mandate or token failed a check. `code` is one of the AP2 receipt error codes."""

    def __init__(self, code: str, description: str):
        super().__init__(description)
        self.code = code
        self.description = description


def check(condition: bool, code: str, description: str):
    if not condition:
        raise VerificationError(code, description)


def verify_jwt(token: str, signer: str, audience: str | None = None) -> dict:
    """Check the ES256 signature against `signer`'s public key, then exp and aud. Return the payload."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        sig = b64url_decode(sig_b64)
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        public_key(signer).verify(der, f"{header_b64}.{payload_b64}".encode(), ec.ECDSA(hashes.SHA256()))
        payload = json.loads(b64url_decode(payload_b64))
        if not isinstance(payload, dict):
            raise ValueError("payload is not a JSON object")
    except (ValueError, TypeError, AttributeError, InvalidSignature):
        raise VerificationError("invalid_credential", f"signature check failed: not signed by '{signer}'")
    check(payload.get("exp", time.time() + 1) > time.time(), "invalid_credential", "expired")
    if audience is not None:
        check(payload.get("aud") == audience, "invalid_credential", f"aud is not '{audience}'")
    return payload


# ---- Money and display ------------------------------------------------------
def checkout_total(checkout: dict) -> int:
    """The checkout's grand total, in minor units (4999 = $49.99)."""
    return next(t["amount"] for t in checkout["totals"] if t["type"] == "total")


def money(minor_units: int) -> str:
    return f"${minor_units / 100:,.2f}"


def shorten(value, limit: int = 120):
    """Copy of a JSON value with long strings (JWTs) cut short, for printing."""
    if isinstance(value, dict):
        return {k: shorten(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [shorten(v, limit) for v in value]
    if isinstance(value, str) and len(value) > limit:
        return f"{value[:60]}...({len(value)} chars)"
    return value


def show(role: str, label: str, value):
    print(f"[{role}] {label}\n{json.dumps(shorten(value), indent=2)}\n")


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ---- A2A server -------------------------------------------------------------
class RpcError(Exception):
    """Raise inside a message handler to send a JSON-RPC error instead of a Task."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def rpc_error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def task(message: dict, state: str, artifacts: dict) -> dict:
    """Build the A2A Task returned by message/send. `artifacts` maps artifact name -> data."""
    return {
        "kind": "task",
        "id": str(uuid.uuid4()),
        "contextId": message.get("contextId") or str(uuid.uuid4()),
        "status": {"state": state, "timestamp": now_iso()},
        "artifacts": [
            {"artifactId": str(uuid.uuid4()), "name": name, "parts": [{"kind": "data", "data": data}]}
            for name, data in artifacts.items()
        ],
    }


def serve(role: str, port: int, agent_card: dict, on_message):
    """Run an A2A agent on 127.0.0.1:port.

    GET  /.well-known/agent-card.json -> agent_card
    POST /a2a  JSON-RPC message/send  -> on_message(message, data), where `data`
                                          merges every DataPart in the message
    """

    def dispatch(request) -> dict:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return rpc_error(None, -32600, "Invalid Request: jsonrpc must be '2.0'")
        req_id = request.get("id")
        if request.get("method") != "message/send":
            return rpc_error(req_id, -32601, f"Method not found: {request.get('method')}")
        message = (request.get("params") or {}).get("message")
        if not isinstance(message, dict) or message.get("role") != "user":
            return rpc_error(req_id, -32602, "Invalid params: 'message' with role 'user' is required")
        data = {}
        for part in message.get("parts", []):
            if part.get("kind") == "data":
                data.update(part.get("data") or {})
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": on_message(message, data)}
        except RpcError as err:
            return rpc_error(req_id, err.code, str(err))
        except Exception as err:  # keep hand-written curl requests from killing the connection
            return rpc_error(req_id, -32603, f"Internal error: {err!r}")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/.well-known/agent-card.json":
                self.send_error(404, "Not Found")
                return
            print(f"[{role}] <- GET {self.path}")
            self._reply(200, agent_card)

        def do_POST(self):
            if self.path != "/a2a":
                self.send_error(404, "Not Found")
                return
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            try:
                request = json.loads(raw)
            except json.JSONDecodeError:
                self._reply(400, rpc_error(None, -32700, "Parse error"))
                return
            method = request.get("method") if isinstance(request, dict) else None
            print(f"[{role}] <- POST /a2a {method}")
            self._reply(200, dispatch(request))

        def _reply(self, status: int, obj: dict):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if AP2_EXTENSION in self.headers.get("X-A2A-Extensions", ""):
                self.send_header("X-A2A-Extensions", AP2_EXTENSION)  # confirm the extension is active
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[{role}] A2A agent on http://127.0.0.1:{port}")
    print(f"[{role}] Agent Card: http://127.0.0.1:{port}/.well-known/agent-card.json")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


# ---- A2A client -------------------------------------------------------------
_request_ids = itertools.count(1)


def get_agent_card(role: str, base_url: str) -> dict:
    url = f"{base_url}/.well-known/agent-card.json"
    print(f"[{role}] -> GET {url}")
    with urllib.request.urlopen(url) as resp:
        card = json.loads(resp.read().decode())
    show(role, "<- Agent Card", card)
    return card


def send_message(role: str, url: str, text: str, data: dict, context_id: str) -> dict:
    """Send one A2A message (a TextPart plus a DataPart) and return the Task from the result."""
    payload = {
        "jsonrpc": "2.0",
        "id": next(_request_ids),
        "method": "message/send",
        "params": {
            "message": {
                "kind": "message",
                "role": "user",
                "messageId": str(uuid.uuid4()),
                "contextId": context_id,
                "parts": [{"kind": "text", "text": text}, {"kind": "data", "data": data}],
            }
        },
    }
    show(role, f"-> POST {url}", payload)
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-A2A-Extensions": AP2_EXTENSION},
        method="POST",
    )
    with urllib.request.urlopen(request) as resp:
        response = json.loads(resp.read().decode())
    show(role, "<-", response)
    if "error" in response:
        raise SystemExit(f"[{role}] JSON-RPC error: {response['error']}")
    return response["result"]


def artifact_data(task_: dict) -> dict:
    """Merge the DataParts of every artifact in a Task into one dict."""
    data = {}
    for artifact in task_.get("artifacts", []):
        for part in artifact.get("parts", []):
            if part.get("kind") == "data":
                data.update(part["data"])
    return data
