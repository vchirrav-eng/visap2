"""
AP2 Credential Provider: an A2A server (JSON-RPC 2.0 over HTTP) on 127.0.0.1:8004.

The Credential Provider (CP) is the user's wallet, for example their bank or a
wallet app. It holds the card. It hands out a payment token only after it has
verified a Payment Mandate that the user signed on a trusted surface.

  {"ap2.mandates.PaymentMandateSdJwt": ...}  -> payment token: a CP-signed JWT that
                                                carries the Payment Mandate and a
                                                one-time card credential

Run:
    uv run python credential_provider.py
"""

import base64
import secrets
import time
import uuid

from common import (
    AP2_EXTENSION,
    CREDENTIAL_PROVIDER_URL,
    PAYMENT_MANDATE_KEY,
    RpcError,
    VerificationError,
    check,
    money,
    private_key,
    serve,
    sha256_b64url,
    sign_jwt,
    task,
    verify_jwt,
)


PORT = 8004
ROLE = "credential-provider"
KID = "credential-provider-key-1"
CP_ID = "credential_provider_1"
SIGNING_KEY = private_key("credential_provider")

# The user's wallet. 4111 1111 1111 1111 is the standard Visa TEST number.
WALLET = {
    "card_1": {"number": "4111111111111111", "expiry": "12/2030"},
}


AGENT_CARD = {
    "protocolVersion": "0.3.0",
    "name": "Demo Credential Provider",
    "description": "Holds the user's payment cards and issues payment tokens against "
                   "user-signed AP2 Payment Mandates.",
    "url": f"{CREDENTIAL_PROVIDER_URL}/a2a",
    "preferredTransport": "JSONRPC",
    "version": "1.0.0",
    "capabilities": {
        "streaming": False,
        "pushNotifications": False,
        "extensions": [
            {"uri": AP2_EXTENSION, "description": "Supports the Agent Payments Protocol.", "required": True}
        ],
    },
    "defaultInputModes": ["application/json"],
    "defaultOutputModes": ["application/json"],
    "skills": [
        {
            "id": "issue_payment_token",
            "name": "Issue payment token",
            "description": "Verifies a user-signed AP2 Payment Mandate and returns a payment token "
                           "scoped to that mandate.",
            "tags": ["ap2", "payment", "credentials"],
        }
    ],
}


def ok(text: str):
    print(f"[{ROLE}]   ok   {text}")


def issue_payment_token(message: dict, data: dict) -> dict:
    mandate_jwt = data.get(PAYMENT_MANDATE_KEY, "")
    try:
        mandate = verify_jwt(mandate_jwt, signer="user", audience="credential-provider")
        ok("Payment Mandate is signed by the user and addressed to the credential provider")
        check(mandate.get("vct") == "mandate.payment.1", "invalid_mandate", "vct is not mandate.payment.1")
        instrument_id = (mandate.get("payment_instrument") or {}).get("id")
        card = WALLET.get(instrument_id)
        check(card is not None, "invalid_mandate", f"payment instrument {instrument_id!r} is not in this wallet")
        ok(f"instrument {instrument_id} is in the user's wallet")
        amount = (mandate.get("payment_amount") or {}).get("amount")
        check(isinstance(amount, int) and amount > 0, "invalid_mandate", "payment_amount must be a positive integer")
    except VerificationError as err:
        # AP2: on failure the CP returns a signed Payment Receipt that carries the error.
        print(f"[{ROLE}]   FAIL {err.code}: {err.description}")
        error_receipt = sign_jwt({
            "status": "Error",
            "iss": CP_ID,
            "iat": int(time.time()),
            "reference": sha256_b64url(mandate_jwt),
            "payment_id": f"pay_{uuid.uuid4().hex[:12]}",
            "error": err.code,
            "error_description": err.description,
        }, SIGNING_KEY, KID)
        return task(message, "failed", {"payment_receipt": {"payment_receipt": error_receipt}})

    # The token is scoped: it carries the Payment Mandate (so the payment processor
    # can check what the user approved), a one-time cryptogram and a 5-minute expiry.
    now = int(time.time())
    token = sign_jwt({
        "iss": CP_ID,
        "aud": "merchant",
        "iat": now,
        "exp": now + 300,
        "payment_mandate": mandate_jwt,
        "card": {
            "type": "network_token",
            "number": card["number"],
            "expiry": card["expiry"],
            "cryptogram": base64.b64encode(secrets.token_bytes(20)).decode(),
        },
    }, SIGNING_KEY, KID)
    print(f"[{ROLE}] -> payment token for {money(amount)}, valid 5 minutes")
    return task(message, "completed", {"payment_token": {"payment_token": token}})


def on_message(message: dict, data: dict) -> dict:
    if PAYMENT_MANDATE_KEY in data:
        return issue_payment_token(message, data)
    raise RpcError(-32602, f"Invalid params: expected '{PAYMENT_MANDATE_KEY}' in a DataPart")


if __name__ == "__main__":
    serve(ROLE, PORT, AGENT_CARD, on_message)
