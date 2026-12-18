"""
AP2 Merchant agent: an A2A server (JSON-RPC 2.0 over HTTP) on 127.0.0.1:8003.

AP2 lets one party play several roles. This agent plays two:
  Merchant                    - builds the checkout and signs it (checkout_jwt), then
                                verifies the user-signed Checkout Mandate
  Merchant Payment Processor  - verifies the payment token from the Credential Provider
                                and the user-signed Payment Mandate inside it, then
                                charges the card (simulated)

What it does depends on the data the Shopping Agent sends in message/send:
  {"line_items": [...]}                                   -> create_checkout
  {"ap2.mandates.CheckoutMandateSdJwt": ...,
   "payment_token": ...}                                  -> complete_checkout

Run:
    uv run python merchant.py
"""

import time
import uuid

from common import (
    AP2_EXTENSION,
    CHECKOUT_MANDATE_KEY,
    MERCHANT_URL,
    RpcError,
    VerificationError,
    check,
    checkout_total,
    money,
    private_key,
    serve,
    sha256_b64url,
    sign_jwt,
    task,
    verify_jwt,
)


PORT = 8003
ROLE = "merchant"
KID = "merchant-key-1"
SIGNING_KEY = private_key("merchant")

MERCHANT = {"id": "merchant_1", "name": "Demo Merchant", "website": "https://demo-merchant.example"}

# Prices are integers in minor units (cents), as in AP2 and UCP: 4999 = $49.99.
CATALOG = {
    "coffee_maker_1": {"id": "coffee_maker_1", "title": "Drip Coffee Maker", "price": 4999},
}

CHECKOUTS = {}  # checkout id -> {"checkout": {...}, "status": "ready_for_complete" | "completed"}


AGENT_CARD = {
    "protocolVersion": "0.3.0",
    "name": "Demo Merchant Agent",
    "description": "Sells coffee makers and takes payment with AP2 mandates.",
    "url": f"{MERCHANT_URL}/a2a",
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
            "id": "create_checkout",
            "name": "Create checkout",
            "description": "Builds a checkout for the requested line items and returns it as a "
                           "merchant-signed JWT (checkout_jwt).",
            "tags": ["ap2", "checkout"],
        },
        {
            "id": "complete_checkout",
            "name": "Complete checkout",
            "description": "Verifies an AP2 Checkout Mandate and a payment token, charges the card "
                           "and returns signed Checkout and Payment Receipts.",
            "tags": ["ap2", "payment"],
        },
    ],
}


def ok(text: str):
    print(f"[{ROLE}]   ok   {text}")


def receipt(mandate_jwt: str, error: VerificationError | None = None, **fields) -> str:
    """A signed AP2 receipt. `reference` is the hash of the mandate it answers."""
    body = {
        "status": "Error" if error else "Success",
        "iss": MERCHANT["id"],
        "iat": int(time.time()),
        "reference": sha256_b64url(mandate_jwt),
        **fields,
    }
    if error:
        body |= {"error": error.code, "error_description": error.description}
    return sign_jwt(body, SIGNING_KEY, KID)


# ---- Skill 1: create a checkout and sign it ---------------------------------
def create_checkout(message: dict, data: dict) -> dict:
    line_items = []
    for n, wanted in enumerate(data["line_items"]):
        item = CATALOG.get(wanted.get("item", {}).get("id"))
        quantity = wanted.get("quantity", 1)
        if item is None or not isinstance(quantity, int) or quantity < 1:
            raise RpcError(-32602, f"Invalid params: unknown item or bad quantity in {wanted}")
        amount = item["price"] * quantity
        line_items.append({
            "id": f"li_{n}",
            "item": item,
            "quantity": quantity,
            "totals": [{"type": "subtotal", "amount": amount}, {"type": "total", "amount": amount}],
        })
    total = sum(li["totals"][-1]["amount"] for li in line_items)

    # The checkout object (UCP shape). AP2 does not care what is inside, only that
    # the merchant signs it, so nobody can change items or prices afterwards.
    checkout = {
        "id": f"chk_{uuid.uuid4().hex[:12]}",
        "merchant": MERCHANT,
        "line_items": line_items,
        "status": "ready_for_complete",
        "currency": "USD",
        "totals": [{"type": "subtotal", "amount": total}, {"type": "total", "amount": total}],
        "links": [{"type": "terms_of_service", "url": "https://demo-merchant.example/tos"}],
    }
    checkout_jwt = sign_jwt(checkout, SIGNING_KEY, KID)
    CHECKOUTS[checkout["id"]] = {"checkout": checkout, "status": "ready_for_complete"}
    print(f"[{ROLE}] -> checkout {checkout['id']} for {money(total)}, signed as checkout_jwt")
    return task(message, "completed", {"checkout": {"checkout_jwt": checkout_jwt}})


# ---- Skill 2: verify the mandates, charge, return receipts ------------------
def complete_checkout(message: dict, data: dict) -> dict:
    checkout_mandate_jwt = data.get(CHECKOUT_MANDATE_KEY, "")
    payment_token = data.get("payment_token", "")

    # Merchant role: verify the Checkout Mandate.
    try:
        mandate = verify_jwt(checkout_mandate_jwt, signer="user", audience="merchant")
        ok("Checkout Mandate is signed by the user and addressed to the merchant")
        check(mandate.get("vct") == "mandate.checkout.1", "invalid_mandate", "vct is not mandate.checkout.1")
        checkout = verify_jwt(mandate.get("checkout_jwt", ""), signer="merchant")
        ok("checkout_jwt inside it carries MY signature, so items and prices are unchanged")
        check(sha256_b64url(mandate["checkout_jwt"]) == mandate.get("checkout_hash"),
              "invalid_mandate", "checkout_hash does not match checkout_jwt")
        ok("checkout_hash = SHA-256 of checkout_jwt")
        record = CHECKOUTS.get(checkout.get("id"))
        check(record is not None and record["status"] == "ready_for_complete",
              "invalid_mandate", "checkout is unknown or already completed")
        ok(f"checkout {checkout['id']} is open")
    except VerificationError as err:
        print(f"[{ROLE}]   FAIL {err.code}: {err.description}")
        return task(message, "failed", {"checkout_receipt": {"checkout_receipt": receipt(checkout_mandate_jwt, err)}})

    # Merchant Payment Processor role: verify the payment token and the Payment Mandate in it.
    total = checkout_total(checkout)
    payment_id = f"pay_{uuid.uuid4().hex[:12]}"
    payment_mandate_jwt = ""
    try:
        credential = verify_jwt(payment_token, signer="credential_provider", audience="merchant")
        ok("payment token is signed by the Credential Provider")
        payment_mandate_jwt = credential.get("payment_mandate", "")
        payment_mandate = verify_jwt(payment_mandate_jwt, signer="user")
        ok("Payment Mandate inside the token is signed by the user")
        check(payment_mandate.get("vct") == "mandate.payment.1", "invalid_mandate", "vct is not mandate.payment.1")
        check(payment_mandate.get("transaction_id") == mandate["checkout_hash"],
              "invalid_mandate", "Payment Mandate is for a different checkout")
        ok("transaction_id = checkout_hash, so the payment is bound to this checkout")
        check(payment_mandate.get("payment_amount") == {"amount": total, "currency": checkout["currency"]},
              "invalid_mandate", "payment_amount does not match the checkout total")
        check((payment_mandate.get("payee") or {}).get("id") == MERCHANT["id"],
              "invalid_mandate", "payee is not this merchant")
        ok(f"amount {money(total)} and payee match")
    except VerificationError as err:
        print(f"[{ROLE}]   FAIL {err.code}: {err.description}")
        return task(message, "failed", {
            "checkout_receipt": {"checkout_receipt": receipt(checkout_mandate_jwt, err)},
            "payment_receipt": {"payment_receipt": receipt(payment_mandate_jwt, err, payment_id=payment_id)},
        })

    card = credential["card"]
    print(f"[{ROLE}] charging card ending {card['number'][-4:]} for {money(total)} (simulated authorization)")
    record["status"] = "completed"
    order_id = f"ord_{uuid.uuid4().hex[:12]}"
    print(f"[{ROLE}] -> order {order_id} completed, returning signed receipts")
    return task(message, "completed", {
        "checkout_receipt": {"checkout_receipt": receipt(checkout_mandate_jwt, order_id=order_id)},
        "payment_receipt": {"payment_receipt": receipt(
            payment_mandate_jwt,
            payment_id=payment_id,
            psp_confirmation_id=f"psp_{uuid.uuid4().hex[:12]}",
            network_confirmation_id=f"net_{uuid.uuid4().hex[:12]}",
        )},
    })


def on_message(message: dict, data: dict) -> dict:
    if CHECKOUT_MANDATE_KEY in data:
        return complete_checkout(message, data)
    if "line_items" in data:
        return create_checkout(message, data)
    raise RpcError(-32602, f"Invalid params: expected 'line_items' or '{CHECKOUT_MANDATE_KEY}' in a DataPart")


if __name__ == "__main__":
    serve(ROLE, PORT, AGENT_CARD, on_message)
