"""
AP2 Shopping Agent: an A2A client that buys one coffee maker with the
human-present ("direct") flow of AP2 v0.2.

  1. GET the two Agent Cards              -> discovery; check both speak AP2
  2. message/send -> merchant             : create a checkout -> merchant-signed checkout_jwt
  3. (no network) trusted surface         : the user approves; sign Checkout + Payment Mandates
  4. message/send -> credential provider  : Payment Mandate -> payment token
  5. message/send -> merchant             : Checkout Mandate + payment token -> signed receipts

The trusted surface (step 3) lives in this file only to keep the demo small. In a
real deployment it is a separate, non-agentic app, for example the wallet on the
user's phone, and the agent never holds the user's signing key.

Run (after starting merchant.py and credential_provider.py):
    uv run python shopping_agent.py
    uv run python shopping_agent.py --pause            # wait for Enter before each step
    uv run python shopping_agent.py --tamper checkout  # agent lowers the price after the merchant signed it
    uv run python shopping_agent.py --tamper payment   # agent raises the amount after the user signed it
"""

import argparse
import json
import time
import uuid

from common import (
    AP2_EXTENSION,
    CHECKOUT_MANDATE_KEY,
    CREDENTIAL_PROVIDER_URL,
    MERCHANT_URL,
    PAYMENT_MANDATE_KEY,
    artifact_data,
    b64url,
    b64url_decode,
    checkout_total,
    decode_jwt,
    get_agent_card,
    money,
    private_key,
    send_message,
    sha256_b64url,
    show,
    sign_jwt,
)


ROLE = "shopping-agent"

# What the user asked for. (Searching the catalog is left out of this demo.)
WANTED = [{"item": {"id": "coffee_maker_1"}, "quantity": 1}]

# The card the user picked from their wallet earlier. Only a reference: the
# agent never sees the card number. (Listing the wallet is left out of this demo.)
INSTRUMENT = {"id": "card_1", "type": "card", "description": "Visa ending 1111"}

PAUSE = False


def step(number: int, title: str):
    print("=" * 78)
    print(f"[{ROLE}] STEP {number}: {title}")
    print("=" * 78)
    if PAUSE:
        input("(press Enter to continue)")


def show_jwt(label: str, token: str):
    header, payload, _ = token.split(".")
    show(ROLE, f"{label}: a JWT, {len(token)} characters on the wire. Decoded:", {
        "header": json.loads(b64url_decode(header)),
        "payload": json.loads(b64url_decode(payload)),
    })


def require_ap2(card: dict):
    extensions = [e["uri"] for e in card.get("capabilities", {}).get("extensions", [])]
    if AP2_EXTENSION not in extensions:
        raise SystemExit(f"[{ROLE}] {card['name']} does not support AP2")
    print(f"[{ROLE}] == {card['name']} supports AP2 ({AP2_EXTENSION})\n")


def tamper(token: str, change) -> str:
    """What a compromised agent might try: edit a signed JWT's payload but keep the old signature."""
    header, _, signature = token.split(".")
    payload = decode_jwt(token)
    change(payload)
    return f"{header}.{b64url(json.dumps(payload, separators=(',', ':')).encode())}.{signature}"


# ---- The trusted surface: shows the user what they buy, then signs ----------
def trusted_surface(checkout_jwt: str) -> tuple[str, str]:
    user_key = private_key("user")  # the user's key never leaves the trusted surface
    checkout = decode_jwt(checkout_jwt)
    total = checkout_total(checkout)

    print("    +------------- Trusted surface: please confirm -------------+")
    print(f"    | Merchant : {checkout['merchant']['name']:<47}|")
    for li in checkout["line_items"]:
        line = f"{li['quantity']} x {li['item']['title']}  {money(li['item']['price'])}"
        print(f"    | Item     : {line:<47}|")
    print(f"    | Total    : {money(total) + ' ' + checkout['currency']:<47}|")
    print(f"    | Pay with : {INSTRUMENT['description']:<47}|")
    print("    +-----------------------------------------------------------+")
    print(f"[{ROLE}] user approved (simulated fingerprint). Signing both mandates with the user's key.\n")

    now = int(time.time())
    checkout_hash = sha256_b64url(checkout_jwt)  # binds both mandates to this exact checkout

    checkout_mandate = sign_jwt({
        "vct": "mandate.checkout.1",
        "checkout_jwt": checkout_jwt,
        "checkout_hash": checkout_hash,
        "aud": "merchant",
        "iat": now,
        "exp": now + 600,
    }, user_key, "user-key-1")

    payment_mandate = sign_jwt({
        "vct": "mandate.payment.1",
        "transaction_id": checkout_hash,
        "payee": checkout["merchant"],
        "payment_amount": {"amount": total, "currency": checkout["currency"]},
        "payment_instrument": INSTRUMENT,
        "aud": "credential-provider",
        "iat": now,
        "exp": now + 600,
    }, user_key, "user-key-1")

    return checkout_mandate, payment_mandate


def finish(text: str):
    print("=" * 78)
    print(f"[{ROLE}] == {text}")
    print("=" * 78)


def main():
    global PAUSE
    parser = argparse.ArgumentParser(description="AP2 human-present purchase")
    parser.add_argument("--pause", action="store_true", help="wait for Enter before each step")
    parser.add_argument("--tamper", choices=["checkout", "payment"],
                        help="act like a compromised agent and edit a signed object")
    args = parser.parse_args()
    PAUSE = args.pause
    private_key("user")  # enroll the user's key before any verifier needs it
    context_id = str(uuid.uuid4())  # one A2A context for the whole purchase

    step(1, "Discovery: read both Agent Cards")
    merchant = get_agent_card(ROLE, MERCHANT_URL)
    require_ap2(merchant)
    credential_provider = get_agent_card(ROLE, CREDENTIAL_PROVIDER_URL)
    require_ap2(credential_provider)

    step(2, "Ask the merchant for a checkout")
    result = send_message(ROLE, merchant["url"], "Create a checkout for these items.",
                          {"line_items": WANTED}, context_id)
    checkout_jwt = artifact_data(result)["checkout_jwt"]
    show_jwt("checkout_jwt, signed by the MERCHANT", checkout_jwt)

    if args.tamper == "checkout":
        def lower_price(checkout):
            for li in checkout["line_items"]:
                li["item"]["price"] = 999
                li["totals"] = [{"type": "subtotal", "amount": 999}, {"type": "total", "amount": 999}]
            checkout["totals"] = [{"type": "subtotal", "amount": 999}, {"type": "total", "amount": 999}]
        checkout_jwt = tamper(checkout_jwt, lower_price)
        print(f"[{ROLE}] !! TAMPER: changed the price inside checkout_jwt to $9.99 and kept the "
              f"merchant's signature\n")

    step(3, "Trusted surface: the user reviews the purchase and signs two mandates")
    checkout_mandate, payment_mandate = trusted_surface(checkout_jwt)
    show_jwt("Checkout Mandate, signed by the USER", checkout_mandate)
    show_jwt("Payment Mandate, signed by the USER", payment_mandate)

    if args.tamper == "payment":
        def raise_amount(mandate):
            mandate["payment_amount"]["amount"] = 49999
        payment_mandate = tamper(payment_mandate, raise_amount)
        print(f"[{ROLE}] !! TAMPER: changed payment_amount to $499.99 after the user signed, and "
              f"kept the user's signature\n")

    step(4, "Send the Payment Mandate to the Credential Provider for a payment token")
    result = send_message(ROLE, credential_provider["url"],
                          "Verify this Payment Mandate and issue a payment token.",
                          {PAYMENT_MANDATE_KEY: payment_mandate}, context_id)
    data = artifact_data(result)
    if result["status"]["state"] != "completed":
        show_jwt("Payment Receipt, signed by the CREDENTIAL PROVIDER", data["payment_receipt"])
        receipt = decode_jwt(data["payment_receipt"])
        finish(f"purchase REJECTED by the credential provider: {receipt['error']}: {receipt['error_description']}")
        return
    payment_token = data["payment_token"]
    show_jwt("payment token, signed by the CREDENTIAL PROVIDER", payment_token)

    step(5, "Complete the checkout: Checkout Mandate + payment token to the merchant")
    result = send_message(ROLE, merchant["url"], "Complete the checkout.",
                          {CHECKOUT_MANDATE_KEY: checkout_mandate, "payment_token": payment_token},
                          context_id)
    data = artifact_data(result)
    show_jwt("Checkout Receipt, signed by the MERCHANT", data["checkout_receipt"])
    if "payment_receipt" in data:
        show_jwt("Payment Receipt, signed by the MERCHANT (payment processor role)", data["payment_receipt"])

    receipt = decode_jwt(data["checkout_receipt"])
    if receipt["status"] == "Success":
        finish(f"purchase completed: order {receipt['order_id']}, "
               f"paid {money(checkout_total(decode_jwt(checkout_jwt)))}")
    else:
        finish(f"purchase REJECTED by the merchant: {receipt['error']}: {receipt['error_description']}")


if __name__ == "__main__":
    main()
