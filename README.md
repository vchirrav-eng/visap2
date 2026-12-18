# AP2 (Agent Payments Protocol) v0.2 Demo

A minimal demo of **AP2 v0.2**, the simplest case: one purchase, **human present**.
A **Shopping Agent** buys one coffee maker from a **Merchant agent** and pays with a card held by
the user's **Credential Provider** (their wallet or bank). The agents talk **A2A**
(JSON-RPC 2.0 over HTTP), exactly as in `visa2a`. AP2 adds **signed mandates** on top: proof
that the user approved *this* checkout and *this* payment.

Everything runs over **plain HTTP on 127.0.0.1**, so Wireshark shows every byte.

```
 Shopping Agent                     Merchant agent                  Credential Provider
 shopping_agent.py                  merchant.py :8003             credential_provider.py
                                  (+ payment processor)                     :8004
        ┬                                   ┬                                 ┬
        │ 1. GET agent-card.json            │                                 │
        │── GET ───────────────────────────▶│                                 │
        │────────────────────────────────────── GET ─────────────────────────▶│
        │                                   │                                 │
        │ 2. create checkout                │                                 │
        │── line_items ────────────────────▶│                                 │
        │◀─ checkout_jwt ───────────────────│                                 │
        │                                   │                                 │
     ┌──┴───────────────────────┐           │                                 │
     │ 3. trusted surface: the  │           │                                 │
     │ user approves; it signs  │           │                                 │
     │ the Checkout Mandate and │           │                                 │
     │ the Payment Mandate      │           │                                 │
     │ (no network traffic)     │           │                                 │
     └──┬───────────────────────┘           │                                 │
        │ 4. Payment Mandate                │                                 │
        │────────────────────────────────────── Payment Mandate ─────────────▶│
        │◀───────────────────────────────────── payment token ────────────────│
        │                                   │                                 │
        │ 5. Checkout Mandate               │                                 │
        │    + payment token                │                                 │
        │── both ──────────────────────────▶│                                 │
        │◀─ signed receipts ────────────────│                                 │
        ┴                                   ┴                                 ┴
```

| File | What it is |
|---|---|
| `merchant.py` | Merchant agent (port 8003). Signs the checkout, verifies the Checkout Mandate, and also plays the payment processor role. |
| `credential_provider.py` | The user's wallet (port 8004). Verifies the Payment Mandate and issues a payment token. |
| `shopping_agent.py` | The calling agent, plus the user's trusted surface. Runs the whole purchase and prints every request and response. |
| `common.py` | Plumbing only: keys, ES256 JWTs, hashes, and the small A2A server and client. No AP2 logic. |
| `decode_jwt.py` | Decodes a JWT copied out of Wireshark. |
| `mermaid-simple.txt` | A beginner version of the workflow as a Mermaid diagram, in plain words (price tag, signed notes, voucher). Paste it into mermaid.ai or mermaid.live. |
| `mermaid.txt` | The detailed workflow as a Mermaid sequence diagram, with every message and check. |

---

## 1. Key vocabulary

| Term | Meaning |
|---|---|
| **AP2** | Agent Payments Protocol, an open protocol from Google and partners. It is a *security layer*: it proves an agent was allowed to buy this item and pay this amount. It rides inside a commerce protocol; here, inside A2A messages. |
| **Shopping Agent** | The user's agent. AP2 assumes it is an LLM, so it treats it as a **possible attacker**: the agent carries the mandates, but it cannot forge or change them. |
| **Merchant** | Sells the goods. Signs the checkout and checks the Checkout Mandate. |
| **Credential Provider (CP)** | The user's wallet or bank. Holds the card. Releases a payment token only for a valid Payment Mandate. |
| **Merchant Payment Processor** | Charges the card. In this demo the merchant plays this role too (the spec allows one party to play several roles). |
| **Trusted surface** | A non-agentic screen, for example the wallet app on the user's phone. It shows the user the exact purchase and, after a fingerprint or face check, signs with the user's key. |
| **`checkout_jwt`** | The checkout (items, prices, total), **signed by the merchant**. |
| **Checkout Mandate** | **Signed by the user**: "I approve this checkout." Contains `checkout_jwt` and `checkout_hash`. Type `mandate.checkout.1`. Checked by the merchant. |
| **Payment Mandate** | **Signed by the user**: "I approve paying this amount, to this payee, with this card, for this checkout." Type `mandate.payment.1`. Checked by the CP and the payment processor. |
| **`checkout_hash`** / **`transaction_id`** | `base64url(SHA-256(checkout_jwt))`. The same value appears in both mandates and binds them to one checkout. |
| **Payment token** | The scoped card credential the CP issues: a one-time cryptogram, a 5-minute expiry, and the Payment Mandate inside. |
| **Receipts** | Signed answers to a mandate: a **Checkout Receipt** (merchant) and a **Payment Receipt** (payment processor, or the CP on failure). `status` is `Success` or `Error`; `reference` is the hash of the mandate being answered. |
| **`vct`** | "Verifiable credential type": names the mandate type and version (`mandate.checkout.1`). |
| **Human present** | The user approves the exact checkout. **This demo.** |
| **Human not present** | The user signs *open* mandates with limits (amount range, allowed merchants), and the agent later signs the closed ones on its own. Not in this demo. |

---

## 2. AP2 v0.1 vs v0.2 (where the Intent, Cart and Payment Mandates went)

AP2 v0.1 (September 2025) had three mandates. **v0.2 (April 2026) replaced them** with two
mandate types, each in a *closed* form (one exact purchase) and an *open* form (limits for an
autonomous agent).

| v0.1 | v0.2 |
|---|---|
| **Intent Mandate**: what the user wants; user-signed when the human is not present | **Open** Checkout and Payment Mandates (`mandate.checkout.open.1`, `mandate.payment.open.1`) with **constraints** (allowed merchants, line items, amount range, budget, recurrence) and the agent's key in a `cnf` claim. Human-not-present only. |
| **Cart Mandate**: the cart, signed by the merchant (`merchant_authorization`) | The merchant-signed **`checkout_jwt`**, wrapped in a user-signed **closed Checkout Mandate** (`mandate.checkout.1`) |
| **Payment Mandate**: user-signed, holding a W3C `PaymentResponse` | **Closed Payment Mandate** (`mandate.payment.1`): `transaction_id`, `payee`, `payment_amount` (integer cents), `payment_instrument` |
| (no receipts) | Signed **Checkout Receipt** and **Payment Receipt** |
| Pydantic JSON objects with a signature string | **SD-JWT** (selective disclosure), so each party sees only the fields it needs |
| Defined its own A2A message flow | A security layer *inside* a commerce protocol, designed for UCP (Universal Commerce Protocol) |

The v0.1 models still exist in the AP2 repo (`code/sdk/python/ap2/models/mandate.py`) but the
v0.2 specification and SDK no longer use them.

---

## 3. Setup

Open **three terminals** in this folder (`C:\vasu\code\visap2`).

**Terminal 1: the merchant**
```
uv run python merchant.py
```
**Terminal 2: the credential provider**
```
uv run python credential_provider.py
```
**Terminal 3: the shopping agent**
```
uv run python shopping_agent.py
uv run python shopping_agent.py --pause      # waits for Enter before each step
```

- The first `uv run` installs the one dependency, `cryptography`, because Python's standard
  library has no ECDSA.
- On first run each role creates its signing key in `.keys/` (gitignored). The public halves
  in that folder stand in for **enrollment**: AP2 assumes verifiers already trust the user's and
  each other's keys. To start fresh, stop all three agents, delete `.keys/`, and start again.

> Tip: put the three terminals side by side. Each `-> POST` from the shopping agent has
> a matching `<- POST /a2a` line on a server, followed by the server's verification checks.

---

## 4. What the signatures buy you: tamper demos

AP2 treats the shopping agent as a possible attacker (a hallucinating or prompt-injected LLM).
Two flags make the agent misbehave:

| Run this | What the "compromised" agent does | Who catches it | Result |
|---|---|---|---|
| `uv run python shopping_agent.py --tamper checkout` | Lowers the price inside `checkout_jwt` to $9.99 after the merchant signed it | **Merchant**, in step 5 | `invalid_credential: signature check failed: not signed by 'merchant'` |
| `uv run python shopping_agent.py --tamper payment` | Raises `payment_amount` to $499.99 after the user signed | **Credential provider**, in step 4 | `invalid_credential: signature check failed: not signed by 'user'` |

**What to notice:**
- In `--tamper checkout`, the user *and* the CP both go along (the CP even issues a token for
  $9.99), because neither of them can check the merchant's signature on the price. The merchant
  can, and does.
- Rejections come back as **signed Error receipts**, not JSON-RPC errors. The RPC call worked;
  the *mandate* failed. The task state is `failed`.
- The codes are AP2's: `invalid_credential` (verification failed) and `invalid_mandate`
  (verified, but it does not authorize this action).

---

## 5. Seeing it on the wire (Wireshark)

1. Start Wireshark and capture on the **loopback** interface
   (on Windows: "Adapter for loopback traffic capture", which needs Npcap).
2. Display filter: `tcp.port in {8003, 8004}`. To show only the HTTP messages:
   `http && tcp.port in {8003, 8004}`.
   (`tcp.port == 8003 || tcp.port == 8004` works in every Wireshark version.)
3. Run `shopping_agent.py`.
4. Right-click a POST → **Follow → HTTP Stream**.

You will see 2 GETs (the Agent Cards) and 3 POSTs to `/a2a`:

| # | To | Carries | Answer |
|---|---|---|---|
| 1 | :8003 merchant | `line_items` | `checkout_jwt` |
| 2 | :8004 credential provider | Payment Mandate | payment token |
| 3 | :8003 merchant | Checkout Mandate + payment token | Checkout and Payment Receipts |

**What to notice:**
- Everything is plain JSON. The mandates and tokens are JWT strings:
  `header.payload.signature`, each part base64url. Expand the JSON tree to a string value,
  right-click → **Copy → Value**, then:
  ```
  uv run python decode_jwt.py <paste>
  ```
  Decoding the payment token shows the **card number, expiry and cryptogram** in the clear.
- Signatures give **integrity** (nobody can change the price) and **authenticity** (we know who
  signed). They do **not** give **confidentiality**: anyone on the path reads the card, the items
  and the user's purchase. Production AP2 runs over TLS, and v0.2's SD-JWT selective disclosure
  limits what each party sees.
- Find the `X-A2A-Extensions` header in each POST and its response.
- The JWTs are nested like Russian dolls: `checkout_jwt` inside the Checkout Mandate, and the
  Payment Mandate inside the payment token. That is why the step 5 request is the biggest packet.
- Python's `http.server` answers with HTTP/1.0 and closes the connection, so each exchange is its
  own TCP stream, which makes it easy to follow.

---

## 6. Comparing with A2A (`..\visa2a`) and MCP (`..\vismcp`)

| | MCP (`vismcp`) | A2A (`visa2a`) | AP2 (this folder) |
|---|---|---|---|
| Who talks | app / LLM → tool | agent → agent | agent → merchant, agent → wallet, over A2A |
| Payload | structured arguments | natural-language Message, Task, artifacts | the same A2A Message and Task, with **signed JWTs** in DataParts |
| Trust | the caller trusts the tool's answer | the caller trusts the remote agent | nobody trusts the shopping agent; **every hop verifies signatures** |
| Parties | 2 | 2 | 3 (shopping agent, merchant, credential provider) |

In one line: **A2A lets agents talk; AP2 lets them prove they were allowed to pay.**

---

## 7. AP2 vs ACP (Agentic Commerce Protocol)

ACP is the other main open protocol for agent purchases. It is maintained by **OpenAI and
Stripe**, and its checkout spec is written with ChatGPT as the calling agent. The comparison uses
ACP version `2026-04-17`.

| | AP2 (Google and partners) | ACP (OpenAI and Stripe) |
|---|---|---|
| What it is | A **security layer**: signed mandates that prove the user approved this checkout and this payment | A **checkout API**: merchant REST endpoints for checkout sessions, plus an API for delegated payment tokens |
| Transport | Any commerce protocol; the samples use A2A JSON-RPC (as here); designed for UCP | HTTPS REST (`POST /checkout_sessions`, `POST /checkout_sessions/{id}/complete`, ...), plus an MCP binding |
| How the user's approval is proven | The user **signs** Checkout and Payment Mandates on a trusted surface; every party can verify them | The agent platform is trusted. It authenticates with `Authorization: Bearer` and should sign requests (`Signature` and `Timestamp` headers). No user-signed object |
| Price integrity | The merchant signs the checkout (`checkout_jwt`); a hash binds both mandates to it | The merchant's server holds the authoritative session state; the agent never holds a signed cart |
| Payment credential | The CP issues a token only after verifying the user-signed Payment Mandate | The PSP issues a delegated vault token (`POST /agentic_commerce/delegate_payment`) limited by an **allowance**: `reason: one_time`, `max_amount`, `currency`, `checkout_session_id`, `merchant_id`, `expires_at` |
| Dispute evidence | Mandates and signed receipts, verifiable later by anyone holding the public keys | The protocol defines no user-signed artifact; evidence comes from the merchant's and PSP's own records |
| Payment methods | Method-agnostic: cards in this demo; the AP2 repo also has x402 (stablecoin) samples | Delegated tokens on the merchant's existing PSP: the Delegate Payment API covers cards, and payment handlers add other methods |
| What Wireshark shows | POSTs to one URL (`/a2a`); JWT strings inside JSON-RPC DataParts | A different URL per operation; plain JSON bodies; `API-Version` and `Idempotency-Key` headers required |

In one line: **ACP standardizes how an agent checks out with a merchant; AP2
standardizes how every party can prove the user authorized the checkout and the payment.**
