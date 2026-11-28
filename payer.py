"""Canonical PayAI buyer: 402 -> sign EIP-3009 ("USD Coin" domain) -> retry.

Usage: X402_KEY=0x<priv> python3 payer.py https://host/scan '{"domain":"solana.com"}'
"""
import base64, json, os, secrets, sys, time
import httpx
from eth_account import Account

USDC = {"8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e"}
TYPES = {"TransferWithAuthorization": [
    {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}]}

def build_auth(payer, pay_to, amount, lifetime=3600):
    now = int(time.time())
    return {"from": payer, "to": pay_to, "value": str(amount),
            "validAfter": str(now - 600), "validBefore": str(now + lifetime),
            "nonce": "0x" + secrets.token_hex(32)}

def sign(account, auth, chain):
    domain = {"name": "USD Coin", "version": "2", "chainId": int(chain),
              "verifyingContract": USDC[chain].lower()}
    msg = {"from": auth["from"], "to": auth["to"], "value": int(auth["value"]),
           "validAfter": int(auth["validAfter"]), "validBefore": int(auth["validBefore"]),
           "nonce": bytes.fromhex(auth["nonce"][2:])}
    inner = account.key
    sig = Account.sign_typed_data(inner, full_message={
        "types": {"EIP712Domain": [{"name": "name", "type": "string"},
                                   {"name": "version", "type": "string"},
                                   {"name": "chainId", "type": "uint256"},
                                   {"name": "verifyingContract", "type": "address"}], **TYPES},
        "domain": domain, "primaryType": "TransferWithAuthorization", "message": msg},
    ).signature.hex()
    return sig if sig.startswith("0x") else "0x" + sig   # eth_account strips 0x!

def header(account, req, chain):
    auth = build_auth(account.address, req["payTo"], int(req["amount"]))
    payload = {"x402Version": 2, "scheme": "exact", "network": f"eip155:{chain}",
               "payload": {"signature": sign(account, auth, chain), "authorization": auth},
               "accepted": req}
    return base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()

def main():
    account = Account.from_key(os.environ["X402_KEY"])
    url, body = sys.argv[1], json.loads(sys.argv[2])
    with httpx.Client(timeout=90) as c:
        r = c.post(url, json=body)
        if r.status_code != 402:
            print("no payment needed:", r.status_code, r.text[:300]); return
        hdr = r.headers.get("payment-required") or r.headers.get("PAYMENT-REQUIRED")
        cj = json.loads(base64.b64decode(hdr)) if hdr else {}
        acc = next((a for a in cj.get("accepts", []) if isinstance(a, dict)
                    and str(a.get("network", "")).startswith("eip155")), None)
        if not acc:
            print("no EVM option in header:", cj); return
        chain = acc["network"].split(":")[1]
        print("payer:", account.address, "| option:", acc.get("network"), acc.get("amount"), "units")
        hdr = header(account, acc, chain)
        r2 = c.post(url, json=body, headers={"PAYMENT-SIGNATURE": hdr, "X-PAYMENT": hdr})
        print("paid status:", r2.status_code)
        print("PAYMENT-RESPONSE:", (r2.headers.get("PAYMENT-RESPONSE") or "")[:250])
        print(r2.text[:800])

main()
