# Verify a delivery from Hookwarden (Standard Webhooks). Python 3.9+, standard library only.
# Use the RAW request body bytes (e.g. Flask: request.get_data(); Django: request.body).
import base64
import hashlib
import hmac
import time


def verify_hookwarden(headers, raw_body: bytes, secret: str, now=None, tolerance=300) -> bool:
    msg_id = headers.get("webhook-id")
    ts = headers.get("webhook-timestamp")
    sigs = headers.get("webhook-signature")
    if not (msg_id and ts and sigs) or not ts.isdigit():
        return False
    if abs((time.time() if now is None else now) - int(ts)) > tolerance:
        return False  # replay protection
    if secret.startswith("whsec_"):
        key = base64.b64decode(secret[len("whsec_"):])
    else:
        key = secret.encode()
    expected = hmac.new(key, f"{msg_id}.{ts}.".encode() + raw_body, hashlib.sha256).digest()
    for part in sigs.split(" "):
        if part.startswith("v1,"):
            try:
                got = base64.b64decode(part[3:], validate=True)
            except ValueError:
                continue
            if hmac.compare_digest(got, expected):
                return True
    return False


if __name__ == "__main__":  # self-test against the shared vector
    import json
    import pathlib

    v = json.loads((pathlib.Path(__file__).parent / "vector.json").read_text())
    body = v["body"].encode()
    assert verify_hookwarden(v["headers"], body, v["secret"], now=v["now"])
    assert not verify_hookwarden(v["headers"], body + b" ", v["secret"], now=v["now"])
    assert not verify_hookwarden(v["headers"], body, v["secret"], now=v["now"] + 3600)
    print("ok")
