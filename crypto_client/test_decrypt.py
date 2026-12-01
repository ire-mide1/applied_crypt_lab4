# Tests the Decrypt AES Key operation: El Gamal decryption of an AES key file
# (client.decrypt_key_text_file) and reading the private key file
# (client.read_private_key). Uses a random test key pair, never a real private
# key, and no network.
# Run: python crypto_client/test_decrypt.py

import base64
import secrets
import tempfile
from pathlib import Path

import client
import elgamal

P = 4294967291
ALPHA = 1000005


def passed(name):
    print("PASS  " + name)


def refused(call, start):
    """call() must raise ClientError whose message starts with `start`."""
    try:
        call()
    except client.ClientError as exc:
        assert str(exc).startswith(start), str(exc)
        return
    raise AssertionError("expected ClientError: " + start)


# test key pair: a is the private key, beta the public key on a certificate
a = secrets.randbelow(P - 2) + 1
beta = pow(ALPHA, a, P)
key_text = "/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU="

# round trip with the real encryption code from elgamal.py
encrypted = elgamal.encrypt_key_text(key_text, beta, P, ALPHA)
assert client.decrypt_key_text_file(encrypted, a, P) == key_text.encode("ascii")
passed("round trip: encrypt_key_text then decrypt gives back the 44 characters")

for _ in range(20):
    text = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    blob = elgamal.encrypt_key_text(text, beta, P, ALPHA)
    assert client.decrypt_key_text_file(blob, a, P) == text.encode("ascii")
passed("round trip: 20 random AES keys")

# a file saved with LF endings (for example by another student's client)
lf = encrypted.replace(b"\r\n", b"\n")
assert client.decrypt_key_text_file(lf, a, P) == key_text.encode("ascii")
passed("LF line endings are accepted")

# known-answer vector from Requirements_v2 section 10, decrypted per group
ks = [1000020, 2000023, 3000026, 4000029, 5000032, 6000035,
      7000038, 8000041, 9000044, 10000047, 11000050]
fixed = elgamal.encrypt_key_text(key_text, beta, P, ALPHA, ks=ks)
assert client.decrypt_key_text_file(fixed, a, P) == key_text.encode("ascii")
passed("fixed ks: decrypts back to the original key")

# wrong private key, damaged or short files
wrong = a + 1 if a + 1 <= P - 2 else a - 1
refused(lambda: client.decrypt_key_text_file(encrypted, wrong, P),
        "The result is not a valid AES key")
lines = encrypted.split(b"\r\n")
refused(lambda: client.decrypt_key_text_file(b"\r\n".join(lines[:10]) + b"\r\n", a, P),
        "The encrypted key file must have 11 lines")
bad = lines[:]
bad[3] = b"not*base64!!"
refused(lambda: client.decrypt_key_text_file(b"\r\n".join(bad), a, P), "Line 4")
passed("wrong private key, 10 lines and a damaged line are refused")

# the private key file
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "key.txt"
    path.write_text(" %d \r\n" % a)
    assert client.read_private_key(path, P) == a
    for text in ("", "abc", "0", str(P - 1), "-5", "12 34"):
        path.write_text(text)
        refused(lambda: client.read_private_key(path, P), "The private key file")
passed("private key file: one number from 1 to p - 2; anything else is refused")

print("\nAll checks passed.")
