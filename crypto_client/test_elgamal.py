# Tests elgamal.py: the known-answer vector (Requirements v2 section 10 step 3),
# a round trip with a test-only decrypt, and the output format. No network.
# Run: python crypto_client/test_elgamal.py

import base64
import secrets

import elgamal

P = 4294967291
ALPHA = 1000005
BETA = 1034503561                    # mperkin2's public key (spec 13.5)
KEY_TEXT = "/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU="
KS = [1000020, 2000023, 3000026, 4000029, 5000032, 6000035,
      7000038, 8000041, 9000044, 10000047, 11000050]
EXPECTED = [
    "c/q21gFNJ/U=",
    "AHOyOFy1fyM=",
    "Yt7M60LmL7s=",
    "op2sh1CZfEo=",
    "dRtR+pI96iA=",
    "2Ovs9VnPBfg=",
    "fEKa0Idjv+M=",
    "He/ZWaZIAzc=",
    "qU3fD1qEfCc=",
    "KyYhU//tjd8=",
    "HuR0nZNDodo=",
]


def passed(name):
    print("PASS  " + name)


def refused(call, fragment):
    try:
        call()
    except elgamal.ElGamalError as exc:
        assert fragment in str(exc), "got %r, expected %r in it" % (str(exc), fragment)
        return
    raise AssertionError("expected ElGamalError containing %r" % fragment)


def test_only_decrypt(output, a, p):
    """Test-only: delta = sigma^a mod p, x = y2 * delta^-1 mod p, per line.
    Returns the recovered text."""
    text = b""
    for line in output.decode("ascii").split("\r\n")[:-1]:
        raw = base64.b64decode(line, validate=True)
        sigma = int.from_bytes(raw[:4], "big")
        y2 = int.from_bytes(raw[4:], "big")
        delta = pow(sigma, a, p)
        x = y2 * pow(delta, -1, p) % p
        text += x.to_bytes(4, "big")
    return text.decode("ascii")


# ------------------------------------------------------------ known answer
assert len(KEY_TEXT) == 44 and len(KS) == 11 and len(EXPECTED) == 11
out = elgamal.encrypt_key_text(KEY_TEXT, BETA, P, ALPHA, ks=KS)
got = out.decode("ascii").split("\r\n")
assert got[-1] == "" and len(got) == 12, "output is not 11 CRLF-terminated lines"
for i, (line, want) in enumerate(zip(got, EXPECTED), 1):
    assert line == want, "line %d differs: got %r, expected %r" % (i, line, want)
assert out == "".join(line + "\r\n" for line in EXPECTED).encode("ascii")
passed("known answer: the section 10 vector gives exactly the 11 expected lines")

# ---------------------------------------------------------------- format
assert len(out) == 11 * 14 and out.endswith(b"\r\n")
assert out.count(b"\r\n") == 11 and out.count(b"\n") == 11 and out.count(b"\r") == 11
for line in out.decode("ascii").split("\r\n")[:-1]:
    assert len(line) == 12
    raw = base64.b64decode(line, validate=True)
    assert len(raw) == 8 and base64.b64encode(raw).decode() == line
    assert int.from_bytes(raw[:4], "big") < P and int.from_bytes(raw[4:], "big") < P
passed("format: 11 lines of 12 base64 characters, each followed by CRLF, 154 bytes, nothing else")

rand_out = elgamal.encrypt_key_text(KEY_TEXT, BETA, P, ALPHA)
assert len(rand_out) == 154 and rand_out.count(b"\r\n") == 11
assert all(len(line) == 12 for line in rand_out.decode().split("\r\n")[:-1])
passed("format: the same holds with random k")

# ------------------------------------------------------------ round trips
for trial in range(5):
    while True:
        a = secrets.randbelow(P - 2) + 1             # test private key
        beta = pow(ALPHA, a, P)
        if 2 <= beta <= P - 2:
            break
    enc = elgamal.encrypt_key_text(KEY_TEXT, beta, P, ALPHA)
    assert test_only_decrypt(enc, a, P) == KEY_TEXT
passed("round trip: 5 random test private keys recover the original 44 characters")

key2 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
a = 123456789
beta = pow(ALPHA, a, P)
enc = elgamal.encrypt_key_text(key2, beta, P, ALPHA, ks=KS)
assert test_only_decrypt(enc, a, P) == key2
passed("round trip: with the fixed ks and another key text")

# ------------------------------------------------------------------ fresh k
a = 987654321
beta = pow(ALPHA, a, P)
first = elgamal.encrypt_key_text(KEY_TEXT, beta, P, ALPHA)
second = elgamal.encrypt_key_text(KEY_TEXT, beta, P, ALPHA)
assert first != second
assert test_only_decrypt(first, a, P) == test_only_decrypt(second, a, P) == KEY_TEXT
first_lines, second_lines = first.split(b"\r\n"), second.split(b"\r\n")
assert all(x != y for x, y in zip(first_lines[:11], second_lines[:11]))
passed("fresh k: two encryptions of the same key differ (in every line) and both decrypt")

# a group that repeats must not give a repeated line (k is new for every group)
rep = elgamal.encrypt_key_text("AAAA" * 11, beta, P, ALPHA)
assert len(set(rep.split(b"\r\n")[:11])) == 11
passed("fresh k: eleven identical groups still give eleven different lines")

calls = []
real_randbelow = elgamal.secrets.randbelow


def recording_randbelow(n):
    calls.append(n)
    return real_randbelow(n)


elgamal.secrets.randbelow = recording_randbelow
try:
    elgamal.encrypt_key_text(KEY_TEXT, BETA, P, ALPHA)
finally:
    elgamal.secrets.randbelow = real_randbelow
assert calls == [P - 2] * 11
passed("fresh k: random k is drawn once per group, from 0..p-3 plus 1")

for extreme, expected_k in ((0, 1), (P - 3, P - 2)):
    elgamal.secrets.randbelow = lambda n, v=extreme: v
    try:
        assert elgamal.random_k(P) == expected_k
    finally:
        elgamal.secrets.randbelow = real_randbelow
passed("random_k: gives 1 at the low end and p - 2 at the high end")

# ----------------------------------------------------------------- refusals
refused(lambda: elgamal.encrypt_group(b"\xff\xff\xff\xff", BETA, P, ALPHA, 5), "not smaller than p")
refused(lambda: elgamal.encrypt_group(b"\xff\xff\xff\xfb", BETA, P, ALPHA, 5), "not smaller than p")
elgamal.encrypt_group(b"\xff\xff\xff\xfa", BETA, P, ALPHA, 5)         # p - 1 is allowed
refused(lambda: elgamal.encrypt_group(b"abc", BETA, P, ALPHA, 5), "exactly 4 bytes")
refused(lambda: elgamal.encrypt_group(b"abcd", BETA, P, ALPHA, 0), "k must be")
refused(lambda: elgamal.encrypt_group(b"abcd", BETA, P, ALPHA, P - 1), "k must be")
passed("encrypt_group: x >= p, wrong group size and k out of range are refused")

refused(lambda: elgamal.encrypt_key_text(KEY_TEXT[:-1], BETA, P, ALPHA), "exactly 44")
refused(lambda: elgamal.encrypt_key_text(KEY_TEXT + "A", BETA, P, ALPHA), "exactly 44")
refused(lambda: elgamal.encrypt_key_text("é" * 44, BETA, P, ALPHA), "ASCII")
refused(lambda: elgamal.encrypt_key_text(KEY_TEXT, 1, P, ALPHA), "range 2 to p - 2")
refused(lambda: elgamal.encrypt_key_text(KEY_TEXT, P - 1, P, ALPHA), "range 2 to p - 2")
refused(lambda: elgamal.encrypt_key_text(KEY_TEXT, BETA, P, ALPHA, ks=KS[:10]), "exactly 11")
refused(lambda: elgamal.encrypt_key_text(KEY_TEXT, BETA, P, ALPHA, ks=KS[:10] + [0]), "k must be")
assert elgamal.encrypt_key_text(KEY_TEXT.encode("ascii"), BETA, P, ALPHA, ks=KS) == out
passed("encrypt_key_text: wrong length, non-ASCII, beta 1 or p-1 and bad ks are refused; bytes input works")

print("\nAll checks passed.")
