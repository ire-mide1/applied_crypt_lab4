# Tests certs.py: CA file parsing and the five certificate checks, against the
# spec section 13.5 certificate. No network.
# Run: python crypto_client/test_certs.py

import base64
import dataclasses
import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import certs

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "test_data" / "mperkin2_test.cert"
REAL_CA_FILE = HERE.parent / certs.CA_FILE_NAME

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def passed(name):
    print("PASS  " + name)


def rejected(data, check, requested="mperkin2", ca=None):
    """Assert that verify_certificate rejects data at exactly this check."""
    ca = ca or CA
    try:
        certs.verify_certificate(data, requested, ca)
    except certs.CertRejected as exc:
        assert exc.check == check, "failed %r (%s), expected %r" % (exc.check, exc.reason, check)
        return exc
    raise AssertionError("certificate was accepted, expected %r to fail" % check)


def ca_error(path, fragment):
    try:
        certs.load_ca_info(path)
    except certs.CAFileError as exc:
        assert fragment in str(exc), "got %r, expected %r in it" % (str(exc), fragment)
        return
    raise AssertionError("CA file was accepted, expected an error with %r" % fragment)


# ============================================================ 1. CA file parsing
CA = certs.load_ca_info(REAL_CA_FILE)
assert CA.p == 4294967291 and CA.alpha == 1000005
assert isinstance(CA.public_key, rsa.RSAPublicKey) and CA.public_key.key_size == 2048
passed("CA file: p = 4294967291, alpha = 1000005, 2048-bit RSA key")

assert certs.default_ca_path() == REAL_CA_FILE and REAL_CA_FILE.is_file()
here = os.getcwd()
with tempfile.TemporaryDirectory() as tmp:
    try:
        os.chdir(tmp)
        assert certs.default_ca_path() == REAL_CA_FILE
        assert certs.load_ca_info().p == 4294967291
    finally:
        os.chdir(here)
passed("CA file: found from the script location, not the working directory")

real_text = REAL_CA_FILE.read_text(encoding="utf-8")
pem_start = real_text.index("-----BEGIN PUBLIC KEY-----")
pem_end = real_text.index("-----END PUBLIC KEY-----") + len("-----END PUBLIC KEY-----")
PEM = real_text[pem_start:pem_end]

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    def write(name, text):
        path = tmp / name
        path.write_bytes(text.encode("utf-8"))
        return path

    body = "junk line\np = 4294967291\nalpha = 1000005\nCA public RSA key = \n%s\n" % PEM
    stray = write("stray.txt", body + "\nC:\\some\\stray\\path\\line\n")
    assert certs.load_ca_info(stray).p == 4294967291
    crlf = write("crlf.txt", (body + "stray tail").replace("\n", "\r\n"))
    info = certs.load_ca_info(crlf)
    assert info.alpha == 1000005 and info.public_key.key_size == 2048
    passed("CA file: prose, label and stray trailing line are ignored; CRLF file works")

    ca_error(tmp / "missing.txt", "Cannot read CA file missing.txt")
    ca_error(write("nop.txt", body.replace("p = 4294967291\n", "")), "'p = <number>'")
    ca_error(write("noalpha.txt", body.replace("alpha = 1000005\n", "")), "'alpha = <number>'")
    ca_error(write("dupp.txt", body + "p = 7\n"), "'p = <number>'")
    ca_error(write("nopem.txt", "p = 5\nalpha = 2\n"), "PUBLIC KEY block")
    ca_error(write("badpem.txt", body.replace("MIIBIjAN", "AAAAAAAA", 1)), "cannot be loaded")
    ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    ca_error(write("ec.txt", "p = 5\nalpha = 2\n" + ec_pem), "not an RSA key")
    nontext = tmp / "binary.txt"
    nontext.write_bytes(b"\xff\xfe\x00p = 5")
    ca_error(nontext, "is not text")
    passed("CA file: missing file, missing or duplicated p/alpha, no PEM, bad PEM, "
           "non-RSA key and non-text file are refused")

# ======================================================= 2. certificate checks
DATA = FIXTURE.read_bytes()
assert len(DATA) == 501 and DATA.count(b"\r\n") == 6 and DATA.count(b"\n") == 6, \
    "fixture is not 501 bytes with CRLF after every line"
LINES = DATA.split(b"\r\n")                      # six lines and a trailing b""
assert len(LINES) == 7 and LINES[6] == b"" and len(LINES[5]) == 344
SIGNED_LEN = len(DATA) - 346                     # lines 1 to 5 with their CRLFs
assert SIGNED_LEN == 155


def join(lines):
    return b"\r\n".join(lines)


def with_line(index, new):
    lines = list(LINES)
    lines[index] = new
    return join(lines)


def with_char(line_index, char_index, new):
    line = LINES[line_index]
    return with_line(line_index, line[:char_index] + new + line[char_index + 1:])


verified = certs.verify_certificate(DATA, "mperkin2", CA)
assert verified.username == "mperkin2" and verified.public_key == 1034503561
assert verified.raw == DATA
passed("fixture: the unmodified certificate verifies (all five checks)")

parsed = certs.parse_certificate(DATA)
assert (parsed.p, parsed.alpha, parsed.username, parsed.public_key) == \
    (4294967291, 1000005, "mperkin2", 1034503561)
assert parsed.signed == DATA[:SIGNED_LEN] and len(parsed.signature) == 256
assert str(certs.CertRejected("signature", "x")) == "Certificate REJECTED (signature): x"
passed("fixture: parsed values, signed bytes are lines 1-5 with CRLF, 256-byte signature")

# ---- any single changed character of lines 1 to 5 is rejected
count = {"format": 0, "signature": 0}
for li in range(5):
    for ci in range(len(LINES[li])):
        new = b"X" if LINES[li][ci:ci + 1] != b"X" else b"Y"
        try:
            certs.verify_certificate(with_char(li, ci, new), "mperkin2", CA)
        except certs.CertRejected as exc:
            assert exc.check in count, exc.check
            count[exc.check] += 1
        else:
            raise AssertionError("changing line %d char %d was accepted" % (li + 1, ci))
assert count["format"] + count["signature"] == 145          # 145 characters on lines 1-5 (CRLFs excluded)
passed("changing any one character of lines 1-5 is rejected (%d at format, %d at signature)"
       % (count["format"], count["signature"]))

# ---- specific cases: format
for li, pattern in ((0, b"="), (1, b"="), (2, b"="), (3, b"=")):
    rejected(with_char(li, LINES[li].index(pattern), b":"), "format")
passed("format: '=' changed in each of lines 1-4")

for li in (0, 1, 3):
    start = LINES[li].index(b"= ") + 2
    rejected(with_char(li, start, b"x"), "format")
    rejected(with_char(li, len(LINES[li]) - 1, b"x"), "format")
passed("format: a digit turned into a letter in lines 1, 2 and 4")

rejected(with_line(0, LINES[0] + b" "), "format")
rejected(with_line(0, LINES[0].replace(b" = ", b"  = ")), "format")
rejected(with_line(0, LINES[0].replace(b" = ", b" =")), "format")
rejected(with_line(0, LINES[0].replace(b"= 4", b"= 04")), "format")
rejected(with_line(0, LINES[0].replace(b"= 4", b"= +4")), "format")
rejected(with_line(1, LINES[1].replace(b"1000005", b"1_000005")), "format")
rejected(with_line(3, LINES[3].replace(b"= 1", b"= 01")), "format")
rejected(with_line(2, b"username = mperkin.2"), "format")
rejected(with_line(2, b"username = "), "format")
rejected(with_line(2, b"username = " + b"a" * 33), "format")
passed("format: extra or missing spaces, leading zero, sign, underscore, bad username, trailing space")

rejected(with_line(4, b"-" * 39), "format")
rejected(with_line(4, b"-" * 41), "format")
rejected(with_line(4, b"-" * 20 + b"=" + b"-" * 19), "format")      # count kept at 40
rejected(with_line(4, b"-" * 39 + b"="), "format")
passed("format: hyphen line with 39, 41 hyphens, and 40 characters with one hyphen replaced by '='")

lf = DATA.replace(b"\r\n", b"\n")
assert len(lf) == 495
rejected(lf, "format")
rejected(DATA[:-2], "format")                                       # no final CRLF
rejected(DATA + b"\r\n", "format")                                  # blank seventh line
rejected(DATA + b"x", "format")
rejected(join(LINES[:3] + [b""] + LINES[3:]), "format")             # blank line inside
rejected(join(LINES[:5]), "format")                                 # five lines only
rejected(b"", "format")
rejected(with_char(0, 5, b"\r"), "format")                          # bare CR inside a line
rejected(with_char(0, 5, b"\n"), "format")                          # bare LF inside a line
rejected(with_char(0, 5, "é".encode("utf-8")), "format")       # not ASCII
passed("format: LF endings, missing final CRLF, extra or blank lines, bare CR/LF, non-ASCII")

line6 = LINES[5]
raw_sig = base64.b64decode(line6)
rejected(with_line(5, base64.b64encode(raw_sig[:255])), "format")       # 255 bytes
rejected(with_line(5, base64.b64encode(raw_sig + b"\x00")), "format")   # 257 bytes
rejected(with_line(5, b""), "format")
rejected(with_line(5, line6.replace(b"+", b"-", 1)), "format")          # URL-safe character
rejected(with_line(5, line6[:100] + b" " + line6[100:]), "format")      # space inside
last = line6[:-2][-1:]                                                  # last real character
noncanon = line6[:-3] + B64[B64.index(last.decode()) | 1].encode() + b"=="
assert noncanon != line6 and base64.b64decode(noncanon) == raw_sig      # same bytes, other text
rejected(with_line(5, noncanon), "format")
passed("format: signature line with 255 or 257 bytes, empty, URL-safe, spaces, non-canonical base64")

# ---- specific cases: signature
for li in (0, 1, 3):
    start = LINES[li].index(b"= ") + 2
    for ci in range(start, len(LINES[li])):
        old = LINES[li][ci:ci + 1]
        new = b"1" if old != b"1" else b"2"
        rejected(with_char(li, ci, new), "signature")
passed("signature: any digit of lines 1, 2 and 4 changed to another digit")

for ci in range(len(b"username = "), len(LINES[2])):
    old = LINES[2][ci:ci + 1]
    new = b"a" if old != b"a" else b"b"
    rejected(with_char(2, ci, new), "signature")
passed("signature: any character of the username changed to another valid one")

for ci in range(len(line6) - 2):                  # all but the two '=' padding characters
    old = line6[ci:ci + 1]
    new = b"A" if old != b"A" else b"B"
    exc = None
    try:
        certs.verify_certificate(with_char(5, ci, new), "mperkin2", CA)
    except certs.CertRejected as e:
        exc = e
    assert exc is not None and exc.check in ("format", "signature"), ci
rejected(with_char(5, len(line6) - 1, b"A"), "format")                  # padding changed
passed("signature line: changing any one character is rejected (format or signature)")

other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
rejected(DATA, "signature", ca=dataclasses.replace(CA, public_key=other_key))
passed("signature: a certificate does not verify under a different CA key")

# ---- check 3: username
exc = rejected(DATA, "username", requested="mperkin3")
assert "mperkin2" in exc.reason and "mperkin3" in exc.reason
rejected(DATA, "username", requested="Mperkin2")
rejected(DATA, "username", requested="mperkin")
passed("username: a different or differently-cased requested ID fails check 3")

# ---- check 4: parameters (the signature still passes, so this check is reached)
rejected(DATA, "parameters", ca=dataclasses.replace(CA, p=4294967279))
rejected(DATA, "parameters", ca=dataclasses.replace(CA, alpha=1000007))
passed("parameters: p or alpha different from the pre-installed values fails check 4")

# ---- check 5: range, tested directly (a forged certificate would need the CA private key)
P = CA.p
for bad in (-1, 0, 1, P - 1, P, P + 1, 2 * P):
    try:
        certs.check_public_key_range(bad, P)
    except certs.CertRejected as e:
        assert e.check == "public key range"
    else:
        raise AssertionError("public key %d was accepted" % bad)
for good in (2, 3, 1034503561, P - 3, P - 2):
    certs.check_public_key_range(good, P)
passed("public key range: 1 and p-1 (and anything outside 2..p-2) fail; 2 and p-2 pass")

# ---- order of checks: the first failure is the one reported
bad_everything = with_line(2, b"username = other")           # signature fails first
rejected(bad_everything, "signature", requested="mperkin3", ca=dataclasses.replace(CA, p=7))
rejected(DATA, "username", requested="mperkin3", ca=dataclasses.replace(CA, p=7))
passed("order: format, then signature, then username, then parameters")

print("\nAll checks passed.")
