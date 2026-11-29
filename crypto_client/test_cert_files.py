# Tests the certificate and El Gamal additions to client.py that need no real
# server: Andrew ID validation, output names, the reply cap, the get_certificate
# request and reply handling (over an in-process socket pair, no network), the
# two op_* wrappers, and writing the files as a set in a temporary folder.
# Run: python crypto_client/test_cert_files.py

import base64
import json
import socket
import struct
import tempfile
from pathlib import Path

import certs
import client

HERE = Path(__file__).resolve().parent
FIXTURE = (HERE / "test_data" / "mperkin2_test.cert").read_bytes()
CA = certs.load_ca_info()
P, ALPHA = CA.p, CA.alpha


def passed(name):
    print("PASS  " + name)


def refused(call, message, exc_type=None):
    """Assert that call() raises ClientError with exactly this message."""
    try:
        call()
    except (exc_type or client.ClientError) as exc:
        assert str(exc) == message, "got %r, expected %r" % (str(exc), message)
        return
    raise AssertionError("expected an error: " + message)


# ------------------------------------------------------- Andrew ID and names
ID_MSG = "%s must be 1-32 characters from A-Z a-z 0-9 _ -"
assert client.CERT_USERNAME_RE is certs.CERT_USERNAME_RE
assert client.validate_andrew_id("  mperkin2 \t", "Andrew ID") == "mperkin2"
assert client.validate_andrew_id("MPerkin_2-x", "Andrew ID") == "MPerkin_2-x"     # case kept
assert client.validate_andrew_id("a" * 32, "Andrew ID") == "a" * 32
for bad in ("", "   ", "a" * 33, "m.perkin", "m perkin", "m/perkin", "m\\perkin", "..", "café"):
    refused(lambda: client.validate_andrew_id(bad, "My Andrew ID"), ID_MSG % "My Andrew ID")
assert client.USERNAME_RE.fullmatch("student.01")            # the server username still allows a dot
assert not client.CERT_USERNAME_RE.fullmatch("student.01")
passed("Andrew ID: trimmed, case kept, 1-32 of A-Z a-z 0-9 _ -, no dot; USERNAME_RE unchanged")

folder = Path("out")
assert client.cert_path(folder, "mperkin2") == Path("out/mperkin2.cert")
assert client.encrypted_key_path(folder, "mperkin2", "ioyelaja") == \
    Path("out/mperkin2_ioyelaja_encrypted_AES_key.txt")
assert client.plain_key_path(folder, "mperkin2", "ioyelaja") == \
    Path("out/mperkin2_ioyelaja_plain_AES_key.txt")
assert client.key_set_paths(folder, "a_b", "c") == (
    Path("out/a_b.cert"), Path("out/a_b_c_encrypted_AES_key.txt"), Path("out/a_b_c_plain_AES_key.txt"))
assert not client.plain_key_path(folder, "r", "s").name.endswith("_encrypted_AES_key.txt")
refused(lambda: client.cert_path(folder, "../evil"), ID_MSG % "Andrew ID")
refused(lambda: client.encrypted_key_path(folder, "r", "a/b"), ID_MSG % "My Andrew ID")
refused(lambda: client.plain_key_path(folder, "r.x", "s"), ID_MSG % "Recipient Andrew ID")
passed("names: <id>.cert, <recipient>_<sender>_encrypted_AES_key.txt and _plain_AES_key.txt; "
       "unsafe IDs refused")


# ---------------------------------------- the wire, over an in-process socket pair
def frame(header, payload=b"", declared=None):
    header = dict(header, payload_len=len(payload) if declared is None else declared)
    raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(raw)) + raw + payload


def run_request(reply_frame, call):
    """Run call() with socket.create_connection replaced by one end of a socket
    pair whose other end already holds reply_frame. Returns (outcome, request
    bytes the client sent); outcome is the return value or the exception."""
    ours, theirs = socket.socketpair()
    theirs.sendall(reply_frame)
    theirs.shutdown(socket.SHUT_WR)      # like a server that closes after its reply
    real = client.socket.create_connection
    client.socket.create_connection = lambda address, timeout=None: ours
    try:
        try:
            outcome = call()
        except Exception as exc:
            outcome = exc
    finally:
        client.socket.create_connection = real
    theirs.settimeout(2)
    sent = b""
    while True:
        try:
            chunk = theirs.recv(65536)
        except ConnectionResetError:     # the client closed with reply bytes unread (Windows)
            break
        if not chunk:
            break
        sent += chunk
    theirs.close()
    return outcome, sent


def get_cert(reply_frame, cert_username="mperkin2"):
    return run_request(reply_frame, lambda: client.request_get_certificate(
        "unused.invalid", 1, "student01", cert_username))


# the request goes out exactly as spec 4.1 shows
outcome, sent = get_cert(frame({"type": "certificate_result"}, FIXTURE))
assert outcome == FIXTURE
(hlen,) = struct.unpack(">I", sent[:4])
assert sent[4:] == (b'{"type":"get_certificate","username":"student01","payload_len":0,'
                    b'"cert_username":"mperkin2"}') and hlen == len(sent) - 4
passed("get_certificate: request header has type, username, payload_len 0 and cert_username")

assert outcome == FIXTURE and len(outcome) == 501
passed("get_certificate: the certificate_result payload is returned byte for byte")

outcome, _ = get_cert(frame({"type": "error", "detail": "no certificate for that user"}))
assert outcome is None
passed("get_certificate: 'no certificate for that user' returns None, not an exception")

for detail in ("No certificate for that user", "no certificate for that user ",
               "error processing request", ""):
    outcome, _ = get_cert(frame({"type": "error", "detail": detail}))
    assert isinstance(outcome, client.ServerError) and outcome.detail == detail.strip("\x00"), detail
passed("get_certificate: any other error reply (or a different wording) stays a ServerError")

outcome, _ = get_cert(frame({"type": "certificate_result"}, b"x" * 4096))
assert outcome == b"x" * 4096
outcome, _ = get_cert(frame({"type": "certificate_result"}, b"x" * 4097))
assert isinstance(outcome, client.ClientError) and str(outcome) == client.UNEXPECTED_REPLY
outcome, _ = get_cert(frame({"type": "certificate_result"}, b"", declared=1_000_000))
assert isinstance(outcome, client.ClientError) and str(outcome) == client.UNEXPECTED_REPLY
outcome, _ = get_cert(frame({"type": "certificate_result"}, b"", declared=-1))
assert str(outcome) == client.UNEXPECTED_REPLY
passed("get_certificate: 4,096 bytes allowed; 4,097 and 1,000,000 give 'Unexpected reply from server.'")

outcome, _ = get_cert(frame({"type": "key_result", "key": "x"}))
assert isinstance(outcome, client.ClientError) and str(outcome) == client.UNEXPECTED_REPLY
outcome, _ = get_cert(b"\x00\x00")                                  # connection closes early
assert isinstance(outcome, client.ClientError)
passed("get_certificate: wrong reply type or a short reply is a ClientError")

# a bad Andrew ID is refused before any connection is made
real = client.socket.create_connection


def no_connection(*args, **kwargs):
    raise AssertionError("a connection was opened")


client.socket.create_connection = no_connection
try:
    for bad in ("m.perkin", "", "x" * 33, "a b"):
        refused(lambda: client.request_get_certificate("h", 1, "u", bad), ID_MSG % "Andrew ID")
finally:
    client.socket.create_connection = real
passed("get_certificate: an invalid Andrew ID is refused locally, before connecting")

# the reply cap applies only when asked for: the default limit is unchanged
a, b = socket.socketpair()
b.sendall(frame({"type": "decrypt_result"}, b"y" * 5000))
header, data = client.read_message(a)
assert len(data) == 5000
b.sendall(frame({"type": "decrypt_result"}, b"y" * 5000))
refused(lambda: client.read_message(a, 4096), client.UNEXPECTED_REPLY)
a.close()
b.close()
passed("read_message: default limit is still 1 MiB; max_payload=4096 refuses a larger reply")


# --------------------------------------------------------------- op_* wrappers
def with_fake_fetch(reply, call):
    """Run call() with client.request_get_certificate returning `reply`."""
    real_fetch = client.request_get_certificate
    client.request_get_certificate = lambda *args: reply
    try:
        return call()
    finally:
        client.request_get_certificate = real_fetch


class Recorder:
    """Counts calls to token_bytes and elgamal.encrypt_key_text."""

    def __init__(self):
        self.calls = []

    def __enter__(self):
        self.real_token = client.secrets.token_bytes
        self.real_encrypt = client.elgamal.encrypt_key_text
        client.secrets.token_bytes = lambda n: (self.calls.append("token"), self.real_token(n))[1]
        client.elgamal.encrypt_key_text = lambda *a, **k: (
            self.calls.append("encrypt"), self.real_encrypt(*a, **k))[1]
        return self

    def __exit__(self, *exc):
        client.secrets.token_bytes = self.real_token
        client.elgamal.encrypt_key_text = self.real_encrypt


def op_cert(reply, cert_id="mperkin2"):
    return with_fake_fetch(reply, lambda: client.op_get_certificate(
        "h", 1, "u", cert_id, CA))


cert = op_cert(FIXTURE)
assert isinstance(cert, certs.VerifiedCert) and cert.raw == FIXTURE
assert cert.username == "mperkin2" and cert.public_key == 1034503561
assert op_cert(None) is None
passed("op_get_certificate: the fixture verifies; no certificate gives None")

for tampered, check in ((FIXTURE.replace(b"1034503561", b"1034503562"), "signature"),
                        (FIXTURE.replace(b"\r\n", b"\n"), "format")):
    try:
        op_cert(tampered)
    except certs.CertRejected as exc:
        assert exc.check == check
    else:
        raise AssertionError("tampered certificate accepted")
try:
    op_cert(FIXTURE, cert_id="mperkin3")
except certs.CertRejected as exc:
    assert exc.check == "username"
else:
    raise AssertionError("wrong username accepted")
passed("op_get_certificate: tampered, LF-ending and wrong-username certificates are rejected")


def test_only_decrypt(encrypted, a):
    text = b""
    for line in encrypted.decode("ascii").split("\r\n")[:-1]:
        raw = base64.b64decode(line, validate=True)
        sigma, y2 = int.from_bytes(raw[:4], "big"), int.from_bytes(raw[4:], "big")
        text += (y2 * pow(pow(sigma, a, P), -1, P) % P).to_bytes(4, "big")
    return text.decode("ascii")


with Recorder() as rec:
    assert with_fake_fetch(None, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA)) is None
    for tampered in (FIXTURE.replace(b"1034503561", b"1034503562"), FIXTURE.replace(b"\r\n", b"\n")):
        try:
            with_fake_fetch(tampered, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
        except certs.CertRejected:
            pass
        else:
            raise AssertionError("tampered certificate accepted")
    assert rec.calls == [], "a key was generated before verification passed: %r" % rec.calls
passed("op_encrypt_aes_key: no certificate or a rejected one generates nothing")

with Recorder() as rec:
    result = with_fake_fetch(FIXTURE, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
    assert rec.calls == ["token", "encrypt"]
assert set(result) == {"cert", "plain_key", "encrypted"}
assert result["cert"] == FIXTURE
assert len(result["plain_key"]) == 44 and not result["plain_key"].endswith(b"\n")
assert len(client.decode_key_text(result["plain_key"], "key")) == 32
assert len(result["encrypted"]) == 154 and result["encrypted"].count(b"\r\n") == 11
again = with_fake_fetch(FIXTURE, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
assert again["plain_key"] != result["plain_key"] and again["encrypted"] != result["encrypted"]
passed("op_encrypt_aes_key: verified certificate -> 44-character key and a 154-byte El Gamal file; "
       "every run is new")

# does the El Gamal file really use the certificate's public key, p and alpha?
# (swap in a verifier that returns a public key whose private key the test knows)
test_a = 424242
real_verify = certs.verify_certificate
certs.verify_certificate = lambda data, requested, ca: certs.VerifiedCert(
    username=requested, public_key=pow(ALPHA, test_a, P), raw=data)
try:
    result = with_fake_fetch(FIXTURE, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
finally:
    certs.verify_certificate = real_verify
assert test_only_decrypt(result["encrypted"], test_a) == result["plain_key"].decode("ascii")
passed("op_encrypt_aes_key: the encrypted file decrypts (test-only) to the plain key file's text")

# --------------------------------------------------------- writing as a set
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    def names():
        return sorted(p.name for p in tmp.iterdir())

    # write_certificate: byte for byte, CRLFs untouched
    path = client.write_certificate(cert, tmp)
    assert path == tmp / "mperkin2.cert" and path.read_bytes() == FIXTURE
    assert path.read_bytes().count(b"\r\n") == 6 and len(path.read_bytes()) == 501
    assert names() == ["mperkin2.cert"]
    passed("write_certificate: <id>.cert is the certificate byte for byte, no temporary files left")

    # the whole set
    result = with_fake_fetch(FIXTURE, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
    paths = client.write_aes_key_set(result, "mperkin2", "ioyelaja", tmp)
    assert paths == client.key_set_paths(tmp, "mperkin2", "ioyelaja")
    assert names() == ["mperkin2.cert", "mperkin2_ioyelaja_encrypted_AES_key.txt",
                       "mperkin2_ioyelaja_plain_AES_key.txt"]
    cert_file, enc_file, plain_file = paths
    assert cert_file.read_bytes() == FIXTURE
    assert enc_file.read_bytes() == result["encrypted"] and len(enc_file.read_bytes()) == 154
    plain = plain_file.read_bytes()
    assert plain == result["plain_key"] and len(plain) == 44 and not plain.endswith((b"\n", b"\r"))
    assert client.read_b64_file(plain_file) is not None
    passed("write_aes_key_set: certificate, encrypted key and plain key written; "
           "plain key is 44 characters with no newline")

    # replacing an existing set
    second = with_fake_fetch(FIXTURE, lambda: client.op_encrypt_aes_key("h", 1, "u", "mperkin2", CA))
    client.write_aes_key_set(second, "mperkin2", "ioyelaja", tmp)
    assert plain_file.read_bytes() == second["plain_key"] != plain
    assert enc_file.read_bytes() == second["encrypted"]
    assert len(names()) == 3
    passed("write_aes_key_set: an existing set is replaced as a whole, no backups or temporaries left")

    # failure before anything is replaced: a target folder that does not exist
    before = {p.name: p.read_bytes() for p in tmp.iterdir()}
    items = [(tmp / "mperkin2.cert", b"NEW CERT"),
             (tmp / "mperkin2_ioyelaja_encrypted_AES_key.txt", b"NEW ENC"),
             (tmp / "no_such_folder" / "x.txt", b"NEW PLAIN")]
    try:
        client.write_files_together(items)
    except client.ClientError as exc:
        assert str(exc).startswith("Cannot write x.txt"), str(exc)
    else:
        raise AssertionError("write to a missing folder did not fail")
    assert {p.name: p.read_bytes() for p in tmp.iterdir()} == before
    passed("write_files_together: a failure while writing leaves every existing file untouched")

    # failure while replacing: the third target is a directory; the first two
    # were already replaced and must be put back, a new file must be removed
    (tmp / "blocker").mkdir()
    items = [(tmp / "mperkin2.cert", b"NEW CERT"),               # existing file
             (tmp / "brand_new.txt", b"NEW FILE"),               # did not exist
             (tmp / "blocker", b"NEW")]                          # a directory: replace fails
    try:
        client.write_files_together(items)
    except client.ClientError as exc:
        assert str(exc).startswith("Cannot write blocker"), str(exc)
    else:
        raise AssertionError("replacing a directory did not fail")
    assert (tmp / "mperkin2.cert").read_bytes() == FIXTURE
    assert not (tmp / "brand_new.txt").exists()
    assert (tmp / "blocker").is_dir()
    assert sorted(p.name for p in tmp.iterdir()) == sorted(list(before) + ["blocker"])
    passed("write_files_together: a failure while replacing restores the old files, "
           "removes new ones and leaves no temporaries")

    # all files written, none left over, with a fresh empty folder
    (tmp / "blocker").rmdir()
    client.write_files_together([(tmp / "one.txt", b"1"), (tmp / "two.txt", b"22")])
    assert (tmp / "one.txt").read_bytes() == b"1" and (tmp / "two.txt").read_bytes() == b"22"
    assert not [n for n in names() if n.endswith((".tmp", ".bak"))]
    passed("write_files_together: plain case writes every file and leaves no .tmp or .bak files")

print("\nAll checks passed.")
