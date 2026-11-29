# Checks the certificate operations against the real server. Run it yourself:
#   python crypto_client/test_real_certs.py
# Asks for the IP, port and username. They are kept only in memory for this
# run, are never saved, and are never printed. Nothing is written to disk.

import sys
from pathlib import Path

import certs
import client

FIXTURE = (Path(__file__).resolve().parent / "test_data" / "mperkin2_test.cert").read_bytes()
NO_CERT_ID = "nocert-test-0"          # allowed characters, not a real Andrew ID

host = input("Server IP: ").strip()
port_text = input("Port [%d]: " % client.DEFAULT_PORT).strip() or str(client.DEFAULT_PORT)
username = input("Username: ").strip()

if not host:
    sys.exit("The server IP cannot be empty.")
if not (port_text.isdigit() and 1 <= int(port_text) <= 65535):
    sys.exit("The port must be a whole number from 1 to 65535.")
if not client.USERNAME_RE.fullmatch(username):
    sys.exit("The username must be 1-32 characters from A-Z a-z 0-9 _ . -")
port = int(port_text)

print()
failures = 0
state = {"ca": None}
TOTAL = 5


def step(name, check):
    """Run one check. check() returns None on success or a failure message."""
    global failures
    try:
        problem = check()
    except certs.CertRejected as exc:
        problem = str(exc)
    except certs.CAFileError as exc:
        problem = "CA file: %s" % exc
    except client.ServerError as exc:
        problem = "server returned an error reply: %s" % (exc.detail or "(no detail)")
    except client.ClientError as exc:
        problem = str(exc)
    except Exception as exc:                 # class name only, never its text
        problem = "unexpected error (%s)" % type(exc).__name__
    if problem is None:
        print("PASS  " + name)
    else:
        failures += 1
        print("FAIL  %s: %s" % (name, problem))


def check_ca():
    state["ca"] = certs.load_ca_info()
    if (state["ca"].p, state["ca"].alpha) != (4294967291, 1000005):
        return "unexpected p or alpha in the CA file"


def check_mperkin2():
    if state["ca"] is None:
        return "skipped: the CA file did not load"
    data = client.request_get_certificate(host, port, username, "mperkin2")
    if data is None:
        return "the server has no certificate for mperkin2"
    cert = certs.verify_certificate(data, "mperkin2", state["ca"])
    if cert.public_key != 1034503561:
        return "verified, but the public key is not 1034503561"
    if data != FIXTURE:
        return ("the certificate verifies but is NOT byte-identical to "
                "test_data/mperkin2_test.cert (%d bytes, fixture is %d)" % (len(data), len(FIXTURE)))


def check_op_get_certificate():
    if state["ca"] is None:
        return "skipped: the CA file did not load"
    cert = client.op_get_certificate(host, port, username, "mperkin2", state["ca"])
    if cert is None:
        return "no certificate returned for mperkin2"
    if cert.raw != FIXTURE:
        return "op_get_certificate returned bytes that differ from the fixture"


def check_no_certificate():
    data = client.request_get_certificate(host, port, username, NO_CERT_ID)
    if data is not None:
        return "expected 'no certificate for that user', got %d bytes" % len(data)


def check_local_refusal():
    try:
        client.request_get_certificate(host, port, username, "m.perkin")
    except client.ClientError:
        return None
    return "a cert_username containing a dot was not refused locally"


step("CA file loads (p = 4294967291, alpha = 1000005)", check_ca)
step("get_certificate for mperkin2 verifies and is byte-identical to the fixture", check_mperkin2)
step("op_get_certificate for mperkin2 returns a VerifiedCert", check_op_get_certificate)
step("get_certificate for %s gives 'no certificate for that user'" % NO_CERT_ID, check_no_certificate)
step("a cert_username with a dot is refused before sending", check_local_refusal)

print()
print("All %d steps passed." % TOTAL if failures == 0 else "%d of %d steps failed." % (failures, TOTAL))
sys.exit(1 if failures else 0)
