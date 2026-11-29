# CA file parsing and certificate verification (spec section 13, Requirements
# v2 sections 3 and 5). No network, no GUI, no El Gamal.
#
# Checks, in order, each raising CertRejected with the check's name:
#   format, signature, username, parameters, public key range

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CA_FILE_NAME = "Pre_installed_CA_information.txt"
# Andrew ID / certificate username: no dot (spec 4.1 and 13.1).
CERT_USERNAME_RE = re.compile(r"[A-Za-z0-9_\-]{1,32}")

# names of the five checks, as shown to the user
CHECK_FORMAT = "format"
CHECK_SIGNATURE = "signature"
CHECK_USERNAME = "username"
CHECK_PARAMETERS = "parameters"
CHECK_RANGE = "public key range"

SIGNATURE_LEN = 256              # 2048-bit RSA key
PSS_SALT_LEN = 32
HYPHEN_LINE = "-" * 40

_NUMBER = r"(0|[1-9][0-9]*)"     # decimal digits only, no sign, no leading zero
_P_RE = re.compile(r"prime number basis = " + _NUMBER)
_ALPHA_RE = re.compile(r"primitive element = " + _NUMBER)
_USERNAME_LINE_RE = re.compile(r"username = ([A-Za-z0-9_\-]{1,32})")
_KEY_RE = re.compile(r"user public key = " + _NUMBER)

_PEM_RE = re.compile(r"-----BEGIN PUBLIC KEY-----\n.*?-----END PUBLIC KEY-----", re.DOTALL)


# --------------------------------------------------------------- exceptions
class CAFileError(Exception):
    """The CA file is missing or unusable. The message is safe to show."""


class CertRejected(Exception):
    """A certificate failed a check. `check` is one of the CHECK_* names."""

    def __init__(self, check, reason):
        super().__init__("Certificate REJECTED (%s): %s" % (check, reason))
        self.check = check
        self.reason = reason


# --------------------------------------------------------------------- types
@dataclass(frozen=True)
class CAInfo:
    p: int
    alpha: int
    public_key: object           # an RSA public key object


@dataclass(frozen=True)
class ParsedCert:
    p: int
    alpha: int
    username: str
    public_key: int
    signed: bytes                # lines 1 to 5, each followed by CRLF, as received
    signature: bytes


@dataclass(frozen=True)
class VerifiedCert:
    """Only verify_certificate creates one: all five checks have passed."""
    username: str
    public_key: int              # beta
    raw: bytes                   # the certificate exactly as received


# ------------------------------------------------------------------ CA file
def default_ca_path():
    """The CA file in the parent folder of this script, whatever the working
    directory is."""
    return Path(__file__).resolve().parent.parent / CA_FILE_NAME


def _one_integer(text, name, file_name):
    found = re.findall(r"^" + name + r" = ([0-9]+)[ \t]*$", text, re.MULTILINE)
    if len(found) != 1:
        raise CAFileError("%s: expected exactly one '%s = <number>' line, found %d."
                          % (file_name, name, len(found)))
    return int(found[0])


def load_ca_info(path=None):
    """Read p, alpha and the RSA public key. Everything else in the file is
    ignored. Raises CAFileError with a safe message on any problem."""
    path = Path(path) if path is not None else default_ca_path()
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CAFileError("Cannot read CA file %s: %s"
                          % (path.name, exc.strerror or type(exc).__name__)) from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CAFileError("CA file %s is not text." % path.name) from None
    text = text.replace("\r\n", "\n")

    p = _one_integer(text, "p", path.name)
    alpha = _one_integer(text, "alpha", path.name)

    blocks = _PEM_RE.findall(text)
    if len(blocks) != 1:
        raise CAFileError("%s: expected exactly one PUBLIC KEY block, found %d."
                          % (path.name, len(blocks)))
    try:
        key = serialization.load_pem_public_key(blocks[0].encode("ascii"))
    except (ValueError, TypeError, UnsupportedAlgorithm, UnicodeEncodeError):
        raise CAFileError("%s: the public key block cannot be loaded." % path.name) from None
    if not isinstance(key, rsa.RSAPublicKey):
        raise CAFileError("%s: the public key is not an RSA key." % path.name)
    return CAInfo(p=p, alpha=alpha, public_key=key)


# -------------------------------------------------- check 1: format (strict)
def _format_error(reason):
    return CertRejected(CHECK_FORMAT, reason)


def parse_certificate(data):
    """Check 1. Returns a ParsedCert or raises CertRejected("format", ...)."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise _format_error("not ASCII text") from None
    if not text.endswith("\r\n"):
        raise _format_error("does not end with CRLF")
    parts = text.split("\r\n")
    if len(parts) != 7 or parts[6] != "":
        raise _format_error("not exactly six lines")
    lines = parts[:6]
    for number, line in enumerate(lines, 1):
        if "\r" in line or "\n" in line:
            raise _format_error("line %d contains a bare CR or LF" % number)
        if line == "":
            raise _format_error("line %d is blank" % number)

    matches = []
    for number, pattern in enumerate((_P_RE, _ALPHA_RE, _USERNAME_LINE_RE, _KEY_RE), 1):
        match = pattern.fullmatch(lines[number - 1])
        if match is None:
            raise _format_error("line %d is not in the required form" % number)
        matches.append(match.group(1))
    if lines[4] != HYPHEN_LINE:
        raise _format_error("line 5 is not exactly 40 hyphens")

    sig_text = lines[5]
    try:
        signature = base64.b64decode(sig_text, validate=True)
    except (binascii.Error, ValueError):
        raise _format_error("line 6 is not valid standard base64") from None
    if base64.b64encode(signature).decode("ascii") != sig_text:
        raise _format_error("line 6 is not canonical base64")
    if len(signature) != SIGNATURE_LEN:
        raise _format_error("line 6 does not decode to %d bytes" % SIGNATURE_LEN)

    # the signed bytes are the original bytes up to and including line 5's CRLF
    signed = data[:len(data) - len(sig_text) - 2]
    return ParsedCert(p=int(matches[0]), alpha=int(matches[1]), username=matches[2],
                      public_key=int(matches[3]), signed=signed, signature=signature)


# ------------------------------------------------------ checks 2 to 5
def check_signature(parsed, ca):
    """Check 2: RSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32."""
    try:
        ca.public_key.verify(
            parsed.signature, parsed.signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_LEN),
            hashes.SHA256())
    except InvalidSignature:
        raise CertRejected(CHECK_SIGNATURE, "the CA signature does not verify") from None


def check_username(cert_username, requested_id):
    """Check 3: exact, case-sensitive match with the Andrew ID that was asked for."""
    if cert_username != requested_id:
        raise CertRejected(CHECK_USERNAME, "the certificate is for %s, not %s"
                           % (cert_username, requested_id))


def check_parameters(p, alpha, ca):
    """Check 4: p and alpha equal the pre-installed values."""
    if p != ca.p:
        raise CertRejected(CHECK_PARAMETERS, "p differs from the pre-installed value")
    if alpha != ca.alpha:
        raise CertRejected(CHECK_PARAMETERS, "alpha differs from the pre-installed value")


def check_public_key_range(public_key, p):
    """Check 5 (stricter than the spec): 2 <= beta <= p - 2. Beta = 1 would
    leave the plaintext unprotected, beta = p - 1 would leak x up to sign."""
    if not 2 <= public_key <= p - 2:
        raise CertRejected(CHECK_RANGE, "the public key is not in the range 2 to p - 2")


def verify_certificate(data, requested_id, ca):
    """Run the five checks in order and stop at the first failure. Returns a
    VerifiedCert, or raises CertRejected."""
    parsed = parse_certificate(data)
    check_signature(parsed, ca)
    check_username(parsed.username, requested_id)
    check_parameters(parsed.p, parsed.alpha, ca)
    check_public_key_range(parsed.public_key, ca.p)
    return VerifiedCert(username=parsed.username, public_key=parsed.public_key, raw=bytes(data))
