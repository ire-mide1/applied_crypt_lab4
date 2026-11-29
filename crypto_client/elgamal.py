# El Gamal encryption of the 44-character AES key text (Requirements v2
# section 7). Only Python integers and the built-in pow(); random numbers come
# from `secrets`. No network, no GUI. There is no decrypt function here: the
# tests carry their own test-only one.

import base64
import secrets

GROUP_LEN = 4                    # bytes of key text per group
KEY_TEXT_LEN = 44                # base64 text of a 32-byte AES key
GROUPS = KEY_TEXT_LEN // GROUP_LEN   # 11


class ElGamalError(Exception):
    """A problem with the inputs. The message is safe to show."""


def random_k(p):
    """A fresh random k with 1 <= k <= p - 2."""
    return secrets.randbelow(p - 2) + 1


def encrypt_group(group, beta, p, alpha, k):
    """Encrypt one 4-byte group. Returns 8 bytes: sigma then y2, each 4 bytes
    big-endian."""
    if len(group) != GROUP_LEN:
        raise ElGamalError("A group must be exactly %d bytes." % GROUP_LEN)
    x = int.from_bytes(group, "big")
    if x >= p:
        raise ElGamalError("A group of the key text is not smaller than p.")
    if not 1 <= k <= p - 2:
        raise ElGamalError("k must be from 1 to p - 2.")
    sigma = pow(alpha, k, p)
    delta = pow(beta, k, p)
    y2 = x * delta % p
    return sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")


def encrypt_key_text(key_text, beta, p, alpha, ks=None):
    """El Gamal encrypt the 44 ASCII characters of the AES key's base64 text.

    Returns the output file as bytes: 11 lines, each the 12 base64 characters
    of one 8-byte result followed by CRLF, and nothing else.

    `ks` is for tests only: a list of 11 k values used instead of fresh random
    ones. The GUI never passes it.
    """
    if isinstance(key_text, str):
        try:
            key_text = key_text.encode("ascii")
        except UnicodeEncodeError:
            raise ElGamalError("The key text must be ASCII.") from None
    key_text = bytes(key_text)
    if len(key_text) != KEY_TEXT_LEN:
        raise ElGamalError("The key text must be exactly %d characters." % KEY_TEXT_LEN)
    if not 2 <= beta <= p - 2:
        raise ElGamalError("The public key is not in the range 2 to p - 2.")
    if ks is not None and len(ks) != GROUPS:
        raise ElGamalError("ks must hold exactly %d values." % GROUPS)

    lines = []
    for i in range(GROUPS):
        group = key_text[i * GROUP_LEN:(i + 1) * GROUP_LEN]
        k = ks[i] if ks is not None else random_k(p)
        result = encrypt_group(group, beta, p, alpha, k)
        lines.append(base64.b64encode(result).decode("ascii") + "\r\n")
    return "".join(lines).encode("ascii")
