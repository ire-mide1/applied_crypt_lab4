# Lab 4 — Certificates and El Gamal Key Exchange: Requirements (v1)

## 1. Overview

This is a program to talk to a cloud server running on Amazon Web Services. Messages to and from the cloud server follow the specification given in `crypto_message_spec_v3.md`, which is in this folder. Read that file first. Wherever this document and the specification disagree on the wire format or the certificate format, the specification wins.

This lab extends the Lab 3 client in `crypto_client/`. Everything that already works (Get AES Key, Encrypt, Decrypt, Get HMAC Key, Compute HMAC, Verify HMAC) must keep working unchanged. The program adds two things:

1. Fetch a user's certificate from the server and verify the CA's RSA signature on it, which establishes that the public key on the certificate is genuine.
2. Generate a random 256-bit AES key and encrypt its base64 text with El Gamal under the public key from a verified certificate, so that only that user can recover it.


## 2. Language and libraries

- Python 3.9 or newer, Tkinter GUI
- Use the Python Cryptography library for RSA-PSS signature verification and PEM loading (`serialization.load_pem_public_key`, `padding.PSS`, `padding.MGF1`, `hashes.SHA256`).
- El Gamal uses only Python integers and the built-in `pow(base, exp, mod)`. Do not use a third-party El Gamal library.
- Random numbers (the AES key and every El Gamal k) come from `secrets` or `os.urandom`, never from `random`.

## 3. CA information

- The file `Pre_installed_CA_information.txt` is in this folder. Treat it as securely pre-installed by an administrator.
- Read from it: `p`, `alpha`, and the CA public RSA key (the PEM block from `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----`).
- If the file is missing or cannot be parsed, show a clear error and disable the certificate operations.
- Expected values: `p = 4294967291`, `alpha = 1000005`, 2048-bit RSA key.

## 4. Get Certificate (server)

- The user enters the Andrew ID of the person whose certificate they want.
- Send `get_certificate` with `username` = my server username and `cert_username` = the Andrew ID (spec section 4.1). `cert_username` allows `A-Z a-z 0-9 _ -` only, **no dot**: check this locally before sending.
- Reply handling:
  - `certificate_result`: the payload is the certificate file. Keep the bytes exactly as received.
  - `error` with detail exactly `"no certificate for that user"`: show "No certificate for that user", not as a program failure.
  - any other `error`: show the generic server error.
- Save the certificate as received, byte for byte, as `<andrewid>.cert` in the folder the user chooses.

## 5. Certificate verification

Do all of these, in this order (spec section 13.3). Stop at the first failure, show which check failed, and never use the public key from a certificate that failed.

1. **Format:** exactly six lines, every line (including the last) ending in CRLF (`\r\n`), ASCII only, no blank lines. Lines 1–4 have the forms `prime number basis = <p>`, `primitive element = <alpha>`, `username = <username>`, `user public key = <integer>`. Line 5 is exactly 40 hyphens. Line 6 is standard base64.
2. **Signature:** the signed data is the bytes of lines 1 to 5, each followed by CRLF. The signature is the base64-decoded line 6 (256 bytes). Verify with the CA public key using RSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32. Do not convert line endings before verifying.
3. **Username:** the `username` line equals the Andrew ID that was requested.
4. **Parameters:** `p` and `alpha` in the certificate equal the values from `Pre_installed_CA_information.txt`.
5. **Public key range:** the public key is an integer from 1 to p − 1.

Show the result clearly: "Certificate VERIFIED for <andrewid>" in green, or "Certificate REJECTED: <which check failed>" in red.

## 6. Generate AES key

- Generate 32 random bytes locally with `secrets.token_bytes(32)`. (The server's `get_key` is not needed for this.)
- Its base64 text is 44 characters, standard base64 with `=` padding, for example `/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU=`.
- Save the 44 characters to a file with no trailing newline (see section 8 for the name).

## 7. El Gamal encryption of the AES key

Inputs: the 44-character base64 text of the AES key, and the recipient's public key β from a certificate that passed every check in section 5. `p` and `alpha` come from `Pre_installed_CA_information.txt`.

1. Take the 44 ASCII bytes of the base64 text and split them, in order, into 11 groups of 4 bytes.
2. For each group, in order:
   1. Read the 4 bytes as a 32-bit unsigned **big-endian** integer x. (Every base64 character is at most `0x7A`, so x < p always holds. Check it anyway and stop with an error if not.)
   2. Pick a **fresh** random integer k with 1 ≤ k ≤ p − 2, new for every group. Never reuse k.
   3. sigma = alpha^k mod p
   4. delta = β^k mod p
   5. y2 = x · delta mod p
   6. Write sigma as 4 bytes big-endian, then y2 as 4 bytes big-endian (**sigma first**): 8 bytes.
   7. Base64-encode the 8 bytes: 12 characters.
3. The output file has exactly 11 lines, one per group in order, each line being the 12 characters followed by CRLF, with no other content.

## 8. File naming and output

Following this naming rule (recipient first, then sender):

- Encrypted AES key: `<recipient>_<sender>_encrypted_AES_key.txt`. This is the file uploaded to the shared Drive.
- Plain AES key: `<recipient>_<sender>_AES_key.txt`. Kept locally so I can tell the recipient what I sent; **never uploaded**.

`<recipient>` is the Andrew ID from the certificate. `<sender>` is my Andrew ID, entered in a "My Andrew ID" field.

## 9. User interface

- Keep the Lab 3 window: connection bar (Host/IP, Port, Username) and the Operation dropdown with its existing six operations.
- Add a "My Andrew ID" field to the connection bar.
- Add two operations to the dropdown:
  - **Get Certificate:** Andrew ID field, Run. Fetches, saves and verifies the certificate (sections 4 and 5).
  - **Encrypt AES Key for User:** recipient Andrew ID field, Run. Fetches and verifies the recipient's certificate, generates the AES key, El Gamal encrypts it, and asks for a folder in which to save both files (sections 4 to 8). If verification fails, nothing is generated or saved.
- Status line as in Lab 3. Never display the AES key or any k value in the window.
- Keep the UI plain.

## 10. Build order and testing

Build and test in this order. Do not move on until each step passes.

1. **CA file parsing:** p, alpha and the RSA key load from `Pre_installed_CA_information.txt`.
2. **Certificate verification,** with no network, against the test certificate in spec section 13.5 (501 bytes with CRLF):
   - the unmodified certificate verifies;
   - changing any character of lines 1 to 5 fails;
   - the same certificate with LF line endings fails;
   - a certificate whose username differs from the one requested fails check 3.
3. **El Gamal encryption,** with no network: in the test script only, generate a test private key a and β = alpha^a mod p, encrypt a known AES key, then decrypt each group with a test-only function (delta = sigma^a mod p, x = y2 · delta⁻¹ mod p) and confirm the original 44 characters come back. Also check that the output has 11 lines of 12 characters, each ending in CRLF, and that two encryptions of the same key give different files (fresh k).
4. **`get_certificate` against the real server** for `mperkin2`. It must verify, and must match the test certificate in section 13.5. Also request an Andrew ID with no certificate and confirm "No certificate for that user".
5. **GUI** last.
6. **End-to-end:** encrypt an AES key for `mperkin2`, upload it to the shared Drive, and confirm with the instructor that he recovered the same key.

The test scripts from Lab 3 must still pass.

## 11. Outputs for submission

Put the lab's outputs in `Results/`:

- the downloaded `mperkin2.cert` and the verification result;
- the encrypted AES key file sent to `mperkin2` (and to any classmates);
- the test output from steps 2 and 3;
- screenshots of a VERIFIED certificate and of an encrypted key being produced, with the IP and username masked.

## 12. Questions

Before writing any code, read `crypto_message_spec_v3.md`, the code in `crypto_client/`, and this document. List every point that is unclear or could be read in more than one way, and ask me about each one. Do not guess.
