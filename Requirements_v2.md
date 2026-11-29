# Lab 4 (Homework 4) — Certificates and El Gamal Key Exchange: Requirements (v2)

v2 replaces v1. v1 is kept unchanged for reference.

## 1. Overview

This is a program to talk to a cloud server running on Amazon Web Services. Messages to and from the cloud server follow the specification given in `crypto_message_spec_v3.md`, which is in this folder. Read that file first. Wherever this document and the specification disagree on the wire format or the certificate format, the specification wins. (This document is deliberately stricter in a few places, marked "stricter than the spec" below; those are intended.)

This lab extends the client from the course's previous lab in `crypto_client/`. (The git history calls that code "Lab 2"; it is the same code.) Everything that already works (Get AES Key, Encrypt, Decrypt, Get HMAC Key, Compute HMAC, Verify HMAC) must keep working unchanged. The program adds two things:

1. Fetch a user's certificate from the server and verify the CA's RSA signature on it, which establishes that the public key on the certificate is genuine.
2. Generate a random 256-bit AES key and encrypt its base64 text with El Gamal under the public key from a verified certificate, so that only that user can recover it.


## 2. Language and libraries

- Python 3.9 or newer, Tkinter GUI
- Use the Python Cryptography library for RSA-PSS signature verification and PEM loading (`serialization.load_pem_public_key`, `padding.PSS`, `padding.MGF1`, `hashes.SHA256`).
- El Gamal uses only Python integers and the built-in `pow(base, exp, mod)`. Do not use a third-party El Gamal library.
- Random numbers (the AES key and every El Gamal k) come from `secrets` or `os.urandom`, never from `random`.
- k is generated as `secrets.randbelow(p - 2) + 1` (1 to p − 2 inclusive). The same expression is used for the test private key a.

## 3. CA information

- The file `Pre_installed_CA_information.txt` is in the repo root, the parent folder of `crypto_client/`. The program finds it from the script's own location, not from the working directory. Treat it as securely pre-installed by an administrator.
- Read only three things from it: the line starting `p = `, the line starting `alpha = `, and the PEM block from `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----`. Ignore everything else in the file (the prose line, the `CA public RSA key = ` label, and any stray trailing line such as a local path). The parser must not depend on the stray last line being removed.
- Reject a PEM that is not an RSA public key.
- The program uses the values in the file: it is the trust anchor. It does not compare them against fixed numbers. The expected values (`p = 4294967291`, `alpha = 1000005`, 2048-bit RSA key) are what the tests assert, not extra checks in the program.
- If the file is missing or cannot be parsed, show a clear error in the status line at startup. Running either certificate operation (Get Certificate, Encrypt AES Key for User) then shows the same error and does nothing. All other operations keep working.

## 4. Get Certificate (server)

- The user enters the Andrew ID of the person whose certificate they want. Surrounding whitespace is trimmed; the case is kept exactly as typed.
- The Andrew ID must be 1–32 characters from `A-Z a-z 0-9 _ -` (**no dot**). Check this locally before sending, using a new `CERT_USERNAME_RE`. The existing `USERNAME_RE` (which allows a dot) is for the server username only and stays as it is.
- Send `get_certificate` with `username` = my server username and `cert_username` = the Andrew ID (spec section 4.1).
- A certificate reply (`certificate_result` payload) larger than 4,096 bytes is not a certificate check, because nothing is parsed. Show the existing `Unexpected reply from server.` error.
- Reply handling:
  - `certificate_result`: the payload is the certificate file. Keep the bytes exactly as received.
  - `error` with detail exactly `"no certificate for that user"`: show `No certificate for that user` in black, with no `ERROR:` prefix. It is an answer, not a failure. Check for this exact detail before the generic `ServerError` path.
  - any other `error`: show the generic server error as the existing code does: `Server returned an error (<detail>)`.
- Only a certificate that passes all five checks in section 5 is written to disk, byte for byte, as `<andrewid>.cert`. A rejected certificate is **never** saved.
- The folder is asked for **before** the worker starts (the existing pattern). Dialogs stay on the main thread; cancelling costs nothing. If `<andrewid>.cert` already exists in that folder, confirm replacement before the worker starts (reuse `confirm_replace`). Files are written only after every check has passed.

## 5. Certificate verification

Do all of these, in this order (spec section 13.3). Stop at the first failure, show which check failed, and never use the public key from a certificate that failed.

Checks are named: **format**, **signature**, **username**, **parameters**, **public key range**. A failure is shown as `Certificate REJECTED (<label>): <short reason>`.

1. **Format (strict).**
   - Exactly six lines, ASCII only, no blank lines. The file ends with CRLF: splitting on CRLF gives exactly six lines plus one empty string. No line contains a bare `\r` or `\n`.
   - Lines 1–4 are exactly `prime number basis = <p>`, `primitive element = <alpha>`, `username = <username>`, `user public key = <integer>`, with one space on each side of `=`.
   - The values on lines 1, 2 and 4 are decimal digits only: no sign, no underscores, no spaces, no leading zeros (the single digit `0` is allowed here; check 5 rejects it).
   - Line 5 is exactly 40 hyphens.
   - Line 6 is strict standard base64: it must decode, re-encode to exactly the same text, and give exactly 256 bytes.
   - Stricter than the spec.
2. **Signature:** cryptographic verification only. The signed data is the bytes of lines 1 to 5, each followed by CRLF. The signature is the base64-decoded line 6. Verify with the CA public key using RSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32. Do not convert line endings before verifying.
3. **Username:** the `username` line equals the Andrew ID that was requested (exact, case-sensitive).
4. **Parameters:** `p` and `alpha` in the certificate equal the values read from `Pre_installed_CA_information.txt`.
5. **Public key range:** the public key β is an integer from 2 to p − 2. (Stricter than the spec, which allows 1 to p − 1: β = 1 makes the ciphertext equal the plaintext, and β = p − 1 makes delta ±1 so y2 reveals x up to sign.)

Show the result clearly: `Certificate VERIFIED for <andrewid>` in green, or `Certificate REJECTED (<label>): <short reason>` in red.

## 6. Generate AES key

- Generate 32 random bytes locally with `secrets.token_bytes(32)`. (The server's `get_key` is not needed for this.)
- This key is separate from the existing `aes_key` slot used by Get AES Key / Encrypt. It never reads or changes that slot.
- Its base64 text is 44 characters, standard base64 with `=` padding, for example `/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU=`.
- Save the 44 characters to a file with no trailing newline (see section 8 for the name).

## 7. El Gamal encryption of the AES key

This section is copied from the assignment handout (Homework 4: El Gamal and Certificates) and is authoritative.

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

The encrypt function takes an optional, test-only parameter `ks` (a list of 11 k values) that replaces the random k values, like the test-only nonce in the previous lab. The GUI never passes it.

## 8. File naming and output

Following this naming rule (recipient first, then sender):

- Encrypted AES key: `<recipient>_<sender>_encrypted_AES_key.txt`. This is the file uploaded to the shared Drive.
- Plain AES key: `<recipient>_<sender>_plain_AES_key.txt`. Kept locally so I can tell the recipient what I sent; **never uploaded**. (The ending `_plain_AES_key.txt` is distinct from `_encrypted_AES_key.txt`, so an ignore pattern for plain keys cannot match the encrypted file.)
- Verified certificate: `<recipient>.cert`, saved by Encrypt AES Key for User in the same folder as the two key files. It records which public key the AES key was encrypted under.

`<recipient>` is the Andrew ID from the certificate. `<sender>` is my Andrew ID, entered in the "My Andrew ID" field. Underscores in IDs are fine: the names are for people, and no program parses them.

If any of the three files already exists in the chosen folder, confirm before replacing (reuse `confirm_replace`). The three files are one set: replace all of them or none. A new encrypted file next to an old plain key would describe a key that was never sent. The confirmation happens before the worker starts.

## 9. User interface

- Keep the Lab 3 window: connection bar (Host/IP, Port, Username) and the Operation dropdown with its existing six operations.
- Add a "My Andrew ID" field to the connection bar. It is a separate field from Username. If My Andrew ID is empty when Encrypt AES Key for User runs, fill it from Username. It uses the same rule as the Andrew ID in section 4 (1–32 of `A-Z a-z 0-9 _ -`, trimmed, case kept). It is required only for Encrypt AES Key for User, because it is used only in output file names.
- Add two operations to the dropdown. The panels get plain text fields (extend `build_panel` minimally):
  - **Get Certificate:** Andrew ID field, Run. Asks for the folder first, then fetches and verifies the certificate (sections 4 and 5). Saves `<andrewid>.cert` only if it passes.
  - **Encrypt AES Key for User:** recipient Andrew ID field, Run. Asks for the folder first, then always fetches and re-verifies the recipient's certificate (never a saved `.cert`), generates the AES key, El Gamal encrypts it, and writes the encrypted key, plain key and `<recipient>.cert` (sections 4 to 8). If verification fails, nothing is generated or saved.
- If the CA file failed to load (section 3), both new operations show its error and do nothing.
- Status line as in Lab 3. Never display the AES key or any k value in the window.
- Keep the UI plain.

## 10. Build order and testing

Build and test in this order. Do not move on until each step passes. After every change, `test_vectors.py` and `test_files.py` must still pass.

1. **CA file parsing:** p, alpha and the RSA key load from `Pre_installed_CA_information.txt` (4294967291, 1000005, a 2048-bit RSA key). A PEM that is not an RSA key is rejected; a stray trailing line is ignored.
2. **Certificate verification,** with no network, against the fixture `crypto_client/test_data/mperkin2_test.cert` (the spec section 13.5 certificate, 501 bytes, CRLF after every line). Use the file as it is; do not re-create it from the markdown. Each test asserts the **specific check** that fails:
   - the unmodified certificate verifies;
   - changing `=` or turning a digit into a letter in lines 1–4 fails **format**;
   - changing a digit to another digit in lines 1–4 fails **signature**;
   - changing the hyphen line fails **format**, both when the hyphen count changes and when the count stays at 40 but one hyphen is replaced by another character (for example `=`);
   - changing one character of line 6 fails **format** or **signature**;
   - the same certificate with LF line endings fails **format**;
   - a certificate whose username differs from the one requested fails **username**;
   - a public key of 1 or p − 1 fails **public key range**;
   - a reply over 4,096 bytes gives the `Unexpected reply from server.` error and no certificate check runs.
3. **El Gamal encryption,** with no network:
   - **Known-answer test.** p = 4294967291, alpha = 1000005, β = 1034503561, AES key text `/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU=`, `ks = [1000020, 2000023, 3000026, 4000029, 5000032, 6000035, 7000038, 8000041, 9000044, 10000047, 11000050]`. The output must be exactly these 11 lines, each followed by CRLF:
     ```
     c/q21gFNJ/U=
     AHOyOFy1fyM=
     Yt7M60LmL7s=
     op2sh1CZfEo=
     dRtR+pI96iA=
     2Ovs9VnPBfg=
     fEKa0Idjv+M=
     He/ZWaZIAzc=
     qU3fD1qEfCc=
     KyYhU//tjd8=
     HuR0nZNDodo=
     ```
   - **Round trip.** In the test script only, generate a test private key a (`secrets.randbelow(p - 2) + 1`) and β = alpha^a mod p, encrypt a known AES key, then decrypt each group with a test-only function (delta = sigma^a mod p, x = y2 · delta⁻¹ mod p) and confirm the original 44 characters come back.
   - Check that the output has 11 lines of 12 characters, each ending in CRLF, and that two encryptions of the same key give different files (fresh k).
4. **`get_certificate` against the real server** for `mperkin2`. It must verify, and the downloaded file must be **byte-identical** to the fixture. If it verifies but is not identical, report that. Also request `nocert-test-0` (allowed characters, not a real Andrew ID) and confirm `No certificate for that user`. I run this step against the server and report back.
5. **GUI** last.
6. **End-to-end:** encrypt an AES key for `mperkin2`, upload it to the shared Drive, and confirm with the instructor that he recovered the same key.

"The test scripts from Lab 3 must still pass" means `test_vectors.py` and `test_files.py`. `test_real_server.py` and the new real-server checks are run by me, not by the automatic test run.

## 11. Outputs for submission

Put the lab's outputs in `Results/`:

- the downloaded `mperkin2.cert`, and the verification result (a screenshot of the GUI plus the real-server test output);
- the encrypted AES key file sent to `mperkin2` (and to any classmates);
- the test output from steps 2 and 3;
- screenshots of a VERIFIED certificate and of an encrypted key being produced, with the IP and username masked.

The tests print to the console; I save their output myself, for example `| Out-File -Encoding utf8 Results/<name>.txt`.

Plain AES key files stay out of the repo. Encrypted files are committed as results.

## 12. Repository housekeeping

- Write `.gitignore` as UTF-8 without a BOM, containing:
  ```
  __pycache__/
  *.pyc
  my_private_key.txt
  *_plain_AES_key.txt
  ```
- Removing the stray local-path last line from `Pre_installed_CA_information.txt` is a separate commit by me. It is not part of this lab's code changes (see section 3).
- Update the stale header comment in `client.py` ("three network requests" becomes four).

## 13. Questions

All questions from v1 section 12 are answered and written into this document. If something new is unclear while building, ask; do not guess.
