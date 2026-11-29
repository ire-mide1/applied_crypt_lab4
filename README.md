# Lab 4 (Homework 4): Certificates and El Gamal

A Python client for the course crypto server, extended from the previous lab. It fetches a user's certificate, verifies the CA's RSA-PSS signature on it, and encrypts a random AES key with El Gamal under the verified public key, in the file format from the assignment handout. Messages follow `crypto_message_spec_v3.md`.

**Result:** `mperkin2`'s certificate, downloaded from the real server, verified with the CA key and was byte-identical to the spec's test certificate. The El Gamal code matched an independently computed known-answer vector line for line.

## Results (`Results/`)

| File | What it shows |
|---|---|
| `test_certs_output.txt` | CA file parsing and the five certificate checks against the spec's test certificate |
| `test_elgamal_output.txt` | El Gamal known-answer test, round trip, output format and fresh k |
| `test_cert_files_output.txt` | Andrew ID rules, output names, the reply cap and writing the three files as one set |
| `real_server_certs_output.txt` | Real server: `mperkin2` verifies and is byte-identical; `nocert-test-0` has no certificate |
| `mperkin2.cert` | The verified certificate downloaded through the GUI |
| `mperkin2_ioyelaja_encrypted_AES_key.txt` | The AES key encrypted for `mperkin2` (11 lines), uploaded to the shared Drive |
| `01_cert_verified.png` | GUI: Certificate VERIFIED for `mperkin2` |
| `02_no_certificate.png` | GUI: "No certificate for that user" shown as an answer, not an error |
| `03_aes_key_encrypted.png` | GUI: AES key encrypted for `mperkin2` |

Plain AES key files (`*_plain_AES_key.txt`) are deliberately left out of the repository. The IP address and username are masked in the screenshots.

## Documents

- `Requirements_v1.md`, `Requirements_v2.md`: requirements before and after Claude's clarification questions
- `design_v1.md`: design, ending with the changes made during the build
- `interrogation.md`: questions to Claude, my decisions and what I learned
- `project_chat.md`: the Claude Code conversation
- `crypto_client/`: the client (`client.py`, `certs.py`, `elgamal.py`) and its test scripts
