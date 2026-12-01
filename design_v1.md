# Lab 4: Design (v1)

Based on `crypto_message_spec_v3.md`, `Requirements_v2.md` and the client from the previous lab.

## 1. Files

| File | Purpose |
|---|---|
| `crypto_client/client.py` | Network calls, file saving and the Tkinter window. Gains `get_certificate` and the three Lab 4 operations. |
| `crypto_client/certs.py` | Reads the CA file and runs the five certificate checks. No GUI or network, so it can be tested on its own. |
| `crypto_client/elgamal.py` | El Gamal encryption of the 44-character AES key text. |
| `crypto_client/test_certs.py` | Certificate checks, using the spec's test certificate in `test_data/mperkin2_test.cert`. |
| `crypto_client/test_elgamal.py` | Known-answer test, round trip, output format and fresh k. |
| `crypto_client/test_cert_files.py` | Andrew ID rules, file names and saving the three files together. |
| `crypto_client/test_decrypt.py` | Decryption with a test key pair. |
| `crypto_client/test_real_certs.py` | Run by me against the real server. |

## 2. Certificate checks (`certs.py`)

`verify_certificate` runs five checks in order and stops at the first failure:

1. **format**: six lines, each ending in CRLF, exact labels, digits only, 40 hyphens, a 256-byte base64 signature
2. **signature**: RSA-PSS with SHA-256 over lines 1 to 5, using the CA's public key
3. **username**: the name on the certificate is the one I asked for
4. **parameters**: p and alpha match the CA file
5. **public key range**: the key is between 2 and p − 2

A failure shows `Certificate REJECTED (<check>): <reason>` and nothing is saved.

## 3. El Gamal (`elgamal.py`)

The 44 characters are split into 11 groups of 4. For each group, with a fresh random k:
sigma = alpha^k mod p, delta = β^k mod p, y2 = x · delta mod p.
Each line is sigma then y2 (4 bytes each, big-endian), base64-encoded, followed by CRLF.

## 4. Lab 4 operations (`client.py`)

The window has **Lab 3** and **Lab 4** buttons above the Operation list. Each shows only that lab's operations, and Lab 4 is selected when the window opens. The Lab 3 operations work as in the previous lab. Lab 4 has three:

- **Get Certificate**: fetch, run the five checks, save `<id>.cert` in `Results`.
- **Encrypt AES Key for User**: fetch and verify the recipient's certificate, then generate the key and encrypt it. Saves `<id>.cert`, `<recipient>_<sender>_AES_enc_key.txt` and the plain key, all three together, in `Results`.
- **Decrypt AES Key**: for each line, delta = sigma^a mod p and x = y2 · delta⁻¹ mod p, using my private key from `my_private_key.txt`. Saves `<file name>_decrypted.txt` in `Results`.

Network calls run off the main thread. Nothing is saved until every check passes, and keys are never shown in the window.

## 5. Errors

| Situation | Shown |
|---|---|
| Certificate fails a check | `Certificate REJECTED (<check>): <reason>` in red, nothing saved |
| Server has no certificate | `No certificate for that user` in black |
| Bad Andrew ID | `ERROR: Andrew ID must be 1-32 characters…` |
| Wrong private key or damaged file | `The result is not a valid AES key…` |
| Server or network problem | `ERROR: <message>` |
