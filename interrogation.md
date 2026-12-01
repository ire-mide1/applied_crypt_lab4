# Interrogation log — Lab 4 (Homework 4): Certificates and El Gamal

This log records how I questioned Claude while building this lab. Round 1 is the clarification round on `Requirements_v1.md`, which produced `Requirements_v2.md`. Round 2 is the follow-up on v2 and the design. Round 3 is the "why" questions I asked once the client worked. Section 4 lists the places where I checked Claude's claims rather than accepting them, and section 5 lists decisions that changed during the build.

---

## Round 1: Clarification questions on Requirements v1

Claude read `crypto_message_spec_v3.md`, `Requirements_v1.md` and the existing client before writing any code, and raised 36 numbered points plus a few spec and housekeeping notes. Each row gives Claude's question in short and my decision with its reason.

### Certificate fetch, save and verify

| # | Claude's question | My decision and reason |
|---|---|---|
| 1 | Is a rejected certificate saved? | Never. A rejected certificate saved as `<id>.cert` would look trusted later. |
| 2 | Does Encrypt also save the certificate? | Yes, as `<recipient>.cert` beside the key files, recording which public key was used. Nothing is saved if verification fails. |
| 3 | When is the folder dialog shown? | Before the worker starts (existing pattern). Files are written only after every check passes, so a failed run still writes nothing. |
| 4 | Does Encrypt re-fetch or use a saved `.cert`? | Always re-fetch and re-verify, so the key used was verified moments earlier. |
| 5 | What is a valid Andrew ID? | 1–32 of `A-Z a-z 0-9 _ -`, trimmed, case kept, because `cert_username` is case-sensitive. |
| 6 | Is My Andrew ID the same as Username? | Separate fields; filled from Username if empty; needed only for Encrypt, since it is used only in file names. |
| 7 | Underscores make file names ambiguous. | Acceptable: the names are for people, following the instructor's convention. |
| 8 | Re-running overwrites the plain key that matches what was sent. | Confirm first, and treat the three files as one set: all replaced or none. |

### Certificate format check

| # | Claude's question | My decision and reason |
|---|---|---|
| 9 | How strict is integer parsing? | Strict: one space around `=`, decimal digits only, no sign, underscore or leading zero. A machine-generated certificate never needs leniency. |
| 10 | Which check owns a wrong signature length or non-canonical base64? | Check 1 (format). Check 2 is cryptographic only. |
| 11 | What does "exactly six lines" mean? | Ends with CRLF, six lines plus one empty string after splitting, no bare `\r` or `\n`. |
| 12 | What are the check labels? | `format`, `signature`, `username`, `parameters`, `public key range`. |
| 13 | Should tests assert which check fails? | Yes, the specific check each time, plus a test that changes line 6. |

### CA file

| # | Claude's question | My decision and reason |
|---|---|---|
| 14 | Where is the CA file, and which values are trusted? | Repo root, found from the script's location. The file is the trust anchor; the expected values are test assertions. |
| 15 | How is the file parsed? | Read only `p =`, `alpha =` and the PEM block; ignore everything else; reject a non-RSA key. I removed the stray local-path line in its own commit. |
| 16 | What does "disable the certificate operations" mean? | Show the error at startup; both certificate operations then refuse; the others keep working. |

### El Gamal and key handling

| # | Claude's question | My decision and reason |
|---|---|---|
| 17 | Where does the El Gamal file format come from? | The assignment handout; section 7 is authoritative. I supplied an independently computed known-answer vector. |
| 18 | How can a fixed-k test be written? | A test-only `ks` parameter, like the test-only nonce in the previous lab. |
| 19 | Is `secrets.randbelow(p - 2) + 1` right for k? | Yes: it gives 1 to p − 2 inclusive. |
| 20 | β = 1 makes the ciphertext equal the plaintext. | Reject β = 1 and β = p − 1, stricter than the spec. With β = p − 1, delta is ±1 and y2 reveals x up to sign. |
| 21 | Which AES key slot is used? | A new key that never touches the existing `aes_key` slot. |

### Results and tests

| # | Claude's question | My decision and reason |
|---|---|---|
| 22 | How are Results produced? | Tests print; I save the output with `Out-File -Encoding utf8`. |
| 23 | Which ID has no certificate? | `nocert-test-0`. |
| 24 | Must the downloaded certificate be byte-identical? | Yes; report it if it verifies but differs. |
| 25 | Where does the test certificate come from? | I supplied it as a 501-byte file with CRLF endings, and marked `*.cert` as binary in `.gitattributes` so git never rewrites the line endings. |
| 26 | Must `test_real_server.py` pass every time? | No: the offline scripts run every time; I run the real-server scripts. |

### Spec, requirements and existing code

| # | Claude's point | My decision and reason |
|---|---|---|
| 27–29 | Case, maximum certificate size, and which source of p and alpha wins | Trim and keep case; cap replies at 4,096 bytes; the pre-installed file wins. |
| C | Wording and colour of "no certificate" | Black, no `ERROR:` prefix: it is an answer, not a failure. |
| 30 | Lab numbering in the git history | The baseline is the previous lab's client; same code. |
| 31–36 | "No certificate" detail check, a separate no-dot pattern, plain text fields in panels, red for REJECTED, the reply cap, a stale comment | All accepted as proposed. |
| E | `.gitignore` was empty | Rewritten without a BOM. I renamed the plain key file to `…_plain_AES_key.txt`, because the v1 name would have let an ignore pattern also hide the encrypted file I must submit. |

---

## Round 2: Follow-up on v2 and the design

| Claude's point | My decision and reason |
|---|---|
| Treat a reply over 4,096 bytes as a format rejection? | No. Nothing was parsed, so it is not a certificate check; show "Unexpected reply from server." |
| "A changed hyphen that keeps the count at 40 isn't possible." | Incorrect: replacing one hyphen with `=` keeps the count at 40. I asked for that case to be tested; it fails `format`. |
| Pre-fill wording for My Andrew ID | Fill it from Username at run time if empty. |
| Design: β = 1 can't be tested with a forged certificate | Agreed; test check 5 directly. Making such a certificate needs the CA's private key, which is exactly the protection the signature gives. |
| Design: an extra sanity check on the CA file | Dropped. The file is the trust anchor, and the tests already assert its values. |
| Design: new modules `certs.py` and `elgamal.py` | Accepted, although the previous lab kept the app in one file, because the crypto can then be tested without loading the GUI. |

---

## Round 3: Why questions

### Certificates

**Q1. Why does the LF version of the test certificate fail, when the text looks identical?**
- *Claude's answer (summary):* In our code it fails at check 1 (format), before the signature is tried, because it does not end in CRLF. It would fail the signature anyway: the CA signed the 155 bytes of lines 1–5 with CRLFs, while the LF version has 150. Five missing CR bytes give a different hash.
- *What I took from it:* Claude corrected the premise of my question, which assumed a signature failure. A signature covers exact bytes, not text that looks the same, which is why the spec insists on CRLF and why the test certificate is marked binary in git.
- *Changed anything?* No.

**Q2. Changing each character of lines 1–5 gave 137 format failures and 8 signature failures. What were the 8?**
- *Claude's answer (summary):* The test replaced each character with `X`. Only the 8 characters of the username `mperkin2` accept `X` and still form a valid line; every other change broke a label, a number, a space or the hyphen line. Only the RSA-PSS signature catches a well-formed forgery.
- *What I took from it:* The format check is strict parsing, not security. The signature does the real work, catching exactly the changes that look legitimate.
- *Changed anything?* No.

**Q3. Why is the username check needed when the signature verifies?**
- *Claude's answer (summary):* A malicious server or man in the middle could answer a request for `mperkin2` with a genuine CA-signed certificate for someone else, such as the attacker. The signature would verify, and without check 3 the AES key would be encrypted for the attacker.
- *What I took from it:* A valid signature proves the certificate is genuine, not that it is the one I asked for. Both facts are needed.
- *Changed anything?* No.

**Q4. Why couldn't we test β = 1 with a forged certificate?**
- *Claude's answer (summary):* Changing β changes the signed bytes, so a matching signature needs the CA's RSA private key. Without it, an attacker would have to forge an RSA-2048 signature.
- *What I took from it:* The test limitation is the security property itself: nobody but the CA can produce a valid certificate.
- *Changed anything?* No.

**Q5. What does a verified certificate NOT prove?**
- *Claude's answer (summary):* It proves the CA bound this username to this public key. It does not prove who sent it, since certificates are public and anyone can relay one. It also does not prove the owner still holds the private key, or that the certificate is current or unrevoked.
- *What I took from it:* This matches the lecture: the presenter still has to prove possession of the private key. In this lab that is acceptable, because only the real owner can decrypt what I encrypt.
- *Changed anything?* No.

### El Gamal

**Q6. Walk through group 1 of the known-answer vector.**
- *Claude's answer (working), with p = 4294967291, alpha = 1000005, β = 1034503561:*
  - `/Fz7` is bytes `2f 46 7a 37`, so x = 0x2F467A37 = 793,147,959.
  - k = 1,000,020, so sigma = alpha^k mod p = 1,945,810,646 (0x73FAB6D6).
  - delta = β^k mod p = 2,241,661,111.
  - y2 = x · delta mod p = 21,833,717 (0x014D27F5).
  - The 8 bytes `73 fa b6 d6 01 4d 27 f5` base64-encode to `c/q21gFNJ/U=`, line 1 of the vector.
- *What I took from it:* I recomputed these numbers separately and they match. Each line is just sigma then y2, with nothing else.
- *Changed anything?* No.

**Q7. Why encrypt the base64 text instead of the raw 32 bytes?**
- *Claude's answer (summary):* Four raw bytes can reach 0xFFFFFFFF, but p = 0xFFFFFFFB. The four values from p to 2³² − 1 wrap: `ff ff ff ff` becomes 4 mod p and decrypts to the wrong bytes. Base64 characters are at most 0x7A, so every group is at most 0x7A7A7A7A, well below p.
- *What I took from it:* Base64 is not just for text files; it guarantees every block fits in the group.
- *Changed anything?* No.

**Q8. What could an attacker compute if k were reused for two groups?**
- *Claude's answer (summary):* Both groups would show the same sigma and share delta, so y2a / y2b = x1 / x2 mod p. Knowing x1 gives x2 = x1 · y2b · y2a⁻¹ mod p without the private key.
- *What I took from it:* This is the El Gamal version of nonce reuse from the previous lab, and why the test checks that eleven identical groups still give eleven different lines.
- *Changed anything?* No.

**Q9. How long does it take to recover a private key with a 32-bit p?**
- *Claude's answer (summary):* Baby-step giant-step needs about √p ≈ 65,536 steps; on a random test key it took 0.084 seconds in plain Python. A safe p is at least 2048 bits, or 3072 bits for about 128-bit security; elliptic curves reach that with 256-bit values.
- *What I took from it:* I confirmed this independently by recovering my own private key from my certificate's public key in under a second. "Only the recipient can decrypt" holds here only as a teaching exercise.
- *Changed anything?* No.

### Design

**Q10. Why write nothing until all checks pass, and the three files as one set?**
- *Claude's answer (summary):* A rejected certificate saved under the normal name would look trusted later. The three files describe one key, so a mix of old and new would leave a plain key that was never sent; `write_files_together` replaces all or none.
- *What I took from it:* The file layout itself has to stay trustworthy, not just the cryptography.
- *Changed anything?* No.

**Q11. Why always fetch the certificate again?**
- *Claude's answer (summary):* The key used is always one verified moments earlier, so there is no question of whether a saved file was verified, tampered with on disk, or stale. The cost is one round trip.
- *What I took from it:* Re-verifying is cheap, and it removes a whole class of "is this file still good?" decisions.
- *Changed anything?* No.

---

## 4. Where I checked Claude rather than accepting it

- **Hyphen line:** Claude said a change keeping 40 characters was impossible; it is possible, and I had it tested.
- **Known-answer vector:** computed separately before any code existed; Claude's El Gamal matched it line for line.
- **Q1 premise:** Claude corrected my assumption that the LF certificate fails at the signature.
- **Q6 numbers:** recomputed independently; all match.
- **Real server:** `mperkin2`'s downloaded certificate verified and was byte-identical to the spec's test certificate.

## 5. Decisions changed during the build

| Change | Reason |
|---|---|
| The public key range is 2 to p − 2, not the spec's 1 to p − 1. | β = 1 and β = p − 1 leak the key (Round 1, Q20). |
| The plain key file is named `…_plain_AES_key.txt`. | Avoids an ignore pattern hiding the encrypted file (Round 1, E). |
| Key files `*_plain_AES_key.txt` are not committed. | Keys should not be stored in a repository. |
| The GUI step was written in a separate Claude chat. | The Claude Code credit ran out; the GUI follows `design_v1.md` sections 3 and 4 and I tested it myself. |
| Added Decrypt AES Key with `test_decrypt.py`. | Not required by the lab sheet, but needed to check keys classmates send me, so we can test each other's work. |
