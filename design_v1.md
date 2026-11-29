# Lab 4 — Design (v1)

Based on `crypto_message_spec_v3.md`, `Requirements_v2.md` and the code in `crypto_client/`. No code has been written.

## 1. Files and their purpose

| File | Status | Purpose |
|---|---|---|
| `crypto_client/client.py` | changed | Stays the home of networking, file helpers, the `op_*` wrappers and the Tkinter GUI. Gains `get_certificate`, the two new operations, and the new GUI controls. Existing behaviour is unchanged. |
| `crypto_client/certs.py` | new | CA file parsing and certificate verification. It has no Tk and no sockets, so the tests can import it directly. |
| `crypto_client/elgamal.py` | new | El Gamal encryption of the 44-character AES key text (Requirements section 7). It uses only Python integers and `pow`. |
| `crypto_client/test_certs.py` | new | Requirements section 10 steps 1 and 2, offline. It uses the fixture `test_data/mperkin2_test.cert`. |
| `crypto_client/test_elgamal.py` | new | Requirements section 10 step 3, offline: known-answer vector, round trip with a test-only decrypt, format, and freshness of k. |
| `crypto_client/test_cert_files.py` | new | Offline tests of the file-side helpers added to `client.py`: ID validation, output names, and the write-the-set-or-nothing behaviour. |
| `crypto_client/test_real_certs.py` | new | Requirements section 10 step 4, run by you against the real server. It is interactive like `test_real_server.py`: it prompts for IP, port and username and never prints or saves them. |
| `crypto_client/test_vectors.py`, `test_files.py`, `test_real_server.py` | unchanged | Must keep passing (Requirements section 10). |
| `crypto_client/test_data/mperkin2_test.cert` | exists | 501-byte fixture. `.gitattributes` marks `*.cert` as binary so git never rewrites the CRLFs. |
| `Pre_installed_CA_information.txt` | exists | Read-only trust anchor. |

**Why new modules.** The existing code keeps everything in one file, and the tests import it as `client`. Importing `client` pulls in Tkinter. Putting certificate checks and El Gamal in separate modules lets them be tested without a GUI or a network, and keeps `client.py` from growing by several hundred lines. The new modules import nothing from `client.py`, so there are no circular imports.

## 2. New and changed functions

### 2.1 `certs.py`

**Constants and types**
- `CERT_USERNAME_RE`: `[A-Za-z0-9_\-]{1,32}` (no dot). It is used for the cert line 3, for the Andrew ID in the Get Certificate field, and for My Andrew ID. `client.py` re-exports it so tests and the GUI can use `client.CERT_USERNAME_RE`.
- `CA_FILE_NAME = "Pre_installed_CA_information.txt"`.
- `CAFileError(Exception)`: a message that is safe to show.
- `CertRejected(Exception)`: has `check` (one of `format`, `signature`, `username`, `parameters`, `public key range`) and `reason` (short text). `str()` gives `Certificate REJECTED (<check>): <reason>`.
- `CAInfo` (frozen dataclass): `p`, `alpha`, `public_key` (a loaded RSA public key object).
- `VerifiedCert` (frozen dataclass): `username`, `public_key` (β, an int), `raw` (the exact certificate bytes). Only `verify_certificate` creates one, so holding one means all five checks passed.

**Functions**
- `default_ca_path()`: the repo root's CA file, worked out from `__file__` (`Path(__file__).resolve().parent.parent / CA_FILE_NAME`), never from the working directory (Requirements section 3).
- `load_ca_info(path=None) -> CAInfo`: reads the file as text and picks out only three things (Requirements section 3):
  - the single line `p = <digits>`,
  - the single line `alpha = <digits>`,
  - the single PEM block `-----BEGIN PUBLIC KEY----- … -----END PUBLIC KEY-----`.

  Everything else is ignored, including the prose line, the `CA public RSA key = ` label and any stray line. The PEM is loaded with `serialization.load_pem_public_key` and must be an RSA key (`isinstance(..., RSAPublicKey)`). Missing file, missing or duplicated item, bad PEM or non-RSA key all raise `CAFileError` with a short message. It does not compare against `4294967291` or `1000005`; those are test assertions only (Requirements section 3).
- `parse_certificate(data) -> ParsedCert` (internal): check 1, strict format (Requirements section 5.1). Steps in order; each failure raises `CertRejected("format", reason)`:
  1. `data` decodes as ASCII.
  2. It ends with CRLF. Splitting on `\r\n` gives exactly six lines plus one empty string. No line contains a bare `\r` or `\n`. No line is empty.
  3. Lines 1 to 4 fully match their patterns, with one space on each side of `=`. The numbers use `(0|[1-9][0-9]*)` and ASCII digits only (never `\d`). The username matches `CERT_USERNAME_RE`.
  4. Line 5 is exactly 40 hyphens.
  5. Line 6 is strict base64: `b64decode(validate=True)` succeeds, re-encoding gives the same text, and the length is 256 bytes.

  On success it returns `p`, `alpha`, `username`, `public_key`, the signed bytes (the original bytes up to and including the CRLF after line 5, taken by slicing, never rebuilt) and the signature bytes.
- `check_signature(parsed, ca)`: check 2, cryptographic only. It calls `ca.public_key.verify(signature, signed, PSS(MGF1(SHA256), salt_length=32), SHA256)`. `InvalidSignature` becomes `CertRejected("signature", ...)`. Line endings are never touched.
- `verify_certificate(data, requested_id, ca) -> VerifiedCert`: runs the five checks in order and stops at the first failure.
  1. `parse_certificate` (format),
  2. `check_signature`,
  3. username line equals `requested_id` exactly (case-sensitive),
  4. `p` and `alpha` equal `ca.p` and `ca.alpha`,
  5. `2 ≤ β ≤ ca.p − 2`.

### 2.2 `elgamal.py`

- `ElGamalError(Exception)`: a safe message (used when x ≥ p, or the key text is not 44 bytes, and similar).
- `random_k(p)`: `secrets.randbelow(p - 2) + 1`.
- `encrypt_group(group4, beta, p, alpha, k) -> bytes`: for one 4-byte group, reads x as big-endian, stops with `ElGamalError` if x ≥ p, computes `sigma = pow(alpha, k, p)`, `delta = pow(beta, k, p)`, `y2 = x * delta % p`, and returns `sigma` as 4 bytes followed by `y2` as 4 bytes, big-endian.
- `encrypt_key_text(key_text, beta, p, alpha, ks=None) -> bytes`: the whole file (Requirements section 7).
  1. `key_text` (str or ASCII bytes) must be exactly 44 ASCII bytes.
  2. It checks `2 ≤ beta ≤ p − 2` again as defence in depth.
  3. It splits the text into 11 groups.
  4. For each group it takes k from `ks[i]` if `ks` was given (test-only; the GUI never passes it, and the list must have 11 values in range), otherwise a new `random_k(p)`.
  5. It base64-encodes each 8-byte result to 12 characters.
  6. It returns the 11 lines joined, each followed by `\r\n`, as ASCII bytes with no other content.

  There is no decrypt function here. The tests carry their own test-only decrypt (Requirements section 10 step 3).

### 2.3 `client.py`: network layer

- `read_message(sock, max_payload=MAX_PAYLOAD)` and `exchange(..., max_payload=MAX_PAYLOAD)`: a new optional limit, passed down. A reply that declares more than the limit raises the existing `ClientError(UNEXPECTED_REPLY)` before any payload is read. All current callers use the default, so their behaviour is unchanged.
- `MAX_CERT_REPLY = 4096` and `NO_CERT_DETAIL = "no certificate for that user"`.
- `request_get_certificate(host, port, username, cert_username) -> bytes | None`:
  - the exchange uses `type="get_certificate"`, `extra={"cert_username": cert_username}`, `expect="certificate_result"`, `max_payload=MAX_CERT_REPLY`;
  - if the exchange raises `ServerError` and `exc.detail == NO_CERT_DETAIL`, it returns `None`; any other `ServerError` propagates as the generic server error (Requirements section 4);
  - on success it returns the payload bytes exactly as received.
  - It also checks `cert_username` against `CERT_USERNAME_RE` and raises a `ClientError` if it is invalid, so a bad name can never reach the wire even if a caller forgets.

### 2.4 `client.py`: helpers and operations

- `validate_andrew_id(text, label) -> str`: trims whitespace, keeps case, and requires a full match of `CERT_USERNAME_RE`. Otherwise it raises `ClientError("<label> must be 1-32 characters from A-Z a-z 0-9 _ -")`.
- Name helpers (all return `Path`s inside a chosen folder):
  - `cert_path(folder, andrew_id)` gives `<id>.cert`;
  - `encrypted_key_path(folder, recipient, sender)` gives `<recipient>_<sender>_encrypted_AES_key.txt`;
  - `plain_key_path(folder, recipient, sender)` gives `<recipient>_<sender>_plain_AES_key.txt`.
- `op_get_certificate(host, port, username, cert_id, ca) -> VerifiedCert | None`: worker-thread function. It calls `request_get_certificate`, returns `None` for "no certificate", otherwise calls `certs.verify_certificate`. It writes nothing.
- `op_encrypt_aes_key(host, port, username, recipient, ca) -> dict | None`: worker-thread function.
  1. fetch and verify the recipient's certificate exactly as above (returns `None` for "no certificate");
  2. only after it verifies, generate the key with `secrets.token_bytes(32)` and its 44-character base64 text;
  3. `elgamal.encrypt_key_text(text, cert.public_key, ca.p, ca.alpha)`;
  4. return the three payloads (`cert.raw`, the plain key text and the encrypted file bytes), writing nothing.

  The worker's result holds secret data in memory only. It is never printed or logged.
- `write_files_together(items)` (`items` is a list of `(path, bytes)`): writes every item to a temporary name in its folder, then replaces the real names with `os.replace`. If any temporary write fails, it removes the temporaries it made and raises a `ClientError`, so a failed run leaves the existing files untouched. This gives "all of them or none" (Requirements section 8) as far as the operating system allows. The plain key is written with no trailing newline (Requirements section 6).
- `write_certificate(cert, folder)`: writes `<id>.cert` byte for byte (single item through the same function).
- The header comment at the top of `client.py` is updated to say four network requests (Requirements section 12).

### 2.5 `client.py`: App methods (GUI layer)

- `load_ca()`: called once in `__init__`. It sets `self.ca` or `self.ca_error` (see section 4).
- `require_ca()`: raises `ClientError(self.ca_error)` if the CA file did not load.
- `do_get_certificate()` and `do_encrypt_aes_key()`: the two handlers. They are described step by step in section 3.
- `handle_exception` gets new branches (section 5). `set_status` and `STATUS_COLOURS` are unchanged.

## 3. Message flows

Both flows use the existing pattern: do all dialogs and checks on the main thread first, run the network call in a worker thread, then come back to the main thread to write files. The worker never touches a widget.

### 3.1 Get Certificate

Main thread, on Run:
1. If another job is running, return (existing `busy` check).
2. `require_ca()`.
3. `connection()` validates host, port and server username (existing).
4. `validate_andrew_id` on the Andrew ID field (trimmed, case kept).
5. `askdirectory`: the user picks the folder. Cancelling raises `Cancelled` and nothing happens.
6. `confirm_replace([<id>.cert])`: asks if `<id>.cert` already exists. Declining raises `Cancelled`.
7. `start_worker(op_get_certificate, ...)`.

Worker thread:
8. `request_get_certificate` opens a new TCP connection, sends the header with `type`, `username`, `payload_len: 0`, `cert_username` (spec section 4.1), reads one reply, and closes.
9. `no certificate for that user` gives `None`. A reply over 4,096 bytes gives `ClientError("Unexpected reply from server.")`. Another `error` gives `ServerError`.
10. `certs.verify_certificate` runs the five checks in order and stops at the first failure with `CertRejected`.
11. Return the `VerifiedCert`.

Main thread, via the results queue:
12. `None`: status `No certificate for that user`, black, no `ERROR:` prefix. Nothing is written.
13. `VerifiedCert`: write `<id>.cert` from `cert.raw`, then show `Certificate VERIFIED for <id>. Saved <id>.cert.` in green. (The "Saved …" part is a small addition to Requirements section 5's wording; tell me if you want the bare sentence only.)
14. An exception goes through `handle_exception` (section 5). A rejected certificate is shown red and is never saved.

### 3.2 Encrypt AES Key for User

Main thread, on Run:
1. `busy` check, then `require_ca()`.
2. `connection()` and `validate_andrew_id` on the recipient field.
3. If My Andrew ID is empty, fill it from Username. Then `validate_andrew_id` on it (Requirements section 9).
4. `askdirectory` for the folder (cancel means nothing happens).
5. Compute the three target paths: `<recipient>.cert`, the encrypted key file and the plain key file.
6. `confirm_replace` of the three as one set: if any exist, one question lists them. The note warns that replacing the plain key invalidates what was sent earlier. Declining raises `Cancelled` and nothing is touched.
7. `start_worker(op_encrypt_aes_key, ...)`.

Worker thread:
8. Fetch the recipient's certificate over a new connection and verify all five checks, exactly as in 3.1 steps 8 to 10. It always fetches again; a saved `.cert` is never used (Requirements section 9).
9. If the certificate is missing or rejected, the worker returns or raises here, and **no key is generated**.
10. Generate the AES key with `secrets.token_bytes(32)` and its 44-character text.
11. El Gamal encrypt the text under β, with a fresh k for each group.
12. Return `{cert bytes, plain key text, encrypted bytes}`.

Main thread:
13. `None`: status `No certificate for that user`, nothing written.
14. Result: `write_files_together` writes `<recipient>.cert`, the encrypted key file and the plain key file. Status: `Encrypted AES key for <recipient>. Wrote <names>.` in black. It never includes the key or any k.
15. An exception goes through `handle_exception`; because the worker writes nothing, a failed run leaves the folder as it was.

**Folder before worker.** Both flows ask for the folder before the network call, as Requirements section 3 and Requirements section 4 require. A rejected certificate or a "no certificate" answer therefore wastes a dialog, but nothing is ever written until all checks have passed.

## 4. GUI changes

- **Connection bar.** A new "My Andrew ID:" label and entry go on the second row, in the same columns as the Username label and entry (columns 4 and 5), beside the Operation dropdown. The window's minimum width stays as it is.
- **Operation list.** `OPERATIONS` gets two entries appended: `Get Certificate` and `Encrypt AES Key for User`. The first six keep their order and behaviour.
- **Panels.** The `PANELS` field tuples are `(key, label, filetypes)` and `build_panel` always adds a Browse button. A field whose `filetypes` is `None` becomes a plain entry with no Browse button; that is the only change to `build_panel`.
  - `Get Certificate`: hint line; field `Andrew ID:`; Run.
  - `Encrypt AES Key for User`: hint line; field `Recipient Andrew ID:`; Run.
  - The hint lines say what is saved and that the key is never shown.
- **Handlers.** `self.handlers` gets two entries.
- **Startup.** `App.__init__` calls `load_ca()` after the status label exists. If loading fails, the error is shown in the status line immediately. Other operations are not disabled.
- **Status line.** The existing colours are reused: green for VERIFIED, red for REJECTED, black for information, "No certificate" and errors. Nothing ever displays a key or a k value. `handle_exception` never shows raw exception text.
- **Run button state.** Unchanged: all Run buttons are disabled while a worker is running.

## 5. Error handling

All exceptions end up in `App.handle_exception`, the one place that turns them into a status line. Raw exception text is never shown.

| Situation | Raised as | Shown |
|---|---|---|
| CA file missing, unreadable, or fails parsing (non-RSA key, bad `p`, etc.) | `CAFileError` at startup | The message in the status line at startup. Running either certificate operation shows the same message again and does nothing. Other operations work. |
| Invalid host, port, or server username | `ClientError` (existing) | `ERROR: <message>` |
| Invalid Andrew ID or My Andrew ID | `ClientError` from `validate_andrew_id` | `ERROR: Andrew ID must be 1-32 characters from A-Z a-z 0-9 _ -` (the label names the field) |
| Server says `no certificate for that user` | `request_get_certificate` returns `None` | `No certificate for that user`, black, no prefix, nothing saved |
| Any other `error` reply | `ServerError` (existing) | `ERROR: Server returned an error (<detail>)` |
| Reply over 4,096 bytes, wrong reply type, malformed header or payload | `ClientError(UNEXPECTED_REPLY)` | `ERROR: Unexpected reply from server.` Not a certificate check. |
| Timeout, refused, reset, DNS failure | existing `ClientError` messages | `ERROR: <existing message>` |
| Certificate fails a check | `CertRejected` (from the worker) | `Certificate REJECTED (<check>): <reason>`, red. Nothing is saved. In Encrypt, no key is generated. |
| x ≥ p, key text not 44 bytes, β out of range inside `elgamal` | `ElGamalError` | `ERROR: <message>`. These should be unreachable after verification; they are internal guards. |
| Cannot write an output file | `ClientError` from `write_files_together` | `ERROR: Cannot write <name>: <reason>`. Temporaries are removed and existing files are untouched. |
| User cancels a dialog or declines replacement | `Cancelled` (existing) | `Cancelled.` Nothing is written. |
| Anything unexpected | any other exception | `ERROR: Unexpected internal error (<ExceptionClassName>)` (existing) |

**Rules that follow from this**
- Verification happens in the worker before the result is returned, so the main thread only ever sees a `VerifiedCert` and can only write a certificate that passed. A rejected one cannot be written by mistake.
- Nothing is written from the worker. All file writes happen in the "done" callback on the main thread, after every check has passed.
- The AES key and k values exist only in function locals and in the file bytes being written. They are not stored on `App`, not logged, and not put in the status line or in exception text.

## 6. Test plan (mapping to Requirements section 10)

1. **CA parsing** (`test_certs.py`): the real file gives `p = 4294967291`, `alpha = 1000005` and a 2048-bit RSA key; a temp file with a stray trailing line still parses; a missing file, a missing item and a non-RSA PEM are rejected.
2. **Certificate checks** (`test_certs.py`, fixture): each case asserts the specific check that fails.
   - unmodified fixture verifies;
   - `=` or a digit turned into a letter in lines 1 to 4: **format**;
   - a digit changed to another digit in lines 1 to 4: **signature**;
   - hyphen line: count changed, and one hyphen replaced by `=` with the count kept at 40, both **format**;
   - one character of line 6 changed: **format** or **signature**;
   - LF line endings: **format**;
   - requested username different: **username**;
   - public key set to 1 or p−1 in a test-built certificate: **public key range**. (This needs a certificate whose signature still matches. The tests therefore call the check with a modified `ParsedCert`, or test `check_range` through a small internal function, not through a forged signature.)
3. **El Gamal** (`test_elgamal.py`): the known-answer vector in Requirements section 10 with the given `ks`; the round trip with a test-only decrypt; 11 lines of 12 characters each ending in CRLF; two runs on the same key differ.
4. **Real server** (`test_real_certs.py`, run by you): `mperkin2` verifies and is byte-identical to the fixture; `nocert-test-0` gives "No certificate for that user".
5. **GUI**: manual, last.
6. **End to end**: manual, with the instructor.
- `test_cert_files.py` covers ID validation, names, `write_files_together` (all three written; nothing changed after a forced failure) and the oversize-reply limit through `read_message` with a socket pair.
- After every change, `test_vectors.py` and `test_files.py` are re-run.

## 7. Points for you to confirm

1. **Range-check test.** Requirements section 10 asks for a failing β of 1 or p−1, but a forged signature can't be built without the CA's private key. Decided: test check 5 directly on a parsed certificate, not through a full forged file.
2. **Added sanity check on the CA file** (`p ≥ 5`, `1 < alpha < p`): dropped. The pre-installed file is the trust anchor and the tests assert its values.
3. **"Saved …" in the success message** in section 3.1 step 13: decided, keep "Saved <id>.cert." because it tells the user where the file went.
4. **Extra test files** (`test_cert_files.py`, `test_real_certs.py`) and the `max_payload` parameter on `read_message` and `exchange` are additions beyond Requirements section 10 and Requirements section 12. Decided: approved. `max_payload` is how the 4,096-byte cap is implemented, and `test_real_certs.py` is needed for the real-server step.

## 8. Changes from design

What was built differently from this design, and why.

| Change | Reason |
|---|---|
| The GUI step (section 2.5, section 3, section 4) was written in a separate Claude chat, not in Claude Code. | The Claude Code credit ran out after the network and file layer was finished. The GUI follows section 3 and section 4 exactly; I ran it and all tests myself. |
| `request_get_certificate` also checks `cert_username` locally, and the name helpers reject IDs that could escape the chosen folder. | A bad Andrew ID can never reach the wire or a file path, even if a caller forgets to validate. |
| `write_files_together` also keeps backups of files it replaces and restores them if a later rename fails, not only removing temporaries. | section 2.4 promised "existing files untouched" on failure; restoring backups is what makes that true during the replace step as well. |
| Two test-helper bugs in `test_cert_files.py` were fixed: a Windows connection reset on an over-cap reply, and a hang when the fake reply never closed. | Both were in the test code, not in `client.py`. The client behaved correctly in both cases. |
| The Encrypt AES Key for User confirmation note reads "All three files are replaced together" even when only `<recipient>.cert` exists. | Cosmetic wording; noted, left as is. |

