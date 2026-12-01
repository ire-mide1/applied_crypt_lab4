# Lab 4: Certificates and El Gamal

This program gets a classmate's certificate from the course server, checks that the professor (the CA) really signed it, and then uses the public key on it to lock a random AES key with El Gamal. Only that classmate can unlock it. It can also unlock keys that classmates send to me.

**Result:** every required step works against the real server.

## Where things are

```
applied_crypt_lab4/
├── README.md                    ← you are here
├── Results/                     ← all outputs and screenshots
├── crypto_client/               ← the program and its tests
├── Requirements_v1.md           ← first requirements
├── Requirements_v2.md           ← requirements after Claude's questions
├── design_v1.md                 ← how the program is built
├── interrogation.md             ← my questions to Claude and what I learned
├── project_chat.md              ← the Claude conversation
├── crypto_message_spec_v3.md    ← the professor's message format
└── Pre_installed_CA_information.txt  ← the professor's public key, p and alpha
```

## Results

### Screenshots

| Screenshot | What it shows |
|---|---|
| [01_cert_verified.png](Results/01_cert_verified.png) | The professor's certificate (`mperkin2`) is genuine |
| [02_no_certificate.png](Results/02_no_certificate.png) | A user with no certificate gets a clear answer |
| [03_aes_key_encrypted.png](Results/03_aes_key_encrypted.png) | An AES key locked for `mperkin2` |
| [04_ca_key_loaded.png](Results/04_ca_key_loaded.png) | The professor's public key read from the CA file |
| [05_aes_key_decrypted.png](Results/05_aes_key_decrypted.png) | A key a classmate sent me, unlocked with my private key |
| [06_classmate_confirmed.png](Results/06_classmate_confirmed.png) | A classmate confirming they unlocked my key |
| [07_my_decryption_confirmed.png](Results/07_my_decryption_confirmed.png) | A classmate confirming I unlocked their key correctly |

### Files

| File | What it is |
|---|---|
| [mperkin2.cert](Results/mperkin2.cert) | The professor's certificate, checked and saved |
| [mperkin2_ioyelaja_AES_enc_key.txt](Results/mperkin2_ioyelaja_AES_enc_key.txt) | The AES key I locked for the professor (uploaded to the shared Drive) |
| `<classmate>_ioyelaja_AES_enc_key.txt` | Keys I locked for classmates |
| `ioyelaja_<classmate>_AES_enc_key.txt` | Keys classmates locked for me |

### Test results

| File | What was tested |
|---|---|
| [test_certs_output.txt](Results/test_certs_output.txt) | The five certificate checks |
| [test_elgamal_output.txt](Results/test_elgamal_output.txt) | El Gamal locking, including a known-answer test |
| [test_cert_files_output.txt](Results/test_cert_files_output.txt) | File names and saving |
| [real_server_certs_output.txt](Results/real_server_certs_output.txt) | Getting and checking `mperkin2`'s certificate from the real server |

Unlocked keys, my private key and the plain AES keys are kept out of the repository on purpose. The server IP and username are hidden in the screenshots.
