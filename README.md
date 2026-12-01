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
| [01_cert_verified.png](Results\Screenshots\mperkin_certicate_verified.png) | The professor's certificate is genuine |
| [02_no_certificate.png](Results\Screenshots\no_certificate_for_invalid_user.png) | An invalid user gets a no certificate answer |
| [03_aes_key_encrypted.png](Results\Screenshots\encrypted_aes_key_obed.png) | An AES key locked for classmate |
| [04_ca_key_loaded.png](Results\Screenshots\CA_key_verifying_certificate.png) | The professor's public key read from the CA file |
| [05_aes_key_decrypted.png](Results\Screenshots\decryptyed_key_sent_to _me.png) | A key a classmate sent me, unlocked with my private key |


Unlocked keys, my private key and the plain AES keys are kept out of the repository on purpose. The server IP and username are hidden in the screenshots.
