# CryptoBank — Cryptography Course Project Report

**Course:** Applied Cryptography  
**Project:** CryptoBank — A Simple Cryptographic Banking Application  
**Language:** Python 3.11  
**Library:** `cryptography` v41.0.3  

---

## 1. Application Overview

CryptoBank is a simple command-line banking ap  plication that demonstrates how real cryptographic tools are integrated into a software project. The app supports multiple users who can register, log in, and perform basic banking operations: deposit, withdraw, and transfer funds between accounts.

The application is intentionally simple — the goal is not to build a production bank, but to demonstrate correct and coherent use of cryptographic primitives in a realistic context.

### What the app does

- Users **register** with a username and password
- Users **log in** with their credentials
- Logged-in users can **check their balance**, **deposit**, **withdraw**, and **transfer** funds
- Every transaction is **digitally signed** by the user before being processed
- All account balances are **encrypted at rest** using authenticated encryption
- Every user has an **X.509 certificate** issued by the bank's Root CA

### File structure

```
crypto_final.py   — entry point, CLI menus
auth.py           — register and login logic
bank.py           — deposit, withdraw, transfer operations
crypto_utils.py   — all cryptographic primitives
```

### Data files created at runtime

| File | Contents |
|---|---|
| `ca_key.pem` | Root CA RSA-2048 private key |
| `ca_cert.pem` | Root CA self-signed X.509 certificate |
| `vault.key` | AES-256 bank vault key (32 random bytes) |
| `users.json` | Usernames, PBKDF2 hashes, RSA keys, X.509 certs |
| `accounts.json` | AES-256-GCM encrypted account balances |

---

## 2. Cryptographic Design

The app uses four distinct cryptographic tools, each chosen for a specific purpose. Below is a summary before going into detail on each one.

| Tool | Algorithm | Purpose |
|---|---|---|
| Password hashing | PBKDF2-HMAC-SHA256 | Secure user authentication |
| Authenticated encryption | AES-256-GCM | Protect account balances at rest |
| Digital signatures | RSA-2048 with PSS | Authorize and authenticate transactions |
| Public Key Infrastructure | X.509 / RSA-2048 | Bind user identities to public keys |

---

## 3. User Authentication — PBKDF2-HMAC-SHA256

### Why not store passwords in plaintext?

If the `users.json` file were ever leaked, plaintext passwords would immediately expose every user's account. Even storing a simple SHA-256 hash is not enough — an attacker could use precomputed rainbow tables to reverse common passwords instantly.

### What is PBKDF2?

PBKDF2 (Password-Based Key Derivation Function 2, RFC 8018) is a standard algorithm specifically designed for hashing passwords. It has three key properties:

- **Salt:** A random 16-byte value generated per user. This means two users with the same password will have completely different stored hashes, defeating rainbow tables.
- **Iterations:** The hash function (HMAC-SHA256) is applied 260,000 times in a chain. This makes computing a single hash slow (~100ms), which makes brute-force attacks extremely expensive.
- **Output:** A 32-byte derived key that is stored as the password hash.

### What is stored

The stored value is `base64(salt || hash)` — the salt is prepended to the hash so it can be recovered at verification time without storing it separately.

### Code snippet — hashing a password (`crypto_utils.py`)

```python
def hash_password(password: str) -> str:
    salt = os.urandom(16)                         # random 128-bit salt
    kdf  = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=salt, iterations=260_000)
    key  = kdf.derive(password.encode())
    return base64.b64encode(salt + key).decode()  # store salt alongside hash
```

### Code snippet — verifying a password (`crypto_utils.py`)

```python
def verify_password(password: str, stored: str) -> bool:
    raw       = base64.b64decode(stored)
    salt, key = raw[:16], raw[16:]                # recover the original salt
    kdf       = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                           salt=salt, iterations=260_000)
    try:
        kdf.verify(password.encode(), key)        # constant-time comparison
        return True
    except Exception:
        return False
```

### Terminal interaction — registering and logging in

```
===== CryptoBank =====
1) Register
2) Login
0) Exit
Select: 1
Choose a username: alice
Choose a password: mypassword123
[+] Registered 'alice'. Certificate issued by Root CA.

Select: 2
Username: alice
Password: mypassword123
[+] Welcome, alice!
```

### What is stored in users.json (password field only)

```json
{
  "alice": {
    "password_hash": "aGV5dGhpcmlzbXlzYWx0aGFzaGVkcGFzc3dvcmQ=..."
  }
}
```

The actual password is never stored — only the PBKDF2 hash.

---

## 4. Authenticated Encryption — AES-256-GCM

### What data is protected

Account balances stored in `accounts.json` are encrypted. Without the vault key, the file reveals nothing about any user's balance.

### Why AES-GCM specifically?

AES-GCM (Advanced Encryption Standard in Galois/Counter Mode) is an **authenticated encryption** scheme. This means it provides two guarantees in one operation:

- **Confidentiality:** The ciphertext reveals nothing about the plaintext balance.
- **Integrity + Authenticity:** GCM appends an authentication tag to the ciphertext. If anyone modifies the ciphertext (e.g. manually editing `accounts.json` to change a balance), decryption will fail with an `InvalidTag` exception. The data cannot be tampered with silently.

This is why it is called "authenticated encryption" — it is both encrypted AND authenticated.

### Key and nonce

- **Key:** 256-bit (32 bytes), generated once with `os.urandom(32)` and stored in `vault.key`. This is the bank's master vault key.
- **Nonce:** 96-bit (12 bytes), generated fresh with `os.urandom(12)` for every single encryption. The nonce is prepended to the ciphertext so it can be recovered at decryption time. **Reusing a nonce with the same key would be catastrophic for GCM security** — this is why a fresh one is generated every time.

### Code snippet — encrypting a balance (`crypto_utils.py`)

```python
def encrypt_balance(balance: float, vault_key: bytes) -> str:
    aesgcm = AESGCM(vault_key)
    nonce  = os.urandom(12)                          # fresh 96-bit nonce each time
    ct     = aesgcm.encrypt(nonce, str(balance).encode(), None)
    return base64.b64encode(nonce + ct).decode()     # nonce prepended to ciphertext
```

### Code snippet — decrypting a balance (`crypto_utils.py`)

```python
def decrypt_balance(token: str, vault_key: bytes) -> float:
    raw       = base64.b64decode(token)
    nonce, ct = raw[:12], raw[12:]                   # split out the nonce
    aesgcm    = AESGCM(vault_key)
    return float(aesgcm.decrypt(nonce, ct, None))    # raises InvalidTag if tampered
```

### What accounts.json looks like

```json
{
  "alice": "3q2+7wAAAAAAAAAAAAAAABcK9mXp...",
  "bob":   "Kf3+7wBBBBBBBBBBBBBBBBBBBB..."
}
```

Each value is `base64(nonce || ciphertext || GCM_tag)`. The balance is completely hidden.

---

## 5. Digital Signatures — RSA-2048 with PSS

### What is signed and why

Every transaction (deposit, withdraw, transfer) is digitally signed by the user before it is processed. The signed message is a plain string describing the operation, for example:

```
DEPOSIT 100.0 to alice
WITHDRAW 50.0 from alice
TRANSFER 25.0 from alice to bob
```

Signing a transaction provides:

- **Authentication:** Only the holder of the private key could have produced this signature. It proves the transaction came from the legitimate user.
- **Non-repudiation:** The user cannot later deny having authorized the transaction, because only they have the private key.
- **Integrity:** If the transaction message were altered after signing, verification would fail.

### RSA-PSS

RSA-PSS (Probabilistic Signature Scheme) is the modern, recommended RSA signature scheme. It uses randomized padding which makes it provably secure. The hash function used is SHA-256, which produces a 256-bit digest of the message before signing.

Each user gets their own RSA-2048 key pair generated at registration:
- **Private key:** Used to sign transactions. Stored in `users.json`.
- **Public key:** Embedded in the user's X.509 certificate. Used to verify signatures.

### Code snippet — signing a transaction (`crypto_utils.py`)

```python
def sign_transaction(private_key_pem: bytes, message: str) -> str:
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = private_key.sign(
        message.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return base64.b64encode(sig).decode()
```

### Code snippet — verifying a transaction (`crypto_utils.py`)

```python
def verify_transaction(cert_pem: bytes, message: str, signature: str) -> bool:
    cert       = x509.load_pem_x509_certificate(cert_pem)
    public_key = cert.public_key()                   # extract public key from cert
    try:
        public_key.verify(
            base64.b64decode(signature),
            message.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False
```

### Code snippet — transaction flow in bank.py

```python
msg = f"DEPOSIT {amount} to {username}"
sig = sign_transaction(users[username]["private_key"].encode(), msg)

if not verify_transaction(users[username]["certificate"].encode(), msg, sig):
    print("[!] Signature verification failed. Transaction aborted.")
    return

balance = get_balance(username, vault_key)
set_balance(username, balance + amount, vault_key)
```

### Terminal interaction — deposit with signature

```
===== Banking Menu (alice) =====
1) Check balance
2) Deposit
3) Withdraw
4) Transfer
0) Logout
Select: 2
Deposit amount: $500
    Signature verified ✓
[+] Deposited $500.00. New balance: $500.00
```

---

## 6. Mini-PKI — X.509 Certificates and Root CA

### The key distribution problem

Digital signatures require a public key to verify. But how does the verifier know the public key actually belongs to the claimed user? Without a trust mechanism, an attacker could substitute their own public key.

### Solution: Public Key Infrastructure (PKI)

A Certificate Authority (CA) is a trusted third party that signs public keys, producing X.509 certificates. A certificate cryptographically binds an identity (e.g. username "alice") to a public key. Anyone who trusts the CA can verify any certificate it has issued.

### Our PKI structure

The bank acts as the Root CA. It has a single-level PKI:

```
Root CA (CryptoBank Root CA)
  └── alice's certificate   (signed by Root CA)
  └── bob's certificate     (signed by Root CA)
  └── ...
```

- The Root CA has a **self-signed** X.509 certificate (it certifies itself as the trust anchor). Valid for 10 years.
- Every user gets a certificate signed by the Root CA at registration. Valid for 1 year.
- The certificate contains: the username (Common Name), the user's RSA public key, validity dates, and the CA's digital signature over all of this.

### Code snippet — generating the Root CA (`crypto_utils.py`)

```python
ca_key  = generate_rsa_keypair()
ca_name = Name([NameAttribute(NameOID.COMMON_NAME, "CryptoBank Root CA")])
now     = datetime.datetime.now(datetime.timezone.utc)

ca_cert = (
    CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)                        # self-signed: issuer = subject
    .public_key(ca_key.public_key())
    .serial_number(random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=3650))
    .sign(ca_key, hashes.SHA256())               # signed with its own private key
)
```

### Code snippet — issuing a user certificate (`crypto_utils.py`)

```python
def issue_user_cert(username: str, user_pub_key, ca_key, ca_cert) -> bytes:
    now  = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        CertificateBuilder()
        .subject_name(Name([NameAttribute(NameOID.COMMON_NAME, username)]))
        .issuer_name(ca_cert.subject)            # issuer = Root CA
        .public_key(user_pub_key)
        .serial_number(random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(ca_key, hashes.SHA256())           # CA signs with its private key
    )
    return cert.public_bytes(serialization.Encoding.PEM)
```

### Code snippet — verifying a cert against the Root CA (`crypto_utils.py`)

```python
def verify_cert_against_ca(cert_pem: bytes) -> bool:
    with open(CA_CERT_FILE, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    user_cert = x509.load_pem_x509_certificate(cert_pem)
    try:
        ca_cert.public_key().verify(
            user_cert.signature,
            user_cert.tbs_certificate_bytes,     # the signed portion of the cert
            padding.PKCS1v15(),
            user_cert.signature_hash_algorithm,
        )
        return True
    except Exception:
        return False
```

### Where PKI is used in the app

1. **Registration:** Root CA issues a certificate for every new user's public key.
2. **Every transaction:** The user's public key is retrieved from their certificate (not stored raw) to verify the transaction signature.
3. **Transfers:** Before sending funds, the recipient's certificate is verified against the Root CA — confirming they are a legitimate registered user of the bank.

### Terminal interaction — transfer with PKI check

```
Select: 4
Transfer to (username): bob
    Recipient certificate verified against Root CA ✓
Transfer amount: $100
    Signature verified ✓
[+] Transferred $100.00 to 'bob'.
    Your new balance: $400.00
```

---

## 7. Key Management Summary

| Key | Type | Size | How generated | Where stored | How used |
|---|---|---|---|---|---|
| Root CA private key | RSA | 2048 bits | `os.urandom` via RSA keygen | `ca_key.pem` | Signs user certificates |
| Vault key | AES | 256 bits | `os.urandom(32)` | `vault.key` | Encrypts/decrypts all balances |
| User private key | RSA | 2048 bits | `os.urandom` via RSA keygen | `users.json` | Signs transactions |
| User public key | RSA | 2048 bits | Derived from private key | Inside X.509 cert in `users.json` | Verifies transaction signatures |

All random values are generated using `os.urandom()`, which reads from the operating system's cryptographically secure pseudo-random number generator (CSPRNG).

---

## 8. Algorithm Selection Justification

| Algorithm | Why chosen |
|---|---|
| AES-256-GCM | Industry standard authenticated encryption. 256-bit key provides strong security. GCM mode is fast and provides both confidentiality and integrity in one step. |
| PBKDF2-HMAC-SHA256 | RFC 8018 standard for password hashing. Built into the `cryptography` library. 260,000 iterations follows NIST SP 800-132 recommendations. |
| RSA-2048 | Well-established asymmetric algorithm. 2048-bit key is the current standard minimum. PSS padding is provably secure. |
| SHA-256 | Used as the hash function inside PBKDF2 and RSA-PSS. 256-bit output, collision resistant, NIST approved. |
| X.509 v3 | The universal standard for public key certificates. Used in TLS, email, code signing, etc. |

---

## 9. Potential Defence Questions and Answers

### General

**Q: What is the difference between encryption and authenticated encryption?**

Regular encryption (e.g. AES-CBC) only provides confidentiality — it hides the data but does not detect tampering. Authenticated encryption (e.g. AES-GCM) provides both confidentiality AND integrity. GCM appends an authentication tag to the ciphertext. If the ciphertext is modified in any way, decryption raises an error. This means an attacker cannot silently alter an encrypted balance.

**Q: Why do you use both symmetric (AES) and asymmetric (RSA) cryptography? Why not just one?**

They serve different purposes. AES-GCM is used for encrypting data at rest (balances) because symmetric encryption is fast and efficient for bulk data. RSA is used for digital signatures because it is asymmetric — the private key signs and the public key verifies, which is what you need for non-repudiation. You cannot achieve non-repudiation with symmetric encryption because both parties share the same key.

---

### PBKDF2 / Authentication

**Q: Why use PBKDF2 instead of just SHA-256 to hash passwords?**

SHA-256 is a fast hash function — it can compute billions of hashes per second on modern hardware. This makes brute-force attacks trivial. PBKDF2 is intentionally slow due to its iteration count (260,000 here), making each guess take ~100ms. It also uses a salt to prevent precomputed attacks. SHA-256 alone has neither of these properties.

**Q: What is the salt for and why is it random per user?**

The salt is a random value mixed into the password before hashing. It ensures that two users with the same password produce different hashes. Without a salt, an attacker could precompute a table of hashes for common passwords (a rainbow table) and look up any hash instantly. With a unique salt per user, they would need a separate table for every user, which is computationally infeasible.

**Q: What does "constant-time comparison" mean and why does it matter?**

A normal string comparison (`==`) returns as soon as it finds the first differing character. This means it takes slightly longer to compare strings that match in the first few characters. An attacker could measure these tiny timing differences to guess the correct hash one character at a time (a timing attack). `kdf.verify()` compares all bytes regardless of where the first difference is, so the time taken reveals nothing about the hash.

---

### AES-GCM

**Q: What is a nonce and why must it be unique?**

A nonce (number used once) is a random value used as input to the encryption algorithm alongside the key. In GCM mode, if the same nonce is ever reused with the same key, an attacker can XOR two ciphertexts together and cancel out the keystream, completely breaking confidentiality. This is why a fresh 12-byte random nonce is generated for every single encryption operation.

**Q: What is the GCM authentication tag?**

GCM produces a 128-bit authentication tag alongside the ciphertext. This tag is a MAC (Message Authentication Code) computed over the ciphertext using the key. During decryption, the tag is recomputed and compared. If they do not match — meaning the ciphertext was altered — decryption raises an `InvalidTag` exception and returns nothing. This is what makes GCM "authenticated."

**Q: Why is the vault key shared across all users rather than per-user?**

For simplicity, and because it still meets the requirement. The vault key is a bank-level secret (like a bank's master key for its vault). In a real system you might derive per-user keys, but that adds complexity. The security model here is: the vault key is secret, so all balances are protected. If the vault key is compromised, all balances are exposed — but the same would be true of a database encryption key in a real bank system.

---

### RSA / Digital Signatures

**Q: What is non-repudiation and how do signatures provide it?**

Non-repudiation means a user cannot deny having performed an action. Because only Alice holds her private key, only she could have produced a valid signature on a transaction message. If the signature verifies correctly against her public key (from her certificate), it is proof she authorized the transaction. She cannot later claim she did not.

**Q: Why RSA-PSS instead of RSA-PKCS1v15 for signatures?**

PKCS1v15 is the older, deterministic RSA padding scheme. It has known theoretical weaknesses. PSS (Probabilistic Signature Scheme) uses randomized padding and is provably secure in the random oracle model. PSS is the recommended scheme in modern standards (e.g. NIST, RFC 8017).

**Q: What exactly is being signed in a transaction?**

A plain string describing the operation, for example `"DEPOSIT 100.0 to alice"`. This string is hashed with SHA-256 and then the RSA-PSS signature is computed over the hash. The message includes the username and amount so the signature is specific to that exact transaction — a signature on a $100 deposit cannot be replayed as a $1000 deposit.

---

### PKI / X.509

**Q: What is a Certificate Authority and why do we need one?**

A CA is a trusted entity that signs public keys. Without a CA, if Alice sends Bob her public key, Bob has no way to know it is really Alice's key and not an attacker's. The CA solves this by issuing a certificate: a signed statement saying "I, the CA, certify that this public key belongs to Alice." Anyone who trusts the CA can verify any certificate it has issued.

**Q: What is a self-signed certificate?**

A self-signed certificate is one where the issuer and the subject are the same entity — the CA signs its own certificate. This is the trust anchor: you have to trust it explicitly because there is no higher authority to verify it. In our app, the Root CA's certificate is self-signed. In the real world, browsers come pre-installed with a list of trusted Root CA certificates.

**Q: What does an X.509 certificate actually contain?**

An X.509 certificate contains: the subject's identity (Common Name, e.g. "alice"), the subject's public key, the issuer's identity (e.g. "CryptoBank Root CA"), validity dates (not before / not after), a serial number, and the CA's digital signature over all of the above. The signature is what makes it trustworthy — it cannot be forged without the CA's private key.

**Q: How is the PKI used during a transfer?**

Before processing a transfer, the recipient's X.509 certificate is verified against the Root CA's public key. This confirms the recipient is a legitimate user registered with the bank. The sender's transaction is then signed with their private key and verified using the public key from their own certificate. Both checks must pass before any funds move.

**Q: What is the difference between the Root CA signing a certificate and a user signing a transaction?**

Both use RSA signatures, but for different purposes. The CA signing a certificate uses PKCS1v15 padding (the standard for X.509 certificate signatures). The user signing a transaction uses PSS padding (the modern recommended scheme for application-level signatures). The CA signature certifies identity; the user signature authorizes an action.

---

## 10. Limitations and Simplifications

These are intentional simplifications made to keep the project within scope:

- **Private keys stored server-side:** In a real system, the user's private key would never leave their device. Here it is stored in `users.json` for simplicity.
- **Single-level PKI:** A real PKI often has intermediate CAs between the Root CA and end-entity certificates. Our PKI has only one level (Root CA → user).
- **No certificate revocation:** There is no mechanism to revoke a certificate if a user's key is compromised. A real PKI would include a Certificate Revocation List (CRL) or OCSP.
- **No TLS / network security:** The app runs locally. In a real deployment, all communication would be over TLS.
- **Vault key stored in plaintext:** The `vault.key` file is unencrypted. In production it would be protected by a Hardware Security Module (HSM) or key management service.
