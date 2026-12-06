"""
crypto_utils.py — Cryptographic primitives
===========================================
This module contains all low-level cryptographic operations used by the app:

  1. AES-256-GCM  : authenticated encryption of account balances
  2. PBKDF2       : password hashing / key derivation
  3. RSA-2048     : key generation, digital signatures
  4. X.509 / PKI  : Root CA setup, certificate issuance and verification
"""

import os, base64, datetime
from cryptography import x509
from cryptography.x509 import CertificateBuilder, NameAttribute, Name, random_serial_number
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

# ── File paths ────────────────────────────────────────────────────────────────
CA_KEY_FILE  = "ca_key.pem"    # Root CA (bank) RSA private key
CA_CERT_FILE = "ca_cert.pem"   # Root CA self-signed X.509 certificate
VAULT_KEY_FILE = "vault.key"   # AES-256 bank vault key (32 random bytes)

# ── AES-256-GCM (Authenticated Encryption) ───────────────────────────────────
# AES-GCM (Galois/Counter Mode) provides both:
#   - Confidentiality : ciphertext reveals nothing about the plaintext
#   - Integrity/Auth  : a GCM authentication tag detects any tampering
# This makes it "authenticated encryption" — one primitive does both jobs.
# Key size: 256 bits (32 bytes). Nonce size: 96 bits (12 bytes, GCM standard).
# A fresh random nonce is generated for every encryption — never reuse a nonce.

def load_vault_key() -> bytes:
    """Load or generate the bank's AES-256 vault key from disk."""
    if not os.path.exists(VAULT_KEY_FILE):
        # os.urandom uses the OS CSPRNG — cryptographically secure random bytes
        key = os.urandom(32)
        with open(VAULT_KEY_FILE, "wb") as f:
            f.write(key)
    else:
        with open(VAULT_KEY_FILE, "rb") as f:
            key = f.read()
    return key

def encrypt_balance(balance: float, vault_key: bytes) -> str:
    """
    Encrypt a balance with AES-256-GCM.
    Returns a base64-encoded string of: nonce (12 bytes) || ciphertext+tag.
    The nonce is stored alongside the ciphertext so it can be used for decryption.
    """
    aesgcm = AESGCM(vault_key)
    nonce  = os.urandom(12)                           # fresh 96-bit nonce each time
    ct     = aesgcm.encrypt(nonce, str(balance).encode(), None)
    return base64.b64encode(nonce + ct).decode()      # prepend nonce to ciphertext

def decrypt_balance(token: str, vault_key: bytes) -> float:
    """
    Decrypt an AES-256-GCM balance token.
    Raises an exception automatically if the authentication tag is invalid
    (i.e. the ciphertext was tampered with) — this is the 'authenticated' part.
    """
    raw         = base64.b64decode(token)
    nonce, ct   = raw[:12], raw[12:]                  # split out the nonce
    aesgcm      = AESGCM(vault_key)
    return float(aesgcm.decrypt(nonce, ct, None))     # InvalidTag raised if tampered

# ── PBKDF2-HMAC-SHA256 (Password Hashing) ────────────────────────────────────
# Passwords must never be stored in plaintext.
# PBKDF2 (Password-Based Key Derivation Function 2) is a standard (RFC 8018)
# designed specifically for hashing passwords:
#   - Salt  : 16 random bytes prevent rainbow-table / precomputation attacks
#   - Iters : 260,000 iterations of HMAC-SHA256 make brute-force expensive
#   - Output: 32-byte derived key used as the stored password hash

def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256. Returns base64(salt || hash)."""
    salt = os.urandom(16)                             # random 128-bit salt
    kdf  = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=salt, iterations=260_000)
    key  = kdf.derive(password.encode())
    return base64.b64encode(salt + key).decode()      # store salt alongside hash

def verify_password(password: str, stored: str) -> bool:
    """
    Verify a password against a stored PBKDF2 hash.
    Re-derives the hash using the stored salt and compares in constant time
    (timing-safe comparison is handled internally by kdf.verify).
    """
    raw        = base64.b64decode(stored)
    salt, key  = raw[:16], raw[16:]                   # recover the original salt
    kdf        = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                            salt=salt, iterations=260_000)
    try:
        kdf.verify(password.encode(), key)            # constant-time comparison
        return True
    except Exception:
        return False

# ── RSA-2048 Key Generation ───────────────────────────────────────────────────
# RSA is an asymmetric algorithm: a key pair consists of:
#   - Private key : kept secret by the user, used to SIGN transactions
#   - Public key  : shared openly (via certificate), used to VERIFY signatures
# Key size 2048 bits is the current standard minimum for RSA.
# Public exponent 65537 (0x10001) is the standard choice — prime, efficient.

def generate_rsa_keypair():
    """Generate a new RSA-2048 key pair. Returns the private key object."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def serialize_private_key(private_key) -> str:
    """Serialize an RSA private key to a PEM string (unencrypted)."""
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ).decode()

# ── RSA-PSS Digital Signatures ───────────────────────────────────────────────
# RSA-PSS (Probabilistic Signature Scheme) is the recommended RSA signature scheme.
# Signing: private_key.sign(message) → produces a signature only the key owner can create
# Verifying: public_key.verify(signature, message) → confirms authenticity
# Hash: SHA-256 is used to digest the message before signing
# This provides non-repudiation: the signer cannot deny having signed the message.

def sign_transaction(private_key_pem: bytes, message: str) -> str:
    """
    Sign a transaction message with the user's RSA-2048 private key (PSS scheme).
    Returns a base64-encoded signature string.
    """
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = private_key.sign(
        message.encode(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),  # PSS with SHA-256
        hashes.SHA256()
    )
    return base64.b64encode(sig).decode()

def verify_transaction(cert_pem: bytes, message: str, signature: str) -> bool:
    """
    Verify a transaction signature using the public key embedded in the user's X.509 cert.
    Returns True if valid, False if the signature does not match.
    """
    cert       = x509.load_pem_x509_certificate(cert_pem)
    public_key = cert.public_key()                    # extract public key from cert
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

# ── Mini-PKI: Root CA (X.509 Certificates) ───────────────────────────────────
# A Public Key Infrastructure (PKI) solves the key distribution problem:
# "How do I know this public key really belongs to this user?"
# Solution: a trusted Certificate Authority (CA) signs each user's public key,
# producing an X.509 certificate that binds identity (username) to public key.
#
# Our PKI has one level:
#   Root CA (bank) — self-signed cert, signs all user certs
#   User cert      — signed by Root CA, contains username + public key
#
# Anyone can verify a user cert by checking its signature against the CA cert.

def load_or_create_ca():
    """
    Load the Root CA key + cert from disk, or generate them on first run.
    The CA uses RSA-2048 and a self-signed X.509 v3 certificate valid for 10 years.
    """
    if os.path.exists(CA_KEY_FILE) and os.path.exists(CA_CERT_FILE):
        with open(CA_KEY_FILE, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(CA_CERT_FILE, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        return ca_key, ca_cert

    # Generate RSA-2048 key pair for the Root CA
    ca_key  = generate_rsa_keypair()
    ca_name = Name([NameAttribute(NameOID.COMMON_NAME, "CryptoBank Root CA")])

    # Self-signed: subject == issuer (the CA certifies itself as the trust anchor)
    now     = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)                         # self-signed: issuer = subject
        .public_key(ca_key.public_key())
        .serial_number(random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))  # 10-year validity
        .sign(ca_key, hashes.SHA256())                # signed with its own private key
    )

    # Persist CA key and cert to disk
    with open(CA_KEY_FILE, "wb") as f:
        f.write(ca_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
    with open(CA_CERT_FILE, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    print("[+] Root CA generated and saved.")
    return ca_key, ca_cert

def issue_user_cert(username: str, user_pub_key, ca_key, ca_cert) -> bytes:
    """
    The Root CA signs the user's public key to issue an X.509 certificate.
    This certificate cryptographically binds the username (identity) to the public key.
    Valid for 1 year. Signed with the CA's RSA private key using SHA-256.
    """
    now  = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        CertificateBuilder()
        .subject_name(Name([NameAttribute(NameOID.COMMON_NAME, username)]))
        .issuer_name(ca_cert.subject)                 # issuer = Root CA
        .public_key(user_pub_key)
        .serial_number(random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))   # 1-year validity
        .sign(ca_key, hashes.SHA256())                # CA signs with its private key
    )
    return cert.public_bytes(serialization.Encoding.PEM)

def verify_cert_against_ca(cert_pem: bytes) -> bool:
    """
    Verify that a user's X.509 certificate was signed by our Root CA.
    This confirms the user is registered with the bank (PKI trust chain check).
    """
    with open(CA_CERT_FILE, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    user_cert = x509.load_pem_x509_certificate(cert_pem)
    try:
        # Verify the CA's signature on the user cert using the CA's public key
        ca_cert.public_key().verify(
            user_cert.signature,
            user_cert.tbs_certificate_bytes,          # the signed portion of the cert
            padding.PKCS1v15(),                       # X.509 uses PKCS1v15 for cert signing
            user_cert.signature_hash_algorithm,
        )
        return True
    except Exception:
        return False
