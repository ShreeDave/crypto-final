"""
auth.py — User Registration and Login
======================================
Handles user sign-up and authentication.

Cryptographic operations used here:
  - PBKDF2-HMAC-SHA256 : hash the password on register, verify it on login
  - RSA-2048            : generate a key pair for each new user
  - X.509               : Root CA issues a certificate for each new user
  - AES-256-GCM         : encrypt the initial account balance on register
"""

import json, os
from crypto_utils import (
    hash_password, verify_password,
    generate_rsa_keypair, serialize_private_key,
    issue_user_cert, encrypt_balance
)

USERS_FILE    = "users.json"    # stores username, password hash, private key, certificate
ACCOUNTS_FILE = "accounts.json" # stores AES-GCM encrypted balances

# ── JSON helpers ──────────────────────────────────────────────────────────────

def load_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)

def save_json(path: str, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

# ── Register ──────────────────────────────────────────────────────────────────

def register(ca_key, ca_cert, vault_key):
    """
    Register a new user:
      1. Hash their password with PBKDF2 (never store plaintext passwords)
      2. Generate an RSA-2048 key pair for the user
      3. Ask the Root CA to issue an X.509 certificate for the user's public key
      4. Encrypt an initial balance of $0.00 with AES-256-GCM
      5. Save everything to disk
    """
    users    = load_json(USERS_FILE)
    accounts = load_json(ACCOUNTS_FILE)

    username = input("Choose a username: ").strip()
    if username in users:
        print("[!] Username already taken.")
        return

    password = input("Choose a password: ").strip()

    # Step 1 — Hash password with PBKDF2-HMAC-SHA256
    # The hash (not the plaintext) is what gets stored
    pw_hash = hash_password(password)

    # Step 2 — Generate RSA-2048 key pair for this user
    # Private key: used to sign transactions (stays with the user record here for simplicity)
    # Public key:  embedded in the X.509 certificate issued by the CA
    user_key     = generate_rsa_keypair()
    user_priv_pem = serialize_private_key(user_key)

    # Step 3 — Root CA signs the user's public key → X.509 certificate
    # The certificate binds the username (identity) to the public key
    user_cert_pem = issue_user_cert(username, user_key.public_key(), ca_key, ca_cert).decode()

    # Save user record
    users[username] = {
        "password_hash": pw_hash,
        "private_key":   user_priv_pem,   # PEM-encoded RSA private key
        "certificate":   user_cert_pem,   # PEM-encoded X.509 certificate
    }
    save_json(USERS_FILE, users)

    # Step 4 — Encrypt initial balance of $0.00 with AES-256-GCM
    accounts[username] = encrypt_balance(0.0, vault_key)
    save_json(ACCOUNTS_FILE, accounts)

    print(f"[+] Registered '{username}'. Certificate issued by Root CA.")

# ── Login ─────────────────────────────────────────────────────────────────────

def login() -> str | None:
    """
    Authenticate a user:
      1. Look up their stored PBKDF2 password hash
      2. Re-derive the hash from the entered password and compare (constant-time)
      3. Return the username on success, None on failure
    """
    users    = load_json(USERS_FILE)
    username = input("Username: ").strip()
    password = input("Password: ").strip()

    if username not in users:
        print("[!] User not found.")
        return None

    # PBKDF2 verification: re-derives the hash using the stored salt and compares
    if not verify_password(password, users[username]["password_hash"]):
        print("[!] Wrong password.")
        return None

    print(f"[+] Welcome, {username}!")
    return username
