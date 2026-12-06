"""
bank.py — Banking Operations
=============================
Handles deposit, withdraw, transfer, and balance checks.

Every transaction (deposit, withdraw, transfer) follows this cryptographic flow:
  1. Build a transaction message string describing the operation
  2. Sign the message with the user's RSA-2048 private key (RSA-PSS + SHA-256)
  3. Verify the signature using the public key in the user's X.509 certificate
     before processing — ensures authenticity and non-repudiation
  4. Update the balance, re-encrypting it with AES-256-GCM

For transfers, an additional PKI check is performed:
  - The recipient's X.509 certificate is verified against the Root CA
    to confirm they are a legitimate registered user
"""

import json, os, math
from crypto_utils import (
    encrypt_balance, decrypt_balance,
    sign_transaction, verify_transaction,
    verify_cert_against_ca
)

USERS_FILE    = "users.json"
ACCOUNTS_FILE = "accounts.json"

# ── JSON helpers ──────────────────────────────────────────────────────────────

def load_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)

def save_json(path: str, data: dict):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

# ── Balance helpers ───────────────────────────────────────────────────────────

def get_balance(username: str, vault_key: bytes) -> float:
    """Decrypt and return the user's current balance from accounts.json."""
    accounts = load_json(ACCOUNTS_FILE)
    return decrypt_balance(accounts[username], vault_key)

def set_balance(username: str, amount: float, vault_key: bytes):
    """Re-encrypt and save an updated balance to accounts.json using AES-256-GCM."""
    accounts = load_json(ACCOUNTS_FILE)
    accounts[username] = encrypt_balance(amount, vault_key)
    save_json(ACCOUNTS_FILE, accounts)

# ── Input helper ──────────────────────────────────────────────────────────────

def get_amount(prompt: str) -> float | None:
    """
    Safely parse a positive, finite float from user input.
    Guards against NaN / Infinity injection via float() typecast.
    """
    try:
        amount = float(input(prompt))
        if amount <= 0 or not math.isfinite(amount):
            raise ValueError
        return amount
    except ValueError:
        print("[!] Invalid amount.")
        return None

# ── Sign & verify helper ──────────────────────────────────────────────────────

def _sign_and_verify(users: dict, username: str, msg: str) -> bool:
    """
    Sign a transaction message with the user's RSA private key,
    then immediately verify the signature using their X.509 certificate.
    Returns False and prints an error if verification fails.

    Why verify right after signing?
    In a real system the signature would travel over a network and be verified
    server-side. Here we simulate that verify step to demonstrate the mechanism.
    """
    sig = sign_transaction(users[username]["private_key"].encode(), msg)
    if not verify_transaction(users[username]["certificate"].encode(), msg, sig):
        print("[!] Signature verification failed. Transaction aborted.")
        return False
    print("    Signature verified ✓")
    return True

# ── Banking operations ────────────────────────────────────────────────────────

def show_balance(username: str, vault_key: bytes):
    """Decrypt and display the user's balance."""
    print(f"[+] Balance: ${get_balance(username, vault_key):.2f}")

def do_deposit(username: str, vault_key: bytes):
    """
    Deposit flow:
      1. Build message: "DEPOSIT <amount> to <username>"
      2. Sign with user's RSA private key, verify with their cert
      3. Decrypt current balance (AES-GCM), add amount, re-encrypt
    """
    users  = load_json(USERS_FILE)
    amount = get_amount("Deposit amount: $")
    if amount is None:
        return

    msg = f"DEPOSIT {amount} to {username}"
    if not _sign_and_verify(users, username, msg):
        return

    balance = get_balance(username, vault_key)
    set_balance(username, balance + amount, vault_key)
    print(f"[+] Deposited ${amount:.2f}. New balance: ${balance + amount:.2f}")

def do_withdraw(username: str, vault_key: bytes):
    """
    Withdraw flow:
      1. Build message: "WITHDRAW <amount> from <username>"
      2. Sign with user's RSA private key, verify with their cert
      3. Decrypt current balance (AES-GCM), subtract amount, re-encrypt
    """
    users  = load_json(USERS_FILE)
    amount = get_amount("Withdraw amount: $")
    if amount is None:
        return

    balance = get_balance(username, vault_key)
    if amount > balance:
        print("[!] Insufficient funds.")
        return

    msg = f"WITHDRAW {amount} from {username}"
    if not _sign_and_verify(users, username, msg):
        return

    set_balance(username, balance - amount, vault_key)
    print(f"[+] Withdrew ${amount:.2f}. New balance: ${balance - amount:.2f}")

def do_transfer(username: str, vault_key: bytes):
    """
    Transfer flow:
      1. Verify recipient's X.509 cert is signed by our Root CA (PKI trust check)
      2. Build message: "TRANSFER <amount> from <sender> to <recipient>"
      3. Sign with sender's RSA private key, verify with their cert
      4. Decrypt both balances (AES-GCM), update, re-encrypt both
    """
    users     = load_json(USERS_FILE)
    recipient = input("Transfer to (username): ").strip()

    if recipient not in users:
        print("[!] Recipient not found.")
        return
    if recipient == username:
        print("[!] Cannot transfer to yourself.")
        return

    # PKI check: verify recipient's cert was signed by our Root CA
    # This ensures we only transfer to users registered with the bank
    if not verify_cert_against_ca(users[recipient]["certificate"].encode()):
        print("[!] Recipient certificate is not trusted. Transfer aborted.")
        return
    print("    Recipient certificate verified against Root CA ✓")

    amount = get_amount("Transfer amount: $")
    if amount is None:
        return

    balance = get_balance(username, vault_key)
    if amount > balance:
        print("[!] Insufficient funds.")
        return

    msg = f"TRANSFER {amount} from {username} to {recipient}"
    if not _sign_and_verify(users, username, msg):
        return

    # Update both balances — each re-encrypted with a fresh AES-GCM nonce
    recip_balance = get_balance(recipient, vault_key)
    set_balance(username,  balance - amount,       vault_key)
    set_balance(recipient, recip_balance + amount, vault_key)
    print(f"[+] Transferred ${amount:.2f} to '{recipient}'.")
    print(f"    Your new balance: ${balance - amount:.2f}")
