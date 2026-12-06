"""
crypto_final.py — CryptoBank Entry Point
=========================================
Starts the app, boots the Root CA and vault key, and runs the CLI menus.

On first run:
  - Root CA key + self-signed X.509 certificate are generated (ca_key.pem, ca_cert.pem)
  - AES-256 vault key is generated (vault.key)

Files created by the app:
  ca_key.pem      — Root CA RSA-2048 private key
  ca_cert.pem     — Root CA self-signed X.509 certificate
  vault.key       — AES-256 bank vault key (32 random bytes)
  users.json      — usernames, PBKDF2 password hashes, RSA keys, X.509 certs
  accounts.json   — AES-256-GCM encrypted account balances
"""

from crypto_utils import load_or_create_ca, load_vault_key
from auth import register, login
from bank import show_balance, do_deposit, do_withdraw, do_transfer

# ── Banking menu (shown after login) ─────────────────────────────────────────

def banking_menu(username: str, vault_key: bytes):
    actions = {
        "1": lambda: show_balance(username, vault_key),
        "2": lambda: do_deposit(username, vault_key),
        "3": lambda: do_withdraw(username, vault_key),
        "4": lambda: do_transfer(username, vault_key),
    }
    while True:
        print(f"\n===== Banking Menu ({username}) =====")
        print("1) Check balance")
        print("2) Deposit")
        print("3) Withdraw")
        print("4) Transfer")
        print("0) Logout")
        choice = input("Select: ").strip()
        if choice == "0":
            print("[+] Logged out.")
            break
        elif choice in actions:
            actions[choice]()
        else:
            print("[!] Invalid option.")

# ── Main menu ─────────────────────────────────────────────────────────────────

def main_menu(ca_key, ca_cert, vault_key):
    while True:
        print("\n===== CryptoBank =====")
        print("1) Register")
        print("2) Login")
        print("0) Exit")
        choice = input("Select: ").strip()
        if choice == "0":
            print("Goodbye!")
            break
        elif choice == "1":
            register(ca_key, ca_cert, vault_key)
        elif choice == "2":
            user = login()
            if user:
                banking_menu(user, vault_key)
        else:
            print("[!] Invalid option.")

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Boot the Root CA (bank) — generates keys/cert on first run, loads on subsequent runs
    ca_key, ca_cert = load_or_create_ca()

    # Boot the AES-256 vault key — generates on first run, loads on subsequent runs
    vault_key = load_vault_key()

    main_menu(ca_key, ca_cert, vault_key)
