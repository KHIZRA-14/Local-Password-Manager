import json
import os
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from getpass import getpass


VAULT_FILE = "vault.enc"
SALT_FILE = "salt.bin"

# ---------- KEY DERIVATION ----------
def derive_key(master_password):
    if not os.path.exists(SALT_FILE):
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
    else:
        with open(SALT_FILE, "rb") as f:
            salt = f.read()

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000
    )

    key = base64.urlsafe_b64encode(
        kdf.derive(master_password.encode())
    )
    return Fernet(key)

# ---------- LOAD VAULT ----------
def load_vault(fernet):
    if not os.path.exists(VAULT_FILE):
        return {}

    with open(VAULT_FILE, "rb") as f:
        encrypted_data = f.read()

    try:
        decrypted_data = fernet.decrypt(encrypted_data)
        return json.loads(decrypted_data.decode())
    except:
        print("\n❌ Incorrect Master Password!")
        exit()

# ---------- SAVE VAULT ----------
def save_vault(fernet, vault):
    encrypted_data = fernet.encrypt(json.dumps(vault).encode())
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted_data)

# ---------- FEATURES ----------
def add_password(vault):
    site = input("Website/App: ")
    username = input("Username: ")
    password = getpass("Password: ")

    vault[site] = {
        "username": username,
        "password": password
    }
    print("✅ Password Added Successfully")

def retrieve_password(vault):
    site = input("Enter Website/App: ")
    if site in vault:
        print("\nUsername:", vault[site]["username"])
        print("Password:", vault[site]["password"])
    else:
        print("❌ Entry Not Found")

def delete_password(vault):
    site = input("Enter Website/App to Delete: ")
    if site in vault:
        del vault[site]
        print("🗑 Password Deleted")
    else:
        print("❌ Entry Not Found")

def search_password(vault):
    keyword = input("Search Keyword: ")
    found = False
    for site in vault:
        if keyword.lower() in site.lower():
            print("🔍 Found:", site)
            found = True
    if not found:
        print("❌ No Match Found")

# ---------- MAIN ----------
def main():
    print("\n🔐 SECURE LOCAL PASSWORD MANAGER")
    master_password = getpass("Enter Master Password: ")

    fernet = derive_key(master_password)
    vault = load_vault(fernet)

    while True:
        print("\n1. Add Password")
        print("2. Retrieve Password")
        print("3. Delete Password")
        print("4. Search Password")
        print("5. Exit")

        choice = input("Select Option: ")

        if choice == "1":
            add_password(vault)
        elif choice == "2":
            retrieve_password(vault)
        elif choice == "3":
            delete_password(vault)
        elif choice == "4":
            search_password(vault)
        elif choice == "5":
            save_vault(fernet, vault)
            print("\n🔒 Vault Encrypted & Locked. Goodbye!")
            break
        else:
            print("❌ Invalid Option")

if __name__ == "__main__":
    main()
