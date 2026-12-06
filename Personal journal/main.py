import base64
import hashlib
import json
import os
from datetime import datetime
from cryptography.fernet import Fernet, InvalidToken


class CryptoVault:
    def __init__(self, password: str, vault_file: str = "vault.json"):
        self.vault_file = vault_file
        self.salt, self.raw_data = self._load_or_init_file()
        self.fernet = self._build_fernet(password, self.salt)

        # Verify password immediately on existing vaults to prevent mixed-key corruption
        if "verifier" in self.raw_data:
            try:
                check = self.fernet.decrypt(self.raw_data["verifier"].encode()).decode()
                if check != "VALID":
                    raise ValueError("Incorrect password.")
            except InvalidToken:
                raise ValueError("Incorrect password.")
        else:
            self.raw_data["verifier"] = self.fernet.encrypt(b"VALID").decode()
            self._save_file()

    def _build_fernet(self, password: str, salt: bytes) -> Fernet:
        derived_key = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt, 600_000, dklen=32
        )
        return Fernet(base64.urlsafe_b64encode(derived_key))

    def _load_or_init_file(self) -> tuple[bytes, dict]:
        if os.path.exists(self.vault_file):
            with open(self.vault_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return base64.b64decode(data["salt"]), data

        salt = os.urandom(16)
        initial_data = {
            "salt": base64.b64encode(salt).decode(),
            "secrets": {},
            "diary": [],
        }
        return salt, initial_data

    def _save_file(self) -> None:
        with open(self.vault_file, "w", encoding="utf-8") as f:
            json.dump(self.raw_data, f, indent=2)

    # --- Key-Value Secret Methods ---
    def set_secret(self, name: str, secret_value: str) -> None:
        encrypted = self.fernet.encrypt(secret_value.encode()).decode()
        self.raw_data["secrets"][name] = encrypted
        self._save_file()

    def get_secret(self, name: str) -> str | None:
        encrypted = self.raw_data["secrets"].get(name)
        if not encrypted:
            return None
        return self.fernet.decrypt(encrypted.encode()).decode()

    def list_secrets(self) -> list[str]:
        return list(self.raw_data["secrets"].keys())

    # --- Diary Entry Methods ---
    def add_diary_entry(self, text: str) -> None:
        payload = json.dumps({
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "text": text,
        })
        encrypted = self.fernet.encrypt(payload.encode()).decode()
        self.raw_data["diary"].append(encrypted)
        self._save_file()

    def read_diary(self) -> list[dict]:
        entries = []
        for item in self.raw_data["diary"]:
            decrypted = self.fernet.decrypt(item.encode()).decode()
            entries.append(json.loads(decrypted))
        return entries


# --- Simple Interactive Menu ---
def main(vault: CryptoVault):
    while True:
        print("\n--- CRYPTO VAULT MENU ---", flush=True)
        print("1. Add diary entry")
        print("2. Read diary")
        print("3. Save secret")
        print("4. Get secret")
        print("5. View raw encrypted vault")
        print("6. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            entry = input("Write your entry: ")
            vault.add_diary_entry(entry)
            print("Entry saved.")
        elif choice == "2":
            entries = vault.read_diary()
            if not entries:
                print("No diary entries found.")
            else:
                for e in entries:
                    print(f"[{e['timestamp']}] {e['text']}")
        elif choice == "3":
            key_name = input("Secret name (e.g. GitHub): ")
            val = input("Secret value: ")
            vault.set_secret(key_name, val)
            print("Secret saved.")
        elif choice == "4":
            print("Available:", ", ".join(vault.list_secrets()) or "None")
            key_name = input("Secret name to view: ")
            print("Value:", vault.get_secret(key_name) or "Not found")
        elif choice == "5":
            print("\n--- RAW ENCRYPTED FILE ---")
            print(json.dumps(vault.raw_data, indent=2))
        elif choice == "6":
            print("Goodbye!")
            break
        else:
            print("Invalid choice, please enter 1-6.")


if __name__ == "__main__":
    print("Starting CryptoVault...", flush=True)
    pw = input("Enter master password: ")
    try:
        vault = CryptoVault(pw)
        main(vault)
    except ValueError as e:
        print(f"Access denied: {e}")
