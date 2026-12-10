import base64
import hashlib
import json
import os
import sys
import traceback
from datetime import datetime

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    print("ERROR: Run 'python3 -m pip install cryptography' in your Mac terminal.", flush=True)
    sys.exit(1)


class CryptoVault:
    def __init__(self, password: str, vault_file: str = "vault.json"):
        self.vault_file = vault_file
        self.salt, self.raw_data = self._load_or_init_file()
        derived_key = hashlib.pbkdf2_hmac("sha256", password.encode(), self.salt, 100_000, dklen=32)
        self.fernet = Fernet(base64.urlsafe_b64encode(derived_key))

        if "verifier" in self.raw_data:
            try:
                if self.fernet.decrypt(self.raw_data["verifier"].encode()).decode() != "VALID":
                    raise ValueError("Incorrect password.")
            except InvalidToken:
                raise ValueError("Incorrect password.")
        else:
            self.raw_data["verifier"] = self.fernet.encrypt(b"VALID").decode()
            self._save()

    def _load_or_init_file(self) -> tuple[bytes, dict]:
        if os.path.exists(self.vault_file):
            with open(self.vault_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return base64.b64decode(data["salt"]), data
        salt = os.urandom(16)
        return salt, {"salt": base64.b64encode(salt).decode(), "secrets": {}, "diary": []}

    def _save(self) -> None:
        with open(self.vault_file, "w", encoding="utf-8") as f:
            json.dump(self.raw_data, f, indent=2)

    def set_secret(self, name: str, val: str) -> None:
        self.raw_data["secrets"][name] = self.fernet.encrypt(val.encode()).decode()
        self._save()

    def get_secret(self, name: str) -> str | None:
        enc = self.raw_data["secrets"].get(name)
        return self.fernet.decrypt(enc.encode()).decode() if enc else None

    def delete_secret(self, name: str) -> bool:
        if name in self.raw_data["secrets"]:
            del self.raw_data["secrets"][name]
            self._save()
            return True
        return False

    def add_diary_entry(self, text: str) -> None:
        payload = json.dumps({"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"), "text": text})
        self.raw_data["diary"].append(self.fernet.encrypt(payload.encode()).decode())
        self._save()

    def read_diary(self) -> list[dict]:
        return [json.loads(self.fernet.decrypt(x.encode()).decode()) for x in self.raw_data["diary"]]

    def delete_diary_entry(self, idx: int) -> bool:
        if 0 <= idx < len(self.raw_data["diary"]):
            self.raw_data["diary"].pop(idx)
            self._save()
            return True
        return False


def show_menu(vault: CryptoVault | None = None, vault_file: str = "vault.json") -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    size_kb = os.path.getsize(vault_file) / 1024 if os.path.exists(vault_file) else 0.0

    print("\n========================================", flush=True)
    print("           CRYPTO VAULT MENU            ", flush=True)
    print("========================================", flush=True)
    print(f"  Time   : {now}", flush=True)
    if vault is not None:
        entry_count = len(vault.raw_data["diary"])
        secret_count = len(vault.raw_data["secrets"])
        print("  Status : UNLOCKED (AES-128 Fernet)", flush=True)
        print(f"  Vault  : {vault.vault_file} ({size_kb:.1f} KB)", flush=True)
        print(f"  Stored : {entry_count} diary entries | {secret_count} secrets", flush=True)
    else:
        state = f"Existing ({size_kb:.1f} KB)" if os.path.exists(vault_file) else "New file"
        print("  Status : LOCKED (Enter password below)", flush=True)
        print(f"  Vault  : {vault_file} [{state}]", flush=True)
    print("----------------------------------------", flush=True)
    print("  [1] Add diary entry (multi-line)", flush=True)
    print("  [2] Read all diary entries", flush=True)
    print("  [3] Search diary entries", flush=True)
    print("  [4] Delete a diary entry", flush=True)
    print("  ------------------------------------", flush=True)
    print("  [5] Save / update a secret", flush=True)
    print("  [6] View a secret", flush=True)
    print("  [7] Delete a secret", flush=True)
    print("  ------------------------------------", flush=True)
    print("  [8] View raw encrypted vault", flush=True)
    print("  [0] Exit", flush=True)
    print("========================================", flush=True)


def unlock_vault(vault_file: str = "vault.json") -> CryptoVault:
    while True:
        print(f"\nUnlocking vault from '{vault_file}'...", flush=True)
        print("Enter vault password (or type 'RESET' to start fresh, 'exit' to quit):", flush=True)
        print(">> ", end="", flush=True)
        password = input().strip()

        if password.lower() == "exit":
            print("Exiting.", flush=True)
            sys.exit(0)
        if password.upper() == "RESET" and os.path.exists(vault_file):
            os.remove(vault_file)
            print(">> Old vault deleted! Enter a new password to create a fresh vault.", flush=True)
            continue
        if not password:
            print("ERROR: Password cannot be empty.", flush=True)
            continue

        try:
            return CryptoVault(password, vault_file)
        except ValueError as e:
            print(f"ERROR: {e}", flush=True)


def main(vault: CryptoVault) -> None:
    while True:
        show_menu(vault, vault.vault_file)
        print("Choose an option (0-8): ", end="", flush=True)
        choice = input().strip()

        if choice == "1":
            print("Write entry (type END on a new line to save):", flush=True)
            lines = []
            while (line := input()).strip().upper() != "END":
                lines.append(line)
            if text := "\n".join(lines).strip():
                vault.add_diary_entry(text)
                print(">> Entry encrypted and saved.", flush=True)
            else:
                print(">> Empty entry discarded.", flush=True)
        elif choice == "2":
            entries = vault.read_diary()
            for i, e in enumerate(entries, 1):
                print(f"\n#{i} [{e['timestamp']}]\n{e['text']}", flush=True)
            if not entries:
                print(">> No entries found.", flush=True)
        elif choice == "3":
            print("Search keyword or date: ", end="", flush=True)
            q = input().strip().lower()
            matches = [
                (i, e) for i, e in enumerate(vault.read_diary(), 1)
                if q in e["text"].lower() or q in e["timestamp"].lower()
            ]
            for i, e in matches:
                print(f"\n#{i} [{e['timestamp']}]\n{e['text']}", flush=True)
            if not matches:
                print(f">> No entries matched '{q}'.", flush=True)
        elif choice == "4":
            entries = vault.read_diary()
            if not entries:
                print(">> No entries to delete.", flush=True)
                continue
            for i, e in enumerate(entries, 1):
                print(f"#{i} [{e['timestamp']}] {e['text'].splitlines()[0][:35]}...", flush=True)
            print("Entry # to delete (0 to cancel): ", end="", flush=True)
            num = input().strip()
            if num.isdigit() and int(num) > 0 and vault.delete_diary_entry(int(num) - 1):
                print(f">> Deleted #{num}.", flush=True)
            else:
                print(">> Cancelled or invalid entry number.", flush=True)
        elif choice == "5":
            print("Secret name: ", end="", flush=True)
            k = input().strip()
            print("Secret value: ", end="", flush=True)
            v = input().strip()
            if k and v:
                vault.set_secret(k, v)
                print(f">> Saved '{k}'.", flush=True)
            else:
                print(">> Name and value cannot be empty.", flush=True)
        elif choice == "6":
            print("Secrets:", ", ".join(vault.raw_data["secrets"].keys()) or "None", flush=True)
            print("Secret name to view: ", end="", flush=True)
            k = input().strip()
            val = vault.get_secret(k)
            print("Value:", val if val is not None else "Not found.", flush=True)
        elif choice == "7":
            print("Secrets:", ", ".join(vault.raw_data["secrets"].keys()) or "None", flush=True)
            print("Secret name to delete: ", end="", flush=True)
            k = input().strip()
            print(">> Deleted." if vault.delete_secret(k) else ">> Not found.", flush=True)
        elif choice == "8":
            print("\n--- RAW ENCRYPTED FILE ---", flush=True)
            print(json.dumps(vault.raw_data, indent=2), flush=True)
        elif choice == "0":
            print(">> Vault locked. Goodbye!", flush=True)
            break
        else:
            print(">> Invalid choice, enter 0-8.", flush=True)


if __name__ == "__main__":
    try:
        print("Welcome to the Personal Journal!", flush=True)
        show_menu(None)
        vault = unlock_vault()
        print(">> Vault unlocked successfully!", flush=True)
        main(vault)
    except Exception as e:
        print(f"ERROR: {e}", flush=True)
        traceback.print_exc()
        sys.exit(1)
