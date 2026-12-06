import os
import json
import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from passlib.hash import pbkdf2_sha256

key = Fernet.generate_key()
cipher_suite = Fernet(key)


def encrypt_password(password: str) -> bytes:
    """
    Encrypts a password using Fernet symmetric encryption.

    Args:
        password (str): The password to encrypt.

    Returns:
        bytes: The encrypted password.
    """
    return cipher_suite.encrypt(password.encode())


def decrypt_password(encrypted_password: bytes) -> str:
    """
    Decrypts an encrypted password using Fernet symmetric encryption.

    Args:
        encrypted_password (bytes): The encrypted password to decrypt.

    Returns:
        str: The decrypted password.
    """
    return cipher_suite.decrypt(encrypted_password).decode()


def encrypt_card_number(card_number: str) -> bytes:
    """
    Encrypts a card number using Fernet symmetric encryption.

    Args:
        card_number (str): The card number to encrypt.

    Returns:
        bytes: The encrypted card number.
    """
    return cipher_suite.encrypt(card_number.encode())


def decrypt_card_number(encrypted_card_number: bytes) -> str:
    """
    Decrypts an encrypted card number using Fernet symmetric encryption.

    Args:
        encrypted_card_number (bytes): The encrypted card number to decrypt.

    Returns:
        str: The decrypted card number.
    """
    return cipher_suite.decrypt(encrypted_card_number).decode()


def encrypt_identity_number(personal_code: str) -> bytes:
    """
    Encrypts a personal code using Fernet symmetric encryption.

    Args:
        personal_code (str): The identity number to encrypt.

    Returns:
        bytes: The encrypted personal code.
    """
    return cipher_suite.encrypt(personal_code.encode())


def decrypt_identity_number(encrypted_identity_data: bytes) -> str:
    """
    Decrypts an encrypted identity data using Fernet symmetric encryption.

    Args:
        encrypted_identity_data (bytes): The encrypted identity number to decrypt.

    Returns:
        str: The decrypted identity data.
    """
    return cipher_suite.decrypt(encrypted_identity_data).decode()


class Encrypter:
    def __init__(self, key: bytes):
        self.key = key
        self.fernet = Fernet(key)

    def encrypt(self, data: str) -> bytes:
        if not data:
            raise ValueError("Plaintext cannot be empty.")
        return self.fernet.encrypt(data.encode())

    def decrypt(self, cipher_text: bytes) -> str:
        if not cipher_text:
            raise ValueError("Cipher text cannot be empty.")
        return self.fernet.decrypt(cipher_text).decode()


class DebitCard:
    def __init__(self, card_number: str, expiration_date: str, cvv: str, bank_name: str):
        self.card_number = card_number
        self.expiration_date = expiration_date
        self.cvv = cvv
        self.bank_name = bank_name


class User:
    def __init__(self, username: str, password: str):
        self.username = username
        self.password_hash = pbkdf2_sha256.hash(password)

    def verify_password(self, password: str) -> bool:
        return pbkdf2_sha256.verify(password, self.password_hash)


class Identity:
    def __init__(self, first_name: str, last_name: str, date_of_birth: str, personal_code: str, signature=None):
        self.first_name = first_name
        self.last_name = last_name
        self.date_of_birth = date_of_birth
        self.personal_code = personal_code
        self.signature = signature


class CryptoVault:
    """Store passwords, debit cards, and identity data in an encrypted file."""

    def __init__(self, vault_file: str, master_password: str):
        if not master_password:
            raise ValueError("Master password cannot be empty.")
        self.vault_file = vault_file
        self.password = master_password
        self.salt = b""
        self.key = b""
        self.data = {
            "passwords": {},
            "debit_cards": [],
            "identities": [],
        }

    def _derive_key(self, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600_000,
        )
        derived = kdf.derive(self.password.encode())
        return base64.urlsafe_b64encode(derived)

    def create_new_vault(self) -> None:
        print("Creating a new vault...")
        self.salt = os.urandom(16)
        self.key = self._derive_key(self.salt)
        self.data = {
            "passwords": {},
            "debit_cards": [],
            "identities": [],
        }
        self.save()

    def load_vault(self) -> dict:
        with open(self.vault_file, "rb") as f:
            self.salt = f.read(16)
            encrypted_content = f.read()

        self.key = self._derive_key(self.salt)
        fnt = Fernet(self.key)

        try:
            decrypted_data = fnt.decrypt(encrypted_content)
        except InvalidToken:
            raise ValueError("Invalid vault password or corrupted vault.")

        self.data = json.loads(decrypted_data.decode())
        return self.data

    def save(self) -> None:
        if not self.salt:
            self.salt = os.urandom(16)
        self.key = self._derive_key(self.salt)
        fnt = Fernet(self.key)

        json_data = json.dumps(self.data).encode()
        encrypted_content = fnt.encrypt(json_data)

        with open(self.vault_file, "wb") as f:
            f.write(self.salt)
            f.write(encrypted_content)

    def add_password(self, site: str, username: str, password: str) -> None:
        self.data["passwords"][site] = {"username": username, "password": password}

    def get_password(self, site: str):
        return self.data["passwords"].get(site)

    def add_debit_card(self, debit_card: DebitCard) -> None:
        self.data["debit_cards"].append({
            "card_number": debit_card.card_number,
            "expiration_date": debit_card.expiration_date,
            "cvv": debit_card.cvv,
            "bank_name": debit_card.bank_name,
        })

    def get_debit_card(self, card_number: str):
        for card in self.data["debit_cards"]:
            if card["card_number"] == card_number:
                return card
        return None

    def remove_debit_card(self, card_number: str) -> bool:
        card = self.get_debit_card(card_number)
        if card:
            self.data["debit_cards"].remove(card)
            return True
        return False

    def add_identity(self, identity: Identity) -> None:
        self.data["identities"].append({
            "first_name": identity.first_name,
            "last_name": identity.last_name,
            "date_of_birth": identity.date_of_birth,
            "personal_code": identity.personal_code,
            "signature": identity.signature,
        })

    def get_identity(self, personal_code: str):
        for identity in self.data["identities"]:
            if identity["personal_code"] == personal_code:
                return identity
        return None

    def remove_identity(self, personal_code: str) -> bool:
        identity = self.get_identity(personal_code)
        if identity:
            self.data["identities"].remove(identity)
            return True
        return False


if __name__ == "__main__":
    # 1. DebitCard encryption/decryption test
    debit_card = DebitCard(
        card_number="5544 0088 1316 7710",
        expiration_date="12/25",
        cvv="256",
        bank_name="Bank of America",
    )

    print("Symmetric Key:", key)

    encrypted_card_number = encrypt_card_number(debit_card.card_number)
    decrypted_card_number = decrypt_card_number(encrypted_card_number)

    encrypted_expiration_date = cipher_suite.encrypt(debit_card.expiration_date.encode())
    decrypted_expiration_date = cipher_suite.decrypt(encrypted_expiration_date).decode()

    encrypted_cvv = cipher_suite.encrypt(debit_card.cvv.encode())
    decrypted_cvv = cipher_suite.decrypt(encrypted_cvv).decode()

    print("Encrypted Card Number:", encrypted_card_number)
    print("Decrypted Card Number:", decrypted_card_number)
    print("Encrypted Expiration Date:", encrypted_expiration_date)
    print("Decrypted Expiration Date:", decrypted_expiration_date)
    print("Encrypted CVV:", encrypted_cvv)
    print("Decrypted CVV:", decrypted_cvv)

    # 2. User and Identity test
    user = User(username="User416##", password="P@ssw0rd123")
    print("User password verified:", user.verify_password("P@ssw0rd123"))

    identity = Identity(
        first_name="John",
        last_name="Doe",
        date_of_birth="1990-01-01",
        personal_code="123456789",
    )
    encrypted_id = encrypt_identity_number(identity.personal_code)
    decrypted_id = decrypt_identity_number(encrypted_id)
    print("Decrypted Personal Code:", decrypted_id)

    # 3. CryptoVault test
    vault = CryptoVault(vault_file="vault.dat", master_password="MyMasterPassword123!")
    vault.create_new_vault()
    vault.add_password("example.com", user.username, "P@ssw0rd123")
    vault.add_debit_card(debit_card)
    vault.add_identity(identity)
    vault.save()

    vault.load_vault()
    print("Loaded Password:", vault.get_password("example.com"))
    print("Loaded Card:", vault.get_debit_card("5544 0088 1316 7710"))
    print("Loaded Identity:", vault.get_identity("123456789"))



if __name__ == "__main__":
    # 1. DebitCard encryption/decryption test
    debit_card = DebitCard(
        card_number="5544 0088 1316 7710",
        expiration_date="12/25",
        cvv="256",
        bank_name="Bank of America",
    )

    print("Symmetric Key:", key)

    encrypted_card_number = encrypt_card_number(debit_card.card_number)
    decrypted_card_number = decrypt_card_number(encrypted_card_number)

    encrypted_expiration_date = cipher_suite.encrypt(debit_card.expiration_date.encode())
    decrypted_expiration_date = cipher_suite.decrypt(encrypted_expiration_date).decode()

    encrypted_cvv = cipher_suite.encrypt(debit_card.cvv.encode())
    decrypted_cvv = cipher_suite.decrypt(encrypted_cvv).decode()

    print("Encrypted Card Number:", encrypted_card_number)
    print("Decrypted Card Number:", decrypted_card_number)
    print("Encrypted Expiration Date:", encrypted_expiration_date)
    print("Decrypted Expiration Date:", decrypted_expiration_date)
    print("Encrypted CVV:", encrypted_cvv)
    print("Decrypted CVV:", decrypted_cvv)

    # 2. User and Identity test
    user = User(username="User416##", password="P@ssw0rd123")
    print("User password verified:", user.verify_password("P@ssw0rd123"))

    identity = Identity(
        first_name="John",
        last_name="Doe",
        date_of_birth="1990-01-01",
        personal_code="123456789",
    )
    encrypted_id = encrypt_identity_number(identity.personal_code)
    decrypted_id = decrypt_identity_number(encrypted_id)
    print("Decrypted Personal Code:", decrypted_id)

    # 3. CryptoVault test
    vault = CryptoVault(vault_file="vault.dat", master_password="MyMasterPassword123!")
    vault.create_new_vault()
    vault.add_password("example.com", user.username, "P@ssw0rd123")
    vault.add_debit_card(debit_card)
    vault.add_identity(identity)
    vault.save()

    vault.load_vault()
    print("Loaded Password:", vault.get_password("example.com"))
    print("Loaded Card:", vault.get_debit_card("5544 0088 1316 7710"))

    def add_identity(self, identity: Identity) -> None:
        self.data["identities"].append({
            "first_name": identity.first_name,
            "last_name": identity.last_name,
            "date_of_birth": identity.date_of_birth,
            "personal_code": identity.personal_code,
            "signature": identity.signature,
        })

    def get_identity(self, personal_code: str):
        for identity in self.data["identities"]:
            if identity["personal_code"] == personal_code:
                return identity
        return None

    def remove_identity(self, personal_code: str) -> bool:
        identity = self.get_identity(personal_code)
        if identity:
            self.data["identities"].remove(identity)
            return True
        return False


# =====================================================================
# 4. VERIFICATION TEST
# =====================================================================

if __name__ == "__main__":
    # 1. DebitCard encryption/decryption test
    debit_card = DebitCard(
        card_number="5544 0088 1316 7710",
        expiration_date="12/25",
        cvv="256",
        bank_name="Bank of America",
    )

    encrypted_card_number = encrypt_card_number(debit_card.card_number)
    decrypted_card_number = decrypt_card_number(encrypted_card_number)

    encrypted_expiration_date = cipher_suite.encrypt(debit_card.expiration_date.encode("utf-8"))
    decrypted_expiration_date = cipher_suite.decrypt(encrypted_expiration_date).decode("utf-8")

    encrypted_cvv = cipher_suite.encrypt(debit_card.cvv.encode("utf-8"))
    decrypted_cvv = cipher_suite.decrypt(encrypted_cvv).decode("utf-8")

    print("Card Number:", decrypted_card_number)
    print("Card Round-Trip Match:", decrypted_card_number == debit_card.card_number)
    print("Expiration Round-Trip Match:", decrypted_expiration_date == debit_card.expiration_date)
    print("CVV Round-Trip Match:", decrypted_cvv == debit_card.cvv)

    # 2. User and Identity test
    user = User(username="User416##", password="P@ssw0rd123!")
    print("User password verified:", user.verify_password("P@ssw0rd123!"))

    identity = Identity(
        first_name="John",
        last_name="Doe",
        date_of_birth="1990-01-01",
        personal_code="123456789",
    )
    encrypted_id = encrypt_identity_number(identity.personal_code)
    decrypted_id = decrypt_identity_number(encrypted_id)
    print("Personal Code Round-Trip Match:", decrypted_id == identity.personal_code)

    # 3. CryptoVault test
    vault = CryptoVault(vault_file="vault.dat", master_password="MyMasterPassword123!")
    vault.create_new_vault()
    vault.add_password("example.com", user.username, "P@ssw0rd123!")
    vault.add_debit_card(debit_card)
    vault.add_identity(identity)
    vault.save()

    vault.load_vault()
    print("Loaded Password Entry:", vault.get_password("example.com"))
    loaded_card = vault.get_debit_card("5544 0088 1316 7710")
    print("Loaded Card Bank:", loaded_card["bank_name"] if loaded_card else None)
    loaded_identity = vault.get_identity("123456789")
    print("Loaded Identity Name:", f"{loaded_identity['first_name']} {loaded_identity['last_name']}" if loaded_identity else None)


# CLI MENU
if __name__ == "__main__":
    vault_file = "vault.dat"
    master_password = input("Enter master password for the vault: ")
    vault = CryptoVault(vault_file=vault_file, master_password=master_password)

    if not os.path.exists(vault_file):
        vault.create_new_vault()
        print("New vault created.")
    else:
        try:
            vault.load_vault()
            print("Vault loaded successfully.")
        except ValueError as e:
            print(str(e))
            exit(1)

    while True:
        print("\nMenu:")
        print("1. Add Password")
        print("2. Get Password")
        print("3. Add Debit Card")
        print("4. Get Debit Card")
        print("5. Add Identity")
        print("6. Get Identity")
        print("7. Exit")

        choice = input("Enter your choice: ")

        if choice == "1":
            site = input("Enter site name: ")
            username = input("Enter username: ")
            password = input("Enter password: ")
            vault.add_password(site, username, password)
            vault.save()
            print(f"Password for {site} added.")

        elif choice == "2":
            site = input("Enter site name: ")
            entry = vault.get_password(site)
            if entry:
                print(f"Username: {entry['username']}, Password: {entry['password']}")
            else:
                print(f"No entry found for {site}.")

        elif choice == "3":
            card_number = input("Enter card number: ")
            expiration_date = input("Enter expiration date (MM/YY): ")
            cvv = input("Enter CVV: ")
            bank_name = input("Enter bank name: ")
            debit_card = DebitCard(card_number, expiration_date, cvv, bank_name)
            vault.add_debit_card(debit_card)
            vault.save()
            print(f"Debit card for {bank_name} added.")

        elif choice == "4":
            card_number = input("Enter card number to retrieve: ")
            card_entry = vault.get_debit_card(card_number)
            if card_entry:
                print(f"Card Number: {card_entry['card_number']}, Expiration Date: {card_entry['expiration_date']}, CVV: {card_entry['cvv']}, Bank Name: {card_entry['bank_name']}")
            else:
                print(f"No debit card found with number) {card_number}.")