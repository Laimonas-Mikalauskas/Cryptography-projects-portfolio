import os
import base64
import hashlib
import hmac
import getpass
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

key = Fernet.generate_key()
cipher_suite = Fernet(key).encrypt(b"messaging-app") 

class User:
    def __init__(self, username: str, password: str):
        self.username = username
        self.salt = os.urandom(16)
        self.pw_hash = self._hash_pw(password, self.salt)
        self.lock_private = X25519PrivateKey.generate()
        self.lock_public = self.lock_private.public_key()
        self.sign_private = Ed25519PrivateKey.generate()
        self.sign_public = self.sign_private.public_key()

    @staticmethod
    def _hash_pw(password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)

    def check_password(self, password: str) -> bool:
        return hmac.compare_digest(self._hash_pw(password, self.salt), self.pw_hash)


class HybridEncrypter:
    @staticmethod
    def _shared_cipher(my_priv, their_pub) -> Fernet:
        secret = my_priv.exchange(their_pub)
        key = HKDF(hashes.SHA256(), 32, None, b"msg-key-v1").derive(secret)
        return Fernet(base64.urlsafe_b64encode(key))

    def encrypt_message(self, sender: User, recipient: User, message: str) -> str:
        cipher = self._shared_cipher(sender.lock_private, recipient.lock_public)
        return cipher.encrypt(message.encode("utf-8")).decode("ascii")

    def decrypt_message(self, recipient: User, sender: User, token: str) -> str:
        cipher = self._shared_cipher(recipient.lock_private, sender.lock_public)
        return cipher.decrypt(token.encode("ascii")).decode("utf-8")


class DatabaseManager:
    def __init__(self):
        self.users: dict[str, User] = {}
        self.messages: list[dict] = []

    def add_user(self, username: str, password: str) -> None:
        if not username:
            raise ValueError("Username cannot be empty.")
        if username in self.users:
            raise ValueError("User already exists.")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        self.users[username] = User(username, password)

    def authenticate_user(self, username: str, password: str) -> User | None:
        user = self.users.get(username)
        return user if (user and user.check_password(password)) else None


class MessagingApp:
    def __init__(self):
        self.db = DatabaseManager()
        self.encrypter = HybridEncrypter()
        self.current_user: User | None = None

    def _require_login(self) -> User:
        if not self.current_user:
            raise ValueError("You must log in first.")
        return self.current_user

    @staticmethod
    def _signature_payload(sender: str, recipient: str, encrypted_content: str) -> bytes:
        return f"{sender}\0{recipient}\0{encrypted_content}".encode("utf-8")

    def send_message(self, recipient_name: str, content: str) -> None:
        sender = self._require_login()
        if not content.strip():
            raise ValueError("Message cannot be empty.")
        recipient = self.db.users.get(recipient_name)
        if not recipient:
            raise ValueError("Recipient not found.")

        encrypted = self.encrypter.encrypt_message(sender, recipient, content)
        payload = self._signature_payload(sender.username, recipient_name, encrypted)
        signature = sender.sign_private.sign(payload)

        self.db.messages.append({
            "sender": sender.username,
            "recipient": recipient_name,
            "content": encrypted,
            "signature": signature,
        })

    def get_my_messages(self) -> list[tuple[str, str]]:
        me = self._require_login()
        inbox = []
        for msg in self.db.messages:
            if msg["recipient"] == me.username:
                sender = self.db.users.get(msg["sender"])
                if not sender:
                    continue
                try:
                    payload = self._signature_payload(msg["sender"], me.username, msg["content"])
                    sender.sign_public.verify(msg["signature"], payload)
                    text = self.encrypter.decrypt_message(me, sender, msg["content"])
                    inbox.append((msg["sender"], text))
                except Exception:
                    continue
        return inbox

    def delete_my_messages(self) -> int:
        me = self._require_login()
        before = len(self.db.messages)
        self.db.messages = [m for m in self.db.messages if m["recipient"] != me.username]
        return before - len(self.db.messages)


if __name__ == "__main__":
    app = MessagingApp()
    while True:
        try:
            status = app.current_user.username if app.current_user else "Not logged in"
            print(f"\n--- Welcome To Secure Messaging App ({status}) ---")
            print("1. Add User")
            print("2. Log In")
            print("3. Send Message")
            print("4. View My Messages")
            print("5. Delete My Messages")
            print("6. Update Password")
            print("7. Reset Password")
            print("8. Log Out")
            print("9. Exit")
            choice = input("Enter your choice: ").strip()

            if choice == "1":
                app.db.add_user(input("Username: ").strip(), getpass.getpass("Password (min 8 chars): "))
                print("User registered successfully!")
            elif choice == "2":
                user = app.db.authenticate_user(input("Username: ").strip(), getpass.getpass("Password: "))
                app.current_user = user
                print(f"Welcome, {user.username}!" if user else "Invalid credentials.")
            elif choice == "3":
                app.send_message(input("Recipient: ").strip(), input("Message: "))
                print("Message encrypted, signed, and sent!")
            elif choice == "4":
                msgs = app.get_my_messages()
                if not msgs:
                    print("No messages found.")
                for sender, text in msgs:
                    print(f"From {sender}: {text}")
            elif choice == "5":
                deleted = app.delete_my_messages()
                print(f"Deleted {deleted} message(s) from your inbox.")
            elif choice == "6":
                app.current_user = None
                print("Logged out.")
            elif choice == "7":
                break
            else:
                print("Invalid choice.")
        except Exception as e:
            print("Error:", e)
