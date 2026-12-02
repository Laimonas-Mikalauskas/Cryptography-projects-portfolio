import base64
import getpass
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,  Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,   X25519PublicKey)

 
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))


def password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )


@dataclass
class Account:
    salt: bytes
    verifier: bytes
    x25519_public: bytes
    signing_public: bytes
    encrypted_x25519_private: bytes
    encrypted_signing_private: bytes
    inbox: list[dict] = field(default_factory=list)


class MessagingApp:
    def __init__(self):
        self.accounts: dict[str, Account] = {}
        self.username: str | None = None
        self.x25519_private: X25519PrivateKey | None = None
        self.signing_private: Ed25519PrivateKey | None = None

    @staticmethod
    def _protect_private_key(key, password: str) -> bytes:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode("utf-8")),
        )

    def register(self, username: str, password: str) -> None:
        username = username.strip()
        if not username:
            raise ValueError("Username cannot be empty.")
        if username in self.accounts:
            raise ValueError("Username already exists.")
        if len(password) < 14:
            raise ValueError("Use a passphrase of at least 14 characters.")

        salt = os.urandom(16)
        x_private = X25519PrivateKey.generate()
        signing_private = Ed25519PrivateKey.generate()

        x_public = x_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        signing_public = signing_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

        self.accounts[username] = Account(
            salt=salt,
            verifier=password_hash(password, salt),
            x25519_public=x_public,
            signing_public=signing_public,
            encrypted_x25519_private=self._protect_private_key(
                x_private, password
            ),
            encrypted_signing_private=self._protect_private_key(
                signing_private, password
            ),
        )

        self.username = username
        self.x25519_private = x_private
        self.signing_private = signing_private

    def login(self, username: str, password: str) -> bool:
        username = username.strip()
        account = self.accounts.get(username)
        if account is None:
            return False

        candidate = password_hash(password, account.salt)
        if not hmac.compare_digest(candidate, account.verifier):
            return False

        try:
            self.x25519_private = serialization.load_pem_private_key(
                account.encrypted_x25519_private,
                password=password.encode("utf-8"),
            )
            self.signing_private = serialization.load_pem_private_key(
                account.encrypted_signing_private,
                password=password.encode("utf-8"),
            )
        except (TypeError, ValueError):
            self.logout()
            return False

        self.username = username
        return True

    def logout(self) -> None:
        self.username = None
        self.x25519_private = None
        self.signing_private = None

    @staticmethod
    def _signed_bytes(envelope: dict) -> bytes:
        unsigned = {k: v for k, v in envelope.items() if k != "signature"}
        return json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    def send(self, recipient: str, text: str) -> None:
        if not self.username or self.signing_private is None:
            raise ValueError("Log in first.")
        if not text.strip():
            raise ValueError("Message cannot be empty.")

        recipient = recipient.strip()
        recipient_account = self.accounts.get(recipient)
        if recipient_account is None:
            raise ValueError("Recipient does not exist.")

        ephemeral_private = X25519PrivateKey.generate()
        ephemeral_public = ephemeral_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        salt = os.urandom(16)
        shared_secret = ephemeral_private.exchange(
            X25519PublicKey.from_public_bytes(recipient_account.x25519_public)
        )
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"learning-chat-v1",
        ).derive(shared_secret)

        aad = f"{self.username}\0{recipient}".encode("utf-8")
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(
            nonce, text.encode("utf-8"), aad
        )

        envelope = {
            "version": 1,
            "sender": self.username,
            "recipient": recipient,
            "ephemeral_public": b64e(ephemeral_public),
            "salt": b64e(salt),
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
        }
        envelope["signature"] = b64e(
            self.signing_private.sign(self._signed_bytes(envelope))
        )
        recipient_account.inbox.append(envelope)

    def receive(self) -> list[tuple[str, str]]:
        if (
            not self.username
            or self.x25519_private is None
        ):
            raise ValueError("Log in first.")

        account = self.accounts[self.username]
        messages = []

        for envelope in account.inbox:
            try:
                if (
                    envelope["version"] != 1
                    or envelope["recipient"] != self.username
                ):
                    raise ValueError

                sender = envelope["sender"]
                sender_account = self.accounts[sender]
                Ed25519PublicKey.from_public_bytes(
                    sender_account.signing_public
                ).verify(
                    b64d(envelope["signature"]),
                    self._signed_bytes(envelope),
                )

                shared_secret = self.x25519_private.exchange(
                    X25519PublicKey.from_public_bytes(
                        b64d(envelope["ephemeral_public"])
                    )
                )
                key = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=b64d(envelope["salt"]),
                    info=b"learning-chat-v1",
                ).derive(shared_secret)

                aad = f"{sender}\0{self.username}".encode("utf-8")
                plaintext = AESGCM(key).decrypt(
                    b64d(envelope["nonce"]),
                    b64d(envelope["ciphertext"]),
                    aad,
                )
                messages.append((sender, plaintext.decode("utf-8")))

            except (
                KeyError, ValueError, TypeError, InvalidSignature,
                InvalidTag, UnicodeDecodeError,
            ):
                raise ValueError(
                    "A message is invalid, altered, or cannot be decrypted."
                ) from None

        return messages


def main():
    app = MessagingApp()

    while True:
        if app.username is None:
            print("\n1. Register  2. Login  3. Exit")
            choice = input("> ").strip()

            if choice == "1":
                username = input("Username: ")
                password = getpass("Passphrase (14+ characters): ")
                try:
                    app.register(username, password)
                    print("Registered and logged in.")
                except ValueError as error:
                    print(f"Registration failed: {error}")

            elif choice == "2":
                username = input("Username: ")
                password = getpass("Passphrase: ")
                print("Logged in." if app.login(username, password)
                      else "Invalid username or passphrase.")

            elif choice == "3":
                break

        else:
            print(f"\nLogged in as {app.username}")
            print("1. Send message  2. Inbox  3. Logout  4. Exit")
            choice = input("> ").strip()

            if choice == "1":
                recipient = input("Recipient: ")
                text = input("Message: ")
                try:
                    app.send(recipient, text)
                    print("Sent.")
                except ValueError as error:
                    print(f"Could not send: {error}")

            elif choice == "2":
                try:
                    messages = app.receive()
                    if not messages:
                        print("Inbox is empty.")
                    for sender, text in messages:
                        print(f"From {sender}: {text}")
                except ValueError as error:
                    print(f"Could not read inbox: {error}")

            elif choice == "3":
                app.logout()

            elif choice == "4":
                break

    app.logout()


if __name__ == "__main__":
    main()