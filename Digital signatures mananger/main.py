from getpass import getpass
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import os
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,  Ed25519PublicKey)

key = Fernet.generate_key()
cipher_suite = Fernet(key).encrypt(b"signature-manager")   

@dataclass(frozen=True)
class SignedDocument:
    document: bytes
    signature: bytes


class SignatureManager:
    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def sign(self, document: bytes) -> SignedDocument:
        if not isinstance(document, bytes):
            raise TypeError("Document must be bytes.")
        if not document:
            raise ValueError("Document cannot be empty.")

        return SignedDocument(
            document=document,
            signature=self._private_key.sign(document),
        )

    def verify(self, signed: SignedDocument) -> bool:
        try:
            self.public_key.verify(signed.signature, signed.document)
            return True
        except InvalidSignature:
            return False

    def save_private_key(self, path: Path, passphrase: str) -> None:
        if not passphrase:
            raise ValueError("Private-key passphrase cannot be empty.")

        pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                passphrase.encode("utf-8")
            ),
        )

        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            dir=path.parent,
        )

        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as file:
                file.write(pem)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary_name, path)
        except Exception:
            raise
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

    def save_public_key(self, path: Path) -> None:
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pem)
        os.chmod(path, 0o644)

    @classmethod
    def load_private_key(
        cls,
        path: Path,
        passphrase: str,
    ) -> "SignatureManager":
        try:
            pem = path.read_bytes()
            key = serialization.load_pem_private_key(
                pem,
                password=passphrase.encode("utf-8"),
            )
        except (FileNotFoundError, TypeError, ValueError):
            raise ValueError(
                "Unable to load key. Check the file and passphrase."
            ) from None

        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("The key is not an Ed25519 private key.")

        return cls(private_key=key)

    @staticmethod
    def load_public_key(path: Path) -> Ed25519PublicKey:
        pem = path.read_bytes()
        key = serialization.load_pem_public_key(pem)

        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("The key is not an Ed25519 public key.")

        return key

    @staticmethod
    def verify_with_public_key(
        public_key: Ed25519PublicKey,
        signed: SignedDocument,
    ) -> bool:
        try:
            public_key.verify(signed.signature, signed.document)
            return True
        except InvalidSignature:
            return False


def verify_signed_document() -> None:
    public_key_path = Path("secure_keys") / "signing-public-key.pem"
    try:
        public_key = SignatureManager.load_public_key(public_key_path)
        document = input("Enter the original document: ").encode("utf-8")
        signature = bytes.fromhex(input("Enter the signature (hex): ").strip())
        signed = SignedDocument(document=document, signature=signature)
        print(
            "Signature valid:",
            SignatureManager.verify_with_public_key(public_key, signed),
        )
    except (FileNotFoundError, ValueError) as error:
        print(f"Unable to verify signed document: {error}")

def main():
    print("Welcome to the Digital Signature Manager!")
    keys_directory = Path("secure_keys")
    private_key_path = keys_directory / "signing-private-key.pem"
    public_key_path = keys_directory / "signing-public-key.pem"

def main() -> None:
    keys_directory = Path("secure_keys")
    private_key_path = keys_directory / "signing-private-key.pem"
    public_key_path = keys_directory / "signing-public-key.pem"

    if private_key_path.exists():
        passphrase = getpass("Enter private-key passphrase: ")
        manager = SignatureManager.load_private_key(
            private_key_path,
            passphrase,
        )
    else:
        passphrase = getpass("Create private-key passphrase: ")
        confirmation = getpass("Confirm private-key passphrase: ")

        if passphrase != confirmation:
            raise ValueError("Passphrases do not match.")

        manager = SignatureManager()
        manager.save_private_key(private_key_path, passphrase)
        manager.save_public_key(public_key_path)
        print("Key pair created.")

    document = input("Enter a document to sign: ").encode("utf-8")
    signed = manager.sign(document)

    print("Signature created.")
    print("Valid:", manager.verify(signed))

    public_key = SignatureManager.load_public_key(public_key_path)
    print(
        "Verified with public key:",
        SignatureManager.verify_with_public_key(public_key, signed),
    )


def sign_document() -> None:
    main()


while True:
    print("\nWelcome to the Digital Signature Manager!")
    print("1. Login to sign a document or verify a signed document.")
    print("2. Select a document")
    print("3. Sign a document")
    print("4. Verify a signed document")
    print("5. Exit")
    choice = input("Enter your choice (1/2/3/4/5): ")

    if choice == "1":
        main()
    elif choice == "2":
        sign_document()
    elif choice == "3":
        verify_signed_document()
    elif choice == "4":
        break
    else:
        print("Invalid choice. Please try again.")

if __name__ == "__main__":
    main()