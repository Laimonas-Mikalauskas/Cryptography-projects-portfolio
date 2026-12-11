from datetime import datetime, timezone
from pathlib import Path
import os

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

key = Fernet.generate_key()
cipher_suite = Fernet(key) 

from passlib.hash import pbkdf2_sha256
from sqlalchemy import ForeignKey, LargeBinary, String, create_engine, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


DATABASE_PATH = "digital_signatures.db"
PRIVATE_KEY_PATH = Path("secure_keys/signing-private-key.pem")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)


class DigitalSignature(Base):
    __tablename__ = "digital_signatures"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    message: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    signing_date: Mapped[str] = mapped_column(String(40), nullable=False)

    def verify(self) -> bool:
        try:
            public_key = serialization.load_pem_public_key(self.public_key)

            if not isinstance(public_key, Ed25519PublicKey):
                return False

            payload = (
                b"digital-signature-v1\x00"
                + self.signing_date.encode("ascii")
                + b"\x00"
                + self.message
            )
            public_key.verify(self.signature, payload)
            return True
        except (InvalidSignature, TypeError, ValueError):
            return False


class SignatureManager:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self.private_key = private_key

    @staticmethod
    def load_or_create() -> "SignatureManager":
        PRIVATE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

        if PRIVATE_KEY_PATH.exists():
            print(f"Existing key found: {PRIVATE_KEY_PATH}", flush=True)
            passphrase = input("Enter private-key passphrase: ")

            try:
                private_key = serialization.load_pem_private_key(
                    PRIVATE_KEY_PATH.read_bytes(),
                    password=passphrase.encode("utf-8"),
                )
            except (OSError, TypeError, ValueError):
                raise ValueError(
                    "Could not load the key. Check the passphrase."
                ) from None

            if not isinstance(private_key, Ed25519PrivateKey):
                raise ValueError("Stored key is not an Ed25519 key.")

            print("Private signing key loaded.", flush=True)
            return SignatureManager(private_key)

        print("No private key found. Creating a new key.", flush=True)
        passphrase = input("Create private-key passphrase: ")
        confirmation = input("Confirm private-key passphrase: ")

        if not passphrase:
            raise ValueError("Passphrase cannot be empty.")
        if passphrase != confirmation:
            raise ValueError("Passphrases do not match.")

        private_key = Ed25519PrivateKey.generate()
        key_data = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                passphrase.encode("utf-8")
            ),
        )

        descriptor = os.open(
            PRIVATE_KEY_PATH,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(descriptor, "wb") as key_file:
            key_file.write(key_data)

        print(f"Private signing key saved to {PRIVATE_KEY_PATH}.", flush=True)
        return SignatureManager(private_key)

    def sign(self, user_id: int, message: bytes) -> DigitalSignature:
        if not message:
            raise ValueError("Message cannot be empty.")

        signing_date = (
            datetime.now(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
        public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        payload = (
            b"digital-signature-v1\x00"
            + signing_date.encode("ascii")
            + b"\x00"
            + message
        )

        return DigitalSignature(
            user_id=user_id,
            message=message,
            signature=self.private_key.sign(payload),
            public_key=public_key,
            signing_date=signing_date,
        )


def register(session: Session) -> None:
    username = input("Choose a username: ").strip()
    password = input("Choose a password (at least 12 characters): ")

    if not username:
        print("ERROR: Username cannot be empty.")
        return
    if len(password) < 12:
        print("ERROR: Password must contain at least 12 characters.")
        return

    existing = session.scalar(
        select(User).where(User.username == username)
    )
    if existing is not None:
        print("ERROR: Username already exists.")
        return

    session.add(User(
        username=username,
        password_hash=pbkdf2_sha256.hash(password),
    ))
    session.flush()
    print(f"SUCCESS: Registered user '{username}'.")
    print(f"User ID: {session.scalar(select(User.id).where(User.username == username))}")


def login(session: Session) -> User | None:
    username = input("Username: ").strip()
    password = input("Password: ")

    user = session.scalar(
        select(User).where(User.username == username)
    )

    if user is None:
        print("ERROR: Invalid username or password.")
        return None

    try:
        valid = pbkdf2_sha256.verify(password, user.password_hash)
    except (TypeError, ValueError):
        valid = False

    if not valid:
        print("ERROR: Invalid username or password.")
        return None

    print(f"SUCCESS: Logged in as '{user.username}'.")
    print(f"User ID: {user.id}")
    return user


def print_signature(record: DigitalSignature) -> None:
    print("\n" + "=" * 60)
    print(f"Signature ID : {record.id}")
    print(f"User ID      : {record.user_id}")
    print(f"Signing date : {record.signing_date}")
    print(f"Message      : {record.message.decode('utf-8', errors='replace')}")
    print(f"Valid        : {'YES' if record.verify() else 'NO'}")
    print(f"Signature    : {record.signature.hex()}")
    print("=" * 60)


def sign_message(session_factory, manager: SignatureManager, user: User) -> None:
    text = input("Message to sign: ").strip()

    if not text:
        print("ERROR: Message cannot be empty.")
        return

    with session_factory.begin() as session:
        record = manager.sign(user.id, text.encode("utf-8"))
        session.add(record)
        session.flush()
        record_id = record.id

    with session_factory() as session:
        saved_record = session.get(DigitalSignature, record_id)

    if saved_record is None:
        print("ERROR: Saved signature could not be found.")
        return

    print("SUCCESS: Signature saved.")
    print_signature(saved_record)


def list_signatures(session_factory, user: User) -> None:
    with session_factory() as session:
        records = session.scalars(
            select(DigitalSignature)
            .where(DigitalSignature.user_id == user.id)
            .order_by(DigitalSignature.id)
        ).all()

    if not records:
        print("No signatures found.")
        return

    print(f"Found {len(records)} signature(s).")
    for record in records:
        print_signature(record)


def verify_signature(session_factory, user: User) -> None:
    try:
        record_id = int(input("Signature ID: ").strip())
    except ValueError:
        print("ERROR: Signature ID must be numeric.")
        return

    with session_factory() as session:
        record = session.scalar(
            select(DigitalSignature).where(
                DigitalSignature.id == record_id,
                DigitalSignature.user_id == user.id,
            )
        )

    if record is None:
        print("ERROR: Signature not found.")
        return

    print_signature(record)


def run_app() -> None:
    current_user = None

    while True:
        print("\n" + "-" * 40, flush=True)
        print("DIGITAL SIGNATURE MANAGER", flush=True)

        if current_user is None:
            print("1. Register", flush=True)
            print("2. Login", flush=True)
            print("3. Create a signature", flush=True)
            print("4. Exit", flush=True)
        else:
            print(f"Logged in as: {current_user.username}", flush=True)
            print("1. Sign message", flush=True)
            print("2. Verify signature", flush=True)
            print("3. List signatures", flush=True)
            print("4. Logout", flush=True)
            print("5. Exit", flush=True)

        choice = input("Choose an option: ").strip()
        if choice == "3" and current_user is None:
            break


if __name__ == "__main__":
    print("Starting menu test...", flush=True)
    run_app()