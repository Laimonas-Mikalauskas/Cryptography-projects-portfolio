import os, base64, hashlib, hmac, getpass
from datetime import datetime, timezone
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import Column, Integer, String, LargeBinary, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

engine = create_engine("sqlite:///messaging_app.db")
Session = sessionmaker(bind=engine)
Base = declarative_base()

RAW_ENC = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw
RAW_PRIV = serialization.PrivateFormat.Raw
NO_ENC = serialization.NoEncryption()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    salt = Column(LargeBinary, nullable=False)
    password_hash = Column(LargeBinary, nullable=False)
    lock_public = Column(LargeBinary, nullable=False)
    lock_private_enc = Column(LargeBinary, nullable=False)
    sign_public = Column(LargeBinary, nullable=False)
    sign_private_enc = Column(LargeBinary, nullable=False)

    @staticmethod
    def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
        master = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        auth = HKDF(hashes.SHA256(), 32, salt, b"auth").derive(master)
        vault = HKDF(hashes.SHA256(), 32, salt, b"vault").derive(master)
        return auth, base64.urlsafe_b64encode(vault)

    def _seal_keys(self, vault_key: bytes, x_priv: X25519PrivateKey, s_priv: Ed25519PrivateKey):
        vault = Fernet(vault_key)
        self.lock_private_enc = vault.encrypt(x_priv.private_bytes(RAW_ENC, RAW_PRIV, NO_ENC))
        self.sign_private_enc = vault.encrypt(s_priv.private_bytes(RAW_ENC, RAW_PRIV, NO_ENC))

    def __init__(self, username: str, password: str):
        self.username = username
        self.salt = os.urandom(16)
        self.password_hash, vault_key = self.derive_keys(password, self.salt)
        x_priv, s_priv = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.lock_public = x_priv.public_key().public_bytes(RAW_ENC, RAW_PUB)
        self.sign_public = s_priv.public_key().public_bytes(RAW_ENC, RAW_PUB)
        self._seal_keys(vault_key, x_priv, s_priv)

    def unlock_keys(self, password: str) -> tuple[X25519PrivateKey, Ed25519PrivateKey] | None:
        auth_key, vault_key = self.derive_keys(password, self.salt)
        if not hmac.compare_digest(auth_key, self.password_hash):
            return None
        vault = Fernet(vault_key)
        return (
            X25519PrivateKey.from_private_bytes(vault.decrypt(self.lock_private_enc)),
            Ed25519PrivateKey.from_private_bytes(vault.decrypt(self.sign_private_enc)),
        )

    def change_password(self, old_pw: str, new_pw: str) -> bool:
        if len(new_pw) < 8:
            raise ValueError("New password must be at least 8 characters.")
        keys = self.unlock_keys(old_pw)
        if not keys:
            return False
        self.salt = os.urandom(16)
        self.password_hash, new_vault = self.derive_keys(new_pw, self.salt)
        self._seal_keys(new_vault, *keys)
        return True


class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    sender = Column(String, nullable=False)
    recipient = Column(String, nullable=False)
    timestamp = Column(String, nullable=False)
    content = Column(String, nullable=False)
    signature = Column(LargeBinary, nullable=False)


Base.metadata.create_all(engine)


class EncryptionManager:
    @staticmethod
    def _cipher(my_priv: X25519PrivateKey, peer_pub: bytes) -> Fernet:
        secret = my_priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        key = HKDF(hashes.SHA256(), 32, None, b"chat-msg-v1").derive(secret)
        return Fernet(base64.urlsafe_b64encode(key))

    def encrypt(self, my_priv: X25519PrivateKey, peer_pub: bytes, text: str) -> str:
        return self._cipher(my_priv, peer_pub).encrypt(text.encode("utf-8")).decode("ascii")

    def decrypt(self, my_priv: X25519PrivateKey, peer_pub: bytes, token: str) -> str:
        return self._cipher(my_priv, peer_pub).decrypt(token.encode("ascii")).decode("utf-8")


class DatabaseManager:
    def __init__(self):
        self.session = Session()
        self.crypto = EncryptionManager()

    @staticmethod
    def _sig_data(sender: str, recipient: str, ts: str, content: str) -> bytes:
        return f"{sender}\0{recipient}\0{ts}\0{content}".encode("utf-8")

    def add_user(self, username: str, password: str) -> None:
        if not username or len(password) < 8:
            raise ValueError("Username required and password must be >= 8 chars.")
        if self.session.query(User).filter_by(username=username).first():
            raise ValueError("Username already exists.")
        self.session.add(User(username, password))
        self.session.commit()

    def authenticate_user(self, username: str, password: str):
        user = self.session.query(User).filter_by(username=username).first()
        keys = user.unlock_keys(password) if user else None
        return (user, keys[0], keys[1]) if keys else None

    def update_password(self, user: User, old_pw: str, new_pw: str) -> bool:
        if user.change_password(old_pw, new_pw):
            self.session.commit()
            return True
        return False

    def send_message(self, sender: User, x_priv: X25519PrivateKey, s_priv: Ed25519PrivateKey, to_name: str, text: str) -> None:
        if not text.strip():
            raise ValueError("Message cannot be empty.")
        recipient = self.session.query(User).filter_by(username=to_name).first()
        if not recipient:
            raise ValueError("Recipient not found.")
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        enc = self.crypto.encrypt(x_priv, recipient.lock_public, text)
        sig = s_priv.sign(self._sig_data(sender.username, to_name, ts, enc))
        self.session.add(Message(sender=sender.username, recipient=to_name, timestamp=ts, content=enc, signature=sig))
        self.session.commit()

    def _read_rows(self, rows, me: User, x_priv: X25519PrivateKey, outgoing: bool) -> list[tuple[str, str, str]]:
        out = []
        for r in rows:
            peer_name = r.recipient if outgoing else r.sender
            peer = self.session.query(User).filter_by(username=peer_name).first()
            if not peer:
                continue
            try:
                signer_pub = me.sign_public if outgoing else peer.sign_public
                Ed25519PublicKey.from_public_bytes(signer_pub).verify(
                    r.signature, self._sig_data(r.sender, r.recipient, r.timestamp, r.content)
                )
                out.append((r.timestamp, peer_name, self.crypto.decrypt(x_priv, peer.lock_public, r.content)))
            except Exception:
                continue
        return out

    def get_inbox(self, me: User, x_priv: X25519PrivateKey):
        return self._read_rows(self.session.query(Message).filter_by(recipient=me.username).all(), me, x_priv, False)

    def get_sent(self, me: User, x_priv: X25519PrivateKey):
        return self._read_rows(self.session.query(Message).filter_by(sender=me.username).all(), me, x_priv, True)

    def delete_inbox(self, me: User) -> int:
        count = self.session.query(Message).filter_by(recipient=me.username).delete()
        self.session.commit()
        return count


if __name__ == "__main__":
    db = DatabaseManager()
    while True:
        try:
            print("\n1. Register User  2. Login  3. Verify Credentials 4. Update Password  5. Reset Password  6. Exit")
            choice = input("Choice: ").strip()

            if choice == "1":
                db.add_user(input("Username: ").strip(), getpass.getpass("Password (min 8 chars): "))
                print("User registered!")

            elif choice == "2":
                auth = db.authenticate_user(input("Username: ").strip(), getpass.getpass("Password: "))
                if not auth:
                    print("Invalid username or password.")
                    continue
                me, x_priv, s_priv = auth
                print(f"Welcome, {me.username}!")

                while True:
                    print(f"\n({me.username}) 1. Write & Send Message  2. Inbox  3. Sent  4. Delete Inbox  5. Change Password  6. Logout")
                    sub = input("Choice: ").strip()
                    if sub == "1":
                        db.send_message(me, x_priv, s_priv, input("Recipient: ").strip(), input("Message: "))
                        print("Sent!")
                    elif sub == "2":
                        for ts, sender, txt in db.get_inbox(me, x_priv) or [("", "", "Inbox is empty.")]:
                            print(f"[{ts}] From {sender}: {txt}" if ts else txt)
                    elif sub == "3":
                        for ts, to, txt in db.get_sent(me, x_priv) or [("", "", "No sent messages.")]:
                            print(f"[{ts}] To {to}: {txt}" if ts else txt)
                    elif sub == "4":
                        print(f"Deleted {db.delete_inbox(me)} message(s).")
                    elif sub == "5":
                        if db.update_password(me, getpass.getpass("Old password: "), getpass.getpass("New password: ")):
                            print("Password updated!")
                        else:
                            print("Wrong password.")
                    elif sub == "6":
                        break
                    else:
                        print("Invalid choice.")

            elif choice == "3":
                valid = db.authenticate_user(input("Username: ").strip(), getpass.getpass("Password: ")) is not None
                print("Credentials are valid!" if valid else "Invalid credentials.")

            elif choice == "4":
                print("Goodbye!")
                break
            else:
                print("Invalid choice.")
        except Exception as e:
            print("Error:", e)

