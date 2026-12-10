import os
import re
import time
import base64
import hashlib
import secrets
from getpass import getpass
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from sqlalchemy import Column, Integer, String, create_engine, ForeignKey, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from passlib.hash import pbkdf2_sha256


# =====================================================================
# 1. DATABASE INITIALIZATION & KEY DERIVATION
# =====================================================================

DB_FILE = "password_manager.db"
engine = create_engine(f"sqlite:///{DB_FILE}", echo=False)
Base = declarative_base()
SessionLocal = sessionmaker(bind=engine)


def derive_vault_key(master_password: str, salt: bytes) -> bytes:
    """Derives a 32-byte URL-safe Fernet key in memory from the master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def hash_token(raw_token: str) -> str:
    """Hashes session and reset tokens with SHA-256 before storing in the database."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


# =====================================================================
# 2. DATABASE MODELS
# =====================================================================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    vault_salt = Column(String, nullable=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(Integer, nullable=False, default=0)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    password_entries = relationship("PasswordEntry", back_populates="user", cascade="all, delete-orphan")
    security_questions = relationship("SecurityQuestion", back_populates="user", cascade="all, delete-orphan")
    password_history = relationship("PasswordHistory", back_populates="user", cascade="all, delete-orphan")
    session_tokens = relationship("SessionToken", back_populates="user", cascade="all, delete-orphan")
    two_factor_auth = relationship("TwoFactorAuth", back_populates="user", cascade="all, delete-orphan")
    password_reset_tokens = relationship("PasswordResetToken", back_populates="user", cascade="all, delete-orphan")
    password_strength = relationship("PasswordStrength", back_populates="user", cascade="all, delete-orphan")

    @staticmethod
    def hash_password(password: str) -> str:
        return pbkdf2_sha256.hash(password)

    def verify_password(self, password: str) -> bool:
        return pbkdf2_sha256.verify(password, self.hashed_password)


class PasswordEntry(Base):
    __tablename__ = "password_entries"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    service_name = Column(String, nullable=False)
    username = Column(String, nullable=False)
    encrypted_password = Column(String, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="password_entries")

    @staticmethod
    def encrypt_password(password: str, vault_key: bytes) -> str:
        fernet = Fernet(vault_key)
        return fernet.encrypt(password.encode("utf-8")).decode("utf-8")

    def decrypt_password(self, vault_key: bytes) -> str:
        try:
            fernet = Fernet(vault_key)
            return fernet.decrypt(self.encrypted_password.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Decryption failed: invalid vault key or corrupted ciphertext.") from exc


class SecurityQuestion(Base):
    __tablename__ = "security_questions"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    question = Column(String, nullable=False)
    answer_hash = Column(String, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="security_questions")

    @staticmethod
    def hash_answer(answer: str) -> str:
        normalized = answer.strip().lower()
        return pbkdf2_sha256.hash(normalized)

    def verify_answer(self, answer: str) -> bool:
        normalized = answer.strip().lower()
        return pbkdf2_sha256.verify(normalized, self.answer_hash)


class PasswordHistory(Base):
    __tablename__ = "password_history"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    hashed_password = Column(String, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="password_history")


class PasswordPolicy(Base):
    __tablename__ = "password_policies"

    id = Column(Integer, primary_key=True)
    min_length = Column(Integer, nullable=False, default=10)
    require_uppercase = Column(Boolean, nullable=False, default=True)
    require_lowercase = Column(Boolean, nullable=False, default=True)
    require_numbers = Column(Boolean, nullable=False, default=True)
    require_special_characters = Column(Boolean, nullable=False, default=True)


class SessionToken(Base):
    __tablename__ = "session_tokens"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    token_hash = Column(String, nullable=False, unique=True)
    expires_at = Column(Integer, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="session_tokens")


class TwoFactorAuth(Base):
    __tablename__ = "two_factor_auth"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, unique=True)
    encrypted_secret = Column(String, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="two_factor_auth")


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    token_hash = Column(String, nullable=False, unique=True)
    expires_at = Column(Integer, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="password_reset_tokens")


class PasswordStrength(Base):
    __tablename__ = "password_strength"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    strength_score = Column(Integer, nullable=False)
    created_at = Column(String, default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    user = relationship("User", back_populates="password_strength")


Base.metadata.create_all(bind=engine)
if os.path.exists(DB_FILE):
    try:
        os.chmod(DB_FILE, 0o600)
    except OSError:
        pass


# =====================================================================
# 3. TERMINAL OUTPUT & POLICY HELPERS
# =====================================================================

def tabulate(rows, headers, tablefmt="grid"):
    """Format rows as a simple grid without requiring an external package."""
    rows = [[str(value) for value in row] for row in rows]
    headers = [str(value) for value in headers]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def format_row(row):
        cells = [value.ljust(widths[index]) for index, value in enumerate(row)]
        return "| " + " | ".join(cells) + " |"

    border = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    return "\n".join(
        [border, format_row(headers), border]
        + [format_row(row) for row in rows]
        + [border]
    )


def print_header(title: str):
    print("\n" + "=" * 70)
    print(f"  {title.center(66)}")
    print("=" * 70)


def print_success(message: str):
    print(f"[OK] {message}")


def print_error(message: str):
    print(f"[ERROR] {message}")


def print_info(message: str):
    print(f"[INFO] {message}")


def print_separator():
    print("-" * 70)


def print_password_entries_table(entries):
    if not entries:
        print_error("No password entries found.")
        return

    data = [
        [entry.id, entry.service_name, entry.username, entry.created_at, "********"]
        for entry in entries
    ]
    headers = ["ID", "Service", "Username", "Created At", "Password"]
    print("\n" + tabulate(data, headers=headers, tablefmt="grid"))


def get_or_create_policy(session) -> PasswordPolicy:
    policy = session.query(PasswordPolicy).first()
    if not policy:
        policy = PasswordPolicy()
        session.add(policy)
        session.commit()
    return policy


def validate_password_policy(session, password: str) -> tuple[bool, str]:
    policy = get_or_create_policy(session)
    if len(password) < policy.min_length:
        return False, f"Password must be at least {policy.min_length} characters long."
    if policy.require_uppercase and not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if policy.require_lowercase and not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if policy.require_numbers and not re.search(r"[0-9]", password):
        return False, "Password must include at least one number."
    if policy.require_special_characters and not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, "Password meets the policy requirements."


def password_strength_score(password: str) -> int:
    """Return a simple 0-100 score based on length and character variety."""
    score = min(len(password), 20)
    score += 20 * sum((
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ))
    return min(score, 100)


def create_user(username: str, password: str):
    """Create a user account after validating its username and master password."""
    username = username.strip()
    if not username:
        print_error("Username cannot be empty.")
        return

    session = SessionLocal()
    try:
        if session.query(User).filter_by(username=username).first():
            print_error("That username is already registered.")
            return

        valid, message = validate_password_policy(session, password)
        if not valid:
            print_error(message)
            return

        user = User(
            username=username,
            hashed_password=User.hash_password(password),
            vault_salt=base64.b64encode(os.urandom(16)).decode("utf-8"),
        )
        session.add(user)
        session.flush()
        session.add(PasswordHistory(user_id=user.id, hashed_password=user.hashed_password))
        session.add(PasswordStrength(
            user_id=user.id,
            strength_score=password_strength_score(password),
        ))
        session.commit()
        print_success("User registered successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to create user: {exc}")
    finally:
        session.close()


def view_user(user_id: int):
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(id=user_id).first()
        if not user:
            print_error("User not found.")
            return
        latest_strength = (
            session.query(PasswordStrength)
            .filter_by(user_id=user_id)
            .order_by(PasswordStrength.id.desc())
            .first()
        )
        score_display = f"{latest_strength.strength_score}/100" if latest_strength else "N/A"
        print_header("MY PROFILE")
        print(tabulate(
            [[user.id, user.username, user.created_at, len(user.password_entries), score_display]],
            headers=["ID", "Username", "Created At", "Password Entries", "Strength Score"],
        ))
    except Exception as exc:
        print_error(f"Failed to retrieve profile: {exc}")
    finally:
        session.close()


def update_user_password(user_id: int, old_vault_key: bytes, new_password: str):
    """Updates master password, prevents password reuse, and re-encrypts vault entries."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(id=user_id).first()
        if not user:
            print_error("User not found.")
            return None

        valid, message = validate_password_policy(session, new_password)
        if not valid:
            print_error(message)
            return None

        for old_record in user.password_history:
            if pbkdf2_sha256.verify(new_password, old_record.hashed_password):
                print_error("Cannot reuse a previous master password.")
                return None

        new_salt = os.urandom(16)
        new_vault_key = derive_vault_key(new_password, new_salt)

        # Re-encrypt all existing vault entries under the new derived key
        for entry in user.password_entries:
            plaintext = entry.decrypt_password(old_vault_key)
            entry.encrypted_password = PasswordEntry.encrypt_password(plaintext, new_vault_key)

        new_hash = User.hash_password(new_password)
        user.hashed_password = new_hash
        user.vault_salt = base64.b64encode(new_salt).decode("utf-8")

        session.add(PasswordHistory(user_id=user_id, hashed_password=new_hash))
        session.add(PasswordStrength(user_id=user_id, strength_score=password_strength_score(new_password)))
        session.commit()

        print_success("Master password updated and vault re-encrypted.")
        return new_vault_key
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to update password: {exc}")
        return None
    finally:
        session.close()


def update_master_password(username: str):
    """Authenticate the user before updating their master password."""
    old_password = getpass("Current Master Password: ")
    auth_result = authenticate_user(username, old_password)
    if not auth_result:
        return

    user_id, vault_key, session_token = auth_result
    try:
        new_password = getpass("New Master Password: ")
        update_user_password(user_id, vault_key, new_password)
    finally:
        logout_user(session_token)


# =====================================================================
# 5. PASSWORD ENTRY MANAGEMENT
# =====================================================================

def add_password_entry(user_id: int, vault_key: bytes, service_name: str, username: str, password: str):
    session = SessionLocal()
    try:
        if not service_name.strip() or not username.strip() or not password:
            print_error("Service, username, and password cannot be empty.")
            return
        entry = PasswordEntry(
            user_id=user_id,
            service_name=service_name.strip(),
            username=username.strip(),
            encrypted_password=PasswordEntry.encrypt_password(password, vault_key),
        )
        session.add(entry)
        session.commit()
        print_success("Password entry added successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to add password entry: {exc}")
    finally:
        session.close()


def view_password_entries(user_id: int):
    session = SessionLocal()
    try:
        entries = session.query(PasswordEntry).filter_by(user_id=user_id).order_by(PasswordEntry.id).all()
        print_password_entries_table(entries)
    except Exception as exc:
        print_error(f"Failed to retrieve password entries: {exc}")
    finally:
        session.close()


def decrypt_password_entry(entry_id: int, user_id: int, vault_key: bytes):
    session = SessionLocal()
    try:
        entry = session.query(PasswordEntry).filter_by(id=entry_id, user_id=user_id).first()
        if not entry:
            print_error("Password entry not found.")
            return
        print_header("DECRYPTED PASSWORD")
        print(f"Service:  {entry.service_name}")
        print(f"Username: {entry.username}")
        print(f"Password: {entry.decrypt_password(vault_key)}")
    except Exception as exc:
        print_error(f"Failed to decrypt password entry: {exc}")
    finally:
        session.close()


def update_password_entry(entry_id: int, user_id: int, vault_key: bytes, service_name=None, username=None, password=None):
    session = SessionLocal()
    try:
        entry = session.query(PasswordEntry).filter_by(id=entry_id, user_id=user_id).first()
        if not entry:
            print_error("Password entry not found.")
            return
        if service_name:
            entry.service_name = service_name.strip()
        if username:
            entry.username = username.strip()
        if password:
            entry.encrypted_password = PasswordEntry.encrypt_password(password, vault_key)
        session.commit()
        print_success("Password entry updated successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to update password entry: {exc}")
    finally:
        session.close()


def delete_password_entry(entry_id: int, user_id: int):
    session = SessionLocal()
    try:
        entry = session.query(PasswordEntry).filter_by(id=entry_id, user_id=user_id).first()
        if not entry:
            print_error("Password entry not found.")
            return
        session.delete(entry)
        session.commit()
        print_success("Password entry deleted successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to delete password entry: {exc}")
    finally:
        session.close()


# =====================================================================
# 6. SECURITY QUESTIONS & ACCOUNT RECOVERY
# =====================================================================

def add_security_question(user_id: int, question: str, answer: str):
    session = SessionLocal()
    try:
        if not question.strip() or not answer.strip():
            print_error("Security question and answer cannot be empty.")
            return
        security_question = SecurityQuestion(
            user_id=user_id,
            question=question.strip(),
            answer_hash=SecurityQuestion.hash_answer(answer),
        )
        session.add(security_question)
        session.commit()
        print_success("Security question added successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to add security question: {exc}")
    finally:
        session.close()


def view_security_questions(user_id: int):
    session = SessionLocal()
    try:
        questions = session.query(SecurityQuestion).filter_by(user_id=user_id).all()
        if not questions:
            print_error("No security questions found.")
            return

        data = [[q.id, q.question, q.created_at] for q in questions]
        print_header("SECURITY QUESTIONS")
        print("\n" + tabulate(data, headers=["ID", "Question", "Created At"]))
    except Exception as exc:
        print_error(f"Failed to retrieve security questions: {exc}")
    finally:
        session.close()


def reset_password_via_security_question(username: str):
    """Displays the user's security question, verifies the answer, and resets the master password."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username.strip()).first()
        if not user or not user.security_questions:
            print_error("Account recovery unavailable for this username.")
            return

        now = int(time.time())
        if user.locked_until > now:
            print_error(f"Account temporarily locked. Try again in {user.locked_until - now} seconds.")
            return

        question_obj = user.security_questions[0]
        print_info(f"Security Question: {question_obj.question}")
        answer = getpass("Answer: ")

        if not question_obj.verify_answer(answer):
            user.failed_attempts += 1
            if user.failed_attempts >= 5:
                user.locked_until = now + 300
            session.commit()
            print_error("Incorrect security answer.")
            return

        new_password = getpass("New Master Password: ")
        valid, message = validate_password_policy(session, new_password)
        if not valid:
            print_error(message)
            return

        for old_record in user.password_history:
            if pbkdf2_sha256.verify(new_password, old_record.hashed_password):
                print_error("Cannot reuse a previous master password.")
                return

        if user.password_entries:
            print_info("Resetting master password clears previously encrypted vault entries.")
            for entry in list(user.password_entries):
                session.delete(entry)

        new_salt = os.urandom(16)
        new_hash = User.hash_password(new_password)
        user.hashed_password = new_hash
        user.vault_salt = base64.b64encode(new_salt).decode("utf-8")
        user.failed_attempts = 0
        user.locked_until = 0

        session.add(PasswordHistory(user_id=user.id, hashed_password=new_hash))
        session.add(PasswordStrength(user_id=user.id, strength_score=password_strength_score(new_password)))
        session.commit()
        print_success("Master password reset successfully.")
    except Exception as exc:
        session.rollback()
        print_error(f"Password reset failed: {exc}")
    finally:
        session.close()


def authenticate_user(username: str, password: str):
    """Authenticate a user and create a time-limited session."""
    session = SessionLocal()
    try:
        user = session.query(User).filter_by(username=username.strip()).first()
        if not user:
            print_error("Invalid username or password.")
            return None

        now = int(time.time())
        if user.locked_until > now:
            print_error(f"Account temporarily locked. Try again in {user.locked_until - now} seconds.")
            return None

        if not user.verify_password(password):
            user.failed_attempts += 1
            if user.failed_attempts >= 5:
                user.locked_until = now + 300
            session.commit()
            print_error("Invalid username or password.")
            return None

        user.failed_attempts = 0
        user.locked_until = 0

        raw_token = secrets.token_urlsafe(32)
        expires_at = now + 1800
        session.add(SessionToken(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=expires_at,
        ))

        vault_salt = base64.b64decode(user.vault_salt)
        vault_key = derive_vault_key(password, vault_salt)
        session.commit()

        print_success("Login successful.")
        return user.id, vault_key, raw_token
    except Exception as exc:
        session.rollback()
        print_error(f"Login failed: {exc}")
        return None
    finally:
        session.close()


def logout_user(session_token: str):
    """Invalidate the supplied session token, if present."""
    if not session_token:
        return

    session = SessionLocal()
    try:
        token = session.query(SessionToken).filter_by(token_hash=hash_token(session_token)).first()
        if token:
            session.delete(token)
            session.commit()
    except Exception as exc:
        session.rollback()
        print_error(f"Failed to logout: {exc}")
    finally:
        session.close()


# =====================================================================
# 7. INTERACTIVE CLI MENU
# =====================================================================

def is_session_valid(user_id: int, session_token: str) -> bool:
    """Return whether the user's session token exists and has not expired."""
    if not session_token:
        return False

    session = SessionLocal()
    try:
        token = session.query(SessionToken).filter_by(
            user_id=user_id,
            token_hash=hash_token(session_token),
        ).first()
        return token is not None and token.expires_at > int(time.time())
    finally:
        session.close()


def main_menu():
    current_user_id = None
    current_vault_key = None
    current_session_token = None

    while True:
        if current_user_id is not None and not is_session_valid(current_user_id, current_session_token):
            print_error("Session expired. Please log in again.")
            current_user_id = None
            current_vault_key = None
            current_session_token = None

        print_header("SECURE PASSWORD MANAGER")
        if current_user_id is None:
            print("1. Register New User")
            print("2. Create a master password and log in")
            print("3. Login")
            print(("4. Enter Security Question for Password Reset"))
            print("5. Reset Master Password via Security Question")
            print("6. Update Master Password (Requires Login)")
            print("7. Exit")
            print_separator()
            choice = input("Select an option: ").strip()

            if choice == "1":
                uname = input("Username: ")
                pwd = getpass("Master Password: ")
                create_user(uname, pwd)
            elif choice == "2":
                uname = input("Username: ")
                pwd = getpass("Master Password: ")
                auth_result = authenticate_user(uname, pwd)
                if auth_result:
                    current_user_id, current_vault_key, current_session_token = auth_result
            elif choice == "3":
                uname = input("Username: ")
                reset_password_via_security_question(uname)
            elif choice == "5":
                uname = input("Username: ")
                update_master_password(uname)
            elif choice == "6":
                print_info("Goodbye!")
                break
            else:
                print_error("Invalid option.")
        else:
            print("1. Add Password Entry")
            print("2. View My Password Entries")
            print("3. Encrypt Password Entry")
            print("4. Decrypt Password Entry")
            print("5. Update Password Entry")
            print("6. Delete Password Entry")
            print("7. Add Security Question")
            print("8. View Security Questions")
            print("9. View My Profile")
            print("10. Change Master Password")
            print("11. Logout")
            print("0. Exit")
            print_separator()
            choice = input("Select an option: ").strip()

            if choice == "1":
                service = input("Service Name (e.g., GitHub): ")
                s_user = input("Service Username/Email: ")
                s_pwd = getpass("Service Password: ")
                add_password_entry(current_user_id, current_vault_key, service, s_user, s_pwd)
            elif choice == "2":
                view_password_entries(current_user_id)
            elif choice == "3":
                try:
                    entry_id = int(input("Entry ID to decrypt: "))
                    decrypt_password_entry(entry_id, current_user_id, current_vault_key)
                except ValueError:
                    print_error("Please enter a valid numeric ID.")
            elif choice == "4":
                try:
                    entry_id = int(input("Entry ID to update: "))
                    service = input("New Service Name (leave blank to skip): ") or None
                    s_user = input("New Username (leave blank to skip): ") or None
                    s_pwd = getpass("New Password (leave blank to skip): ") or None
                    update_password_entry(entry_id, current_user_id, current_vault_key, service, s_user, s_pwd)
                except ValueError:
                    print_error("Please enter a valid numeric ID.")
            elif choice == "5":
                try:
                    entry_id = int(input("Entry ID to delete: "))
                    delete_password_entry(entry_id, current_user_id)
                except ValueError:
                    print_error("Please enter a valid numeric ID.")
            elif choice == "6":
                q = input("Security Question: ")
                a = getpass("Answer: ")
                add_security_question(current_user_id, q, a)
            elif choice == "7":
                view_security_questions(current_user_id)
            elif choice == "8":
                view_user(current_user_id)
            elif choice == "9":
                new_pwd = getpass("New Master Password: ")
                updated_key = update_user_password(current_user_id, current_vault_key, new_pwd)
                if updated_key:
                    current_vault_key = updated_key
            elif choice == "10":
                logout_user(current_session_token)
                current_user_id = None
                current_vault_key = None
                current_session_token = None
                print_info("Logged out.")
            elif choice == "0":
                logout_user(current_session_token)
                print_info("Goodbye!")
                break
            else:
                print_error("Invalid option.")


if __name__ == "__main__":
    main_menu()
