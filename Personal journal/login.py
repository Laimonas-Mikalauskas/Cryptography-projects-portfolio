from datetime import datetime, timedelta
import getpass
import hashlib
import hmac
import re
import secrets

# OWASP recommends at least 600,000 iterations for PBKDF2-HMAC-SHA256
PBKDF2_ITERATIONS = 600_000


def validate_password_strength(password: str) -> tuple[bool, str]:
  """Ensures the password meets basic security requirements."""
  if len(password) < 8:
    return False, "Password must be at least 8 characters long."
  if not re.search(r"[A-Z]", password):
    return False, "Password must include at least one uppercase letter."
  if not re.search(r"[a-z]", password):
    return False, "Password must include at least one lowercase letter."
  if not re.search(r"\d", password):
    return False, "Password must include at least one number."
  return True, "Valid"


def hash_password(password: str) -> str:
  """Hashes a password using PBKDF2-HMAC-SHA256 with a cryptographically random salt."""
  salt = secrets.token_bytes(16)  # 128-bit random salt
  dk = hashlib.pbkdf2_hmac(
      "sha256",
      password.encode("utf-8"),
      salt,
      PBKDF2_ITERATIONS,
  )
  # Store algorithm, iterations, salt, and hash together as a single string
  return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
  """Verifies a plaintext password against a stored PBKDF2-SHA256 hash safely."""
  try:
    algorithm, iterations_str, salt_hex, expected_dk_hex = stored_hash.split(
        "$"
    )
    if algorithm != "pbkdf2_sha256":
      return False

    salt = bytes.fromhex(salt_hex)
    expected_dk = bytes.fromhex(expected_dk_hex)

    computed_dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        int(iterations_str),
    )
    # hmac.compare_digest prevents timing attacks during hash comparison
    return hmac.compare_digest(computed_dk, expected_dk)
  except (ValueError, TypeError):
    return False


class PersonalJournal:

  def __init__(self):
    self.entries = []

  def add_entry(self, entry: str):
    """Adds a timestamped entry to the personal journal."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    self.entries.append(f"[{timestamp}] {entry}")

  def get_entries(self) -> list:
    """Returns all entries in the personal journal."""
    return self.entries


class User:

  def __init__(self, username: str, password: str):
    self.username = username
    self.hashed_password = hash_password(password)
    self.journal = PersonalJournal()
    self.failed_attempts = 0
    self.locked_until = None

  def is_locked(self) -> bool:
    """Checks if the user account is temporarily locked."""
    if self.locked_until and datetime.now() < self.locked_until:
      return True
    if self.locked_until and datetime.now() >= self.locked_until:
      self.locked_until = None
      self.failed_attempts = 0
    return False

  def update_password(self, new_password: str) -> tuple[bool, str]:
    """Validates and updates the user's password with a new PBKDF2-SHA256 hash."""
    is_valid, msg = validate_password_strength(new_password)
    if not is_valid:
      return False, msg
    self.hashed_password = hash_password(new_password)
    return True, "Password updated successfully."


class UserManager:

  def __init__(self):
    self.users = {}
    self._dummy_hash = hash_password("DummyPassword123!")

  def add_user(self, username: str, password: str) -> tuple[bool, str]:
    """Adds a new user if the username is unique and the password is strong."""
    username = username.strip()
    if len(username) < 3:
      return False, "Username must be at least 3 characters long."
    if username in self.users:
      return False, "Username already exists."

    is_valid, msg = validate_password_strength(password)
    if not is_valid:
      return False, msg

    self.users[username] = User(username, password)
    return True, f"User '{username}' registered successfully."

  def authenticate_user(
      self, username: str, password: str
  ) -> tuple[User | None, str]:
    """Authenticates a user with brute-force lockout and timing-attack protection."""
    user = self.users.get(username.strip())

    # Constant-time defense against username enumeration
    if not user:
      verify_password(password, self._dummy_hash)
      return None, "Invalid username or password."

    if user.is_locked():
      remaining = (
          int((user.locked_until - datetime.now()).total_seconds() // 60) + 1
      )
      return None, f"Account locked. Try again in {remaining} minute(s)."

    if verify_password(password, user.hashed_password):
      user.failed_attempts = 0
      return user, "Login successful."

    user.failed_attempts += 1
    if user.failed_attempts >= 5:
      user.locked_until = datetime.now() + timedelta(minutes=15)
      return None, "Too many failed attempts. Account locked for 15 minutes."

    return None, "Invalid username or password."

  def update_user_password(
      self, username: str, old_password: str, new_password: str
  ) -> tuple[bool, str]:
    """Requires the old password before allowing a password update."""
    user, msg = self.authenticate_user(username, old_password)
    if not user:
      return False, msg
    return user.update_password(new_password)


def run_app():
  manager = UserManager()

  while True:
    print("\n=== Secure Journal Login (SHA-256) ===")
    print("1. Register new user")
    print("2. Create an username")
    print("3. Set a password")
    print("4. Login")
    print("5. Enter a password to unlock the journal")
    print("6. Exit")
    choice = input("Choose an option: ").strip()

    if choice == "1":
      username = input("Enter username: ")
      password = getpass.getpass("Enter password (hidden): ")
      success, message = manager.add_user(username, password)
      print(message)

    elif choice == "2":
      username = input("Enter username: ")
      password = getpass.getpass("Enter password (hidden): ")
      user, message = manager.authenticate_user(username, password)
      print(message)

      if user:
        while True:
          print(f"\n--- {user.username}'s Journal ---")
          print("1. Add Entry")
          print("2. View Entries")
          print("3. Change Password")
          print("4. Logout")
          sub_choice = input("Choose an option: ").strip()

          if sub_choice == "1":
            entry = input("Write your entry: ")
            user.journal.add_entry(entry)
            print("Entry saved.")
          elif sub_choice == "2":
            entries = user.journal.get_entries()
            if not entries:
              print("No entries yet.")
            else:
              for e in entries:
                print(e)
          elif sub_choice == "3":
            old_pw = getpass.getpass("Current password: ")
            new_pw = getpass.getpass("New password: ")
            ok, msg = manager.update_user_password(
                user.username, old_pw, new_pw
            )
            print(msg)
          elif sub_choice == "4":
            print("Logged out.")
            break

    elif choice == "3":
      break
    else:
      print("Invalid option.")


if __name__ == "__main__":
  run_app()
