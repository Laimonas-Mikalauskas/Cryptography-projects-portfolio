from passlib.hash import pbkdf2_sha256

def hash_password(password: str) -> str:
  """Hashes the password using PBKDF2 with SHA-256."""
  return pbkdf2_sha256.hash(password)

def verify_password(password: str, hashed_password: str) -> bool:
  """Verifies the password against the hashed password."""
  return pbkdf2_sha256.verify(password, hashed_password)


class PersonalJournal:

  def __init__(self):
    self.entries = []

  def add_entry(self, entry: str):
    """Adds a new entry to the personal journal."""
    self.entries.append(entry)

  def get_entries(self) -> list:
    """Returns all entries in the personal journal."""
    return self.entries


class User:

  def __init__(self, username: str, password: str):
    self.username = username
    # Hash the password immediately upon creation so plaintext isn't stored
    self.hashed_password = hash_password(password)
    self.journal = PersonalJournal()

  def update_password(self, new_password: str):
    """Updates the user's password with a new hashed password."""
    self.hashed_password = hash_password(new_password)


class UserManager:

  def __init__(self):
    self.users = {}

  def add_user(self, username: str, password: str) -> bool:
    """Adds a new user if the username isn't already taken."""
    if username in self.users:
      return False
    self.users[username] = User(username, password)
    return True

  def authenticate_user(self, username: str, password: str) -> bool:
    """Authenticates a user by verifying the password."""
    user = self.users.get(username)
    if user:
      return verify_password(password, user.hashed_password)
    return False

  def update_user_password(self, username: str, new_password: str) -> bool:
    """Updates an existing user's password."""
    user = self.users.get(username)
    if user:
      user.update_password(new_password)
      return True
    return False
