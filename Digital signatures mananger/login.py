import base64
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from passlib.hash import pbkdf2_sha256

key = Fernet.generate_key()
cipher_suite = Fernet(key)


def hash_password(password: str) -> str:
  """Hashes the password using PBKDF2 with SHA-256."""
  return pbkdf2_sha256.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
  """Verifies the password against the hashed password."""
  return pbkdf2_sha256.verify(password, hashed_password)

class User:
  def __init__(self, username: str, password: str):
    self.username = username
    self.hashed_password = hash_password(password)



class UserManager:

  def __init__(self):
    self.users = {}

  def add_user(self, username: str, password: str) -> bool:
    """Adds a new user if the username does not already exist."""
    if username in self.users:
      return False
    self.users[username] = User(username, password)
    return True

  def authenticate_user(self, username: str, password: str) -> bool:
    """Authenticates a user by verifying the password."""
    if username in self.users:
      hashed_password = self.users[username].hashed_password
      return verify_password(password, hashed_password)
    return False

  def update_user(self, username: str, new_password: str) -> bool:
    """Updates the user's password with a new hashed password."""
    if username in self.users:
      self.users[username].hashed_password = hash_password(new_password)
      return True
    return False


class DigitalSignatureManager:

  def __init__(self):
    # Generate an RSA key pair automatically for demonstration
    self.private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    self.public_key = self.private_key.public_key()

  def sign_data(self, data: str) -> str:
    """Signs the data using the RSA private key and returns a Base64 string."""
    signature_bytes = self.private_key.sign(
        data.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature_bytes).decode('utf-8')

  def verify_signature(self, data: str, signature_b64: str) -> bool:
    """Verifies the Base64 signature against the data using the RSA public key."""
    try:
      signature_bytes = base64.b64decode(signature_b64)
      self.public_key.verify(
          signature_bytes,
          data.encode('utf-8'),
          padding.PSS(
              mgf=padding.MGF1(hashes.SHA256()),
              salt_length=padding.PSS.MAX_LENGTH,
          ),
          hashes.SHA256(),
      )
      return True
    except (InvalidSignature, ValueError):
      return False


def main():
  # Instantiate managers ONCE outside the loop so state persists across iterations
  user_manager = UserManager()
  signature_manager = DigitalSignatureManager()

  while True:
    print('\n--- Security Menu ---')
    print('1. Add User')
    print('2. Authenticate User')
    print('3. Update User Password')
    print('4. Sign Data')
    print('5. Verify Signature')
    print('6. Exit')

    choice = input('Enter your choice: ').strip()

    if choice == '1':
      username = input('Enter username: ')
      password = input('Enter password: ')
      if user_manager.add_user(username, password):
        print(f"User '{username}' added successfully.")
      else:
        print(f"Error: User '{username}' already exists.")

    elif choice == '2':
      username = input('Enter username: ')
      password = input('Enter password: ')
      if user_manager.authenticate_user(username, password):
        print(f"User '{username}' authenticated successfully.")
      else:
        print(f"Authentication failed for user '{username}'.")

    elif choice == '3':
      username = input('Enter username: ')
      new_password = input('Enter new password: ')
      if user_manager.update_user(username, new_password):
        print(f"Password for user '{username}' updated successfully.")
      else:
        print(f"Error: User '{username}' not found.")

    elif choice == '4':
      data = input('Enter data to sign: ')
      signature = signature_manager.sign_data(data)
      print(f'Data signed successfully.\nSignature (Base64): {signature}')

    elif choice == '5':
      data = input('Enter data to verify: ')
      signature = input('Enter signature to verify: ')
      if signature_manager.verify_signature(data, signature):
        print('Signature verified successfully.')
      else:
        print('Signature verification failed.')

    elif choice == '6':
      print('Exiting...')
      break

    else:
      print('Invalid choice. Please try again.')


if __name__ == '__main__':
  main()
