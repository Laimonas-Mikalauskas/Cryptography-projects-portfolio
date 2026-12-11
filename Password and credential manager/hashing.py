import secrets
import string
from bcrypt import checkpw, gensalt, hashpw


def generate_password(length: int = 16) -> str:
    """
    Generates a cryptographically secure random password.
    """
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(length))


def hash_password(password: str) -> str:
    """
    Hashes a password using bcrypt.
    """
    hashed_bytes = hashpw(password.encode("utf-8"), gensalt())
    return hashed_bytes.decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """
    Verifies a password against a bcrypt hashed value.
    """
    try:
        return checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # Handles invalid or malformed hash strings gracefully
        return False


class User:
    def __init__(self, username: str, password: str):
        self.username = username
        self.hashed_password = hash_password(password)

    def verify_username(self, username: str) -> bool:
        return self.username == username

    def __repr__(self) -> str:
        return f"User(username='{self.username}')"


class Login:
    def __init__(self, user: User):
        self.user = user

    def login(self, username: str, password: str) -> bool:
        if self.user.verify_username(username):
            return verify_password(password, self.user.hashed_password)
        return False

    def __repr__(self) -> str:
        return f"Login(user={self.user})"


class Password:
    def __init__(self, password: str):
        self.hashed_password = hash_password(password)

    def verify(self, password: str) -> bool:
        return verify_password(password, self.hashed_password)

    def __repr__(self) -> str:
        return "Password(hashed='***')"


def main():
    login_manager = Login(user=User(username="user123", password="securepassword"))

    while True:
        print("\nWelcome to the Password Manager!")
        print("Please choose an option:")
        print("1. Generate a password")
        print("2. Hash a password")
        print("3. Verify a password")
        print("4. Test user login")
        print("5. Exit")

        choice = input("Please choose an option (1-5): ").strip()

        if choice == "1":
            print(f"Generated password: {generate_password()}")

        elif choice == "2":
            pw = input("Enter password to hash: ")
            print(f"Hashed: {hash_password(pw)}")

        elif choice == "3":
            pw = input("Enter plain password: ")
            hashed = input("Enter hashed password: ")
            is_valid = verify_password(pw, hashed)
            print(f"Match: {is_valid}")

        elif choice == "4":
            user_in = input("Username: ")
            pw_in = input("Password: ")
            if login_manager.login(user_in, pw_in):
                print("Login successful!")
            else:
                print("Invalid username or password.")

        elif choice == "5":
            print("Goodbye!")
            break

        else:
            print("Invalid option. Please enter a number between 1 and 5.")


if __name__ == "__main__":
    main()
