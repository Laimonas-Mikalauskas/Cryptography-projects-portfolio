from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,  Ed25519PublicKey)
from passlib.hash import pbkdf2_sha256

from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Create an SQLite database and a session
engine = create_engine('sqlite:///messaging_app.db')
Session = sessionmaker(bind=engine)

# Create a base class for declarative class definitions
Base = declarative_base()

class User(Base):
    """A class to represent a user in the messaging app."""
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)

    def __init__(self, username, password):
        self.username = username
        self.password_hash = self.hash_password(password)

    
    def hash_password(password):
        """Hashes a password using PBKDF2 with SHA-256."""
        return pbkdf2_sha256.hash(password)

    def verify_password(self, password):
        """Verifies a password against the stored hash."""
        return pbkdf2_sha256.verify(password, self.password_hash)

class Message(Base):
    """A class to represent a message in the messaging app."""
    __tablename__ = 'messages'
    id = Column(Integer, primary_key=True)
    sender = Column(String, nullable=False)
    recipient = Column(String, nullable=False)
    content = Column(String, nullable=False)

    def __init__(self, sender, recipient, content):
        self.sender = sender
        self.recipient = recipient
        self.content = content

class Encryption(Base):
    """A class to represent encryption keys in the messaging app."""
    __tablename__ = 'encryption_keys'
    id = Column(Integer, primary_key=True)
    fernet_key = Column(String, nullable=False)
    created_at = Column(String, nullable=False)
    data = Column(String, nullable=False)
    data_type = Column(String, nullable=False)
    sensitive_data = Column(String, nullable=False)

    def __init__(self, key):
        self.key = key    

class Hashing(Base):
    """A class to represent hashed messages in the messaging app."""
    __tablename__ = 'hashed_messages'
    id = Column(Integer, primary_key=True)
    password_hash = Column(String, nullable=False)
    message_hash = Column(String, nullable=False)
    created_at = Column(String, nullable=False)

    def __init__(self, password_hash, message_hash, created_at):
        self.password_hash = password_hash
        self.message_hash = message_hash
        self.created_at = created_at

    
class Database(Base):
    """A class to represent the database in the messaging app."""
    __tablename__ = 'database'
    id = Column(Integer, primary_key=True) 
    user_id = Column(Integer, nullable=False)
    message_id = Column(Integer, nullable=False)
    message_content = Column(String, nullable=False)
    message_type = Column(String, nullable=False)                   

Base.metadata.create_all(engine)

class UserManager:
    """A class to manage users in the messaging app."""
    def __init__(self):
        self.session = Session()

    def add_user(self, username, password):
        """Adds a new user to the database."""
        user = User(username, password)
        self.session.add(user)
        self.session.commit()

    def authenticate_user(self, username, password):
        """Authenticates a user by verifying their username and password."""
        user = self.session.query(User).filter_by(username=username).first()
        if user and user.verify_password(password):
            return True
        return False

class MessageManager:
    """A class to manage messages in the messaging app."""
    def __init__(self):
        self.session = Session()
        self.encryption_manager = EncryptionManager()

    def add_message(self, sender, recipient, content):
        """Adds a new message to the database."""
        encrypted_content = self.encryption_manager.encrypt_message(content)
        message = Message(sender, recipient, encrypted_content)
        self.session.add(message)
        self.session.commit()

    def get_messages_for_recipient(self, recipient):
        """Retrieves and decrypts messages for the specified recipient."""
        messages = self.session.query(Message).filter_by(recipient=recipient).all()
        decrypted_messages = []
        for message in messages:
            decrypted_content = self.encryption_manager.decrypt_message(message.content)
            decrypted_messages.append((message.sender, decrypted_content))
        return decrypted_messages

class EncryptionManager:
    """A class to handle encryption and decryption of messages."""
    def __init__(self):
        self.key = Fernet.generate_key()
        self.cipher = Fernet(self.key)

    def encrypt_message(self, message):
        """Encrypts a message using Fernet symmetric encryption."""
        return self.cipher.encrypt(message.encode()).decode()

    def decrypt_message(self, encrypted_message):
        """Decrypts an encrypted message using Fernet symmetric encryption."""
        return self.cipher.decrypt(encrypted_message.encode()).decode()

class HashingManager:
    """A class to handle hashing of messages and usernames."""
    @staticmethod
    def hash_message(message):
        """Hashes a message using SHA-256."""
        return pbkdf2_sha256.hash(message)

    @staticmethod
    def verify_hash(message, hashed_message):
        """Verifies a message against a hashed message."""
        return pbkdf2_sha256.verify(message, hashed_message)

class DatabaseManager:
    """A class to manage database operations."""
    def __init__(self):
        self.session = Session()
        self.encryption_manager = EncryptionManager()

    def add_user(self, username, password):
        """Adds a new user to the database."""
        user = User(username, password)
        self.session.add(user)
        self.session.commit()

    def authenticate_user(self, username, password):
        """Authenticates a user by verifying their username and password."""
        user = self.session.query(User).filter_by(username=username).first()
        if user and user.verify_password(password):
            return True
        return False

    def add_message(self, sender, recipient, content):
        """Adds a new message to the database."""
        encrypted_content = self.encryption_manager.encrypt_message(content)
        message = Message(sender, recipient, encrypted_content)
        self.session.add(message)
        self.session.commit()

    def get_messages_for_recipient(self, recipient):
        """Retrieves and decrypts messages for the specified recipient."""
        messages = self.session.query(Message).filter_by(recipient=recipient).all()
        decrypted_messages = []
        for message in messages:
            decrypted_content = self.encryption_manager.decrypt_message(message.content)
            decrypted_messages.append((message.sender, decrypted_content))
        return decrypted_messages

while True:
    print("Welcome to the User Data Management System")
    print("1. Add User")
    print("2. Authenticate User")
    print("3. Add Message")
    print("4. Encrypt Messages for Recipient")
    print("5. Send Messages for Recipient")
    print("6. Exit")
    choice = input("Enter your choice: ")

    if choice == '1':
        username = input("Enter a username: ")
        password = input("Enter a password: ")
        db_manager = DatabaseManager()
        db_manager.add_user(username, password)
        print("User registered successfully!")

    elif choice == '2':
        username = input("Enter your username: ")
        password = input("Enter your password: ")
        db_manager = DatabaseManager()
        if db_manager.authenticate_user(username, password):
            print("Login successful!")
            while True:
                print("1. Send Message")
                print("2. View Messages")
                print("3. Logout")
                sub_choice = input("Enter your choice: ")

                if sub_choice == '1':
                    recipient = input("Enter the recipient's username: ")
                    content = input("Enter your message: ")
                    db_manager.add_message(username, recipient, content)
                    print("Message sent successfully!")

                elif sub_choice == '2':
                    messages = db_manager.get_messages_for_recipient(username)
                    if messages:
                        for sender, content in messages:
                            print(f"From {sender}: {content}")
                    else:
                        print("No messages found.")

                elif sub_choice == '3':
                    print("Logged out successfully.")
                    break

                else:
                    print("Invalid choice. Please try again.")

        else:
            print("Invalid username or password.")

    elif choice == '4':
        recipient = input("Enter the recipient's username: ")
        content = input("Enter your message: ")
        db_manager.add_message(username, recipient, content)
        print("Message sent successfully!")

    else:
        print("Invalid choice. Please try again.")    




