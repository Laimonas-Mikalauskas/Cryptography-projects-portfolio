import datetime
import os
import time
from cryptography.fernet import Fernet
from passlib.hash import pbkdf2_sha256
from sqlalchemy import Column, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


class EncryptionManager:
    def __init__(self, key_file="secret.key"):
        self.key_file = key_file
        self.key = self._load_or_generate_key()
        self.fernet = Fernet(self.key)

    def _load_or_generate_key(self) -> bytes:
        if os.path.exists(self.key_file):
            with open(self.key_file, "rb") as f:
                return f.read()
        key = Fernet.generate_key()
        with open(self.key_file, "wb") as f:
            f.write(key)
        return key

    def encrypt(self, data: str) -> str:
        return self.fernet.encrypt(data.encode()).decode()

    def decrypt(self, encrypted_data: str) -> str:
        return self.fernet.decrypt(encrypted_data.encode()).decode()


class User(Base):
    __tablename__ = "Users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password = Column(String, nullable=False)
    account_creation_date = Column(Integer, nullable=False)

    def __init__(self, username: str, password: str):
        self.username = username
        self.password = pbkdf2_sha256.hash(password)
        self.account_creation_date = int(time.time())

    def verify_password(self, input_password: str) -> bool:
        return pbkdf2_sha256.verify(input_password, self.password)


class DiaryEntry(Base):
    __tablename__ = "DiaryEntries"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("Users.id"), nullable=False)
    entry = Column(String, nullable=False)

    def __init__(self, user_id: int, entry: str):
        self.user_id = user_id
        self.entry = entry


class DailyNotes(Base):
    __tablename__ = "DailyNotes"
    id = Column(Integer, primary_key=True)
    title = Column(String)
    entry = Column(String)
    date = Column(Integer)


class DatabaseManager:
    def __init__(self, db_url="sqlite:///diary.db"):
        self.engine = create_engine(db_url)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def add_user(self, username: str, password: str) -> bool:
        session = self.Session()
        try:
            if session.query(User).filter_by(username=username).first():
                return False
            user = User(username, password)
            session.add(user)
            session.commit()
            return True
        finally:
            session.close()

    def get_user(self, username: str):
        session = self.Session()
        try:
            return session.query(User).filter_by(username=username).first()
        finally:
            session.close()

    def add_diary_entry(self, user_id: int, encrypted_entry: str):
        session = self.Session()
        try:
            diary_entry = DiaryEntry(user_id, encrypted_entry)
            session.add(diary_entry)
            session.commit()
        finally:
            session.close()

    def get_diary_entries(self, user_id: int):
        session = self.Session()
        try:
            return session.query(DiaryEntry).filter_by(user_id=user_id).all()
        finally:
            session.close()


def main():
    db_manager = DatabaseManager()
    encryption_manager = EncryptionManager()

    while True:
        print("\nWelcome to the Secret Diary!")
        print("Please choose an option:")
        print("1. Diary entry")
        print("2. Content of diary")
        print("3. Select a content")
        print("4. Modify a content")
        print("5. Update a content")
        print("6. Exit")
        choice = input("Enter your choice: ").strip()

        if choice == "1":
            username = input("Enter a username: ").strip()
            password = input("Enter a password: ").strip()
            if db_manager.add_user(username, password):
                print("User created successfully!")
            else:
                print("Username already exists.")

        elif choice == "2":
            username = input("Enter your username: ").strip()
            user = db_manager.get_user(username)
            if user:
                created_dt = datetime.datetime.fromtimestamp(user.account_creation_date)
                print(f"Account created on: {created_dt.strftime('%Y-%m-%d %H:%M:%S')}")
            else:
                print("User not found.")

        elif choice == "3":
            username = input("Enter your username: ").strip()
            password = input("Enter your password: ").strip()
            user = db_manager.get_user(username)

            if user and user.verify_password(password):
                print("Login successful!")
                action = input("Type 'w' to write an entry or 'r' to read entries: ").strip().lower()

                if action == "w":
                    entry = input("Enter your diary entry: ")
                    encrypted_entry = encryption_manager.encrypt(entry)
                    db_manager.add_diary_entry(user.id, encrypted_entry)
                    print("Diary entry saved successfully!")
                elif action == "r":
                    entries = db_manager.get_diary_entries(user.id)
                    if not entries:
                        print("No entries found.")
                    for idx, item in enumerate(entries, start=1):
                        print(f"{idx}. {encryption_manager.decrypt(item.entry)}")
            else:
                print("Invalid username or password.")

        elif choice == "4":
            print("Exiting the application.")
            break
        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
