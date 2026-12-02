from bcrypt import kdf
from cryptography.fernet import Fernet
from passlib.hash import pbkdf2_sha256

key = Fernet.generate_key()
hashed_key = pbkdf2_sha256.hash(key.decode())

with open("key.key", "wb") as key_file:
    key_file.write(key)

class Diary:
    def __init__(self, password):
        self.password = password
        self.fernet = Fernet(key)

    def encrypt_entry(self, entry):
        encrypted_entry = self.fernet.encrypt(entry.encode())
        return encrypted_entry

    def decrypt_entry(self, encrypted_entry):
        decrypted_entry = self.fernet.decrypt(encrypted_entry).decode()
        return decrypted_entry

    def save_entry(self, entry):
        encrypted_entry = self.encrypt_entry(entry)
        with open("diary.txt", "ab") as diary_file:
            diary_file.write(encrypted_entry + b"\n")

    def read_entries(self):
        with open("diary.txt", "rb") as diary_file:
            entries = diary_file.readlines()
            decrypted_entries = [self.decrypt_entry(entry.strip()) for entry in entries]
            return decrypted_entries

class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password

    def save_user(self):
        with open("users.txt", "a") as user_file:
            user_file.write(f"{self.username},{self.password}\n")    

    def verify_user(self, input_username, input_password):
        with open("users.txt", "r") as user_file:
            users = user_file.readlines()
            for user in users:
                stored_username, stored_password = user.strip().split(",")
                if stored_username == input_username and pbkdf2_sha256.verify(input_password, stored_password):
                    return True
        return False

    def save_password(self, new_password):
        hashed_password = pbkdf2_sha256.hash(new_password)
        with open("users.txt", "r") as user_file:
            users = user_file.readlines()
        with open("users.txt", "w") as user_file:
            for user in users:
                stored_username, stored_password = user.strip().split(",")
                if stored_username == self.username:
                    user_file.write(f"{self.username},{hashed_password}\n")
                else:
                    user_file.write(user)

    def verify_password(self, input_password):
        return pbkdf2_sha256.verify(input_password, self.password)   

def derive_key(password, salt, iterations=100000):
    return kdf(
        password.encode(),
        salt,
        desired_key_bytes=32,
        rounds=iterations
    )            

  