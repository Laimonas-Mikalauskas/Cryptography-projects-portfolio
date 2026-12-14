# Cryptography-projects-portfolio
This repository demonstrates practical implementations of authenticated symmetric, asymmetric, and hybrid encryption, as well as password and cryptographic hashing for secure application development.

Key topics covered:

- Symmetric key encryption
- Asymmetric key encryption
- Password hashing
- Cryptographic hashing
- SQLAlchemy ORM models and table relationships

1. Password and credential manager

1.1. Description: 

- Eliminated data breach risks for user identity and debit card by implementing
  Fernet 256-bit authenticated symmetric encryption
- Managed user login credentials by applying Passlib, bcrypt password hashing alongside SHA-256        cryptographic hashing
- Designed 9 table database schema by using ORM models and table relationships to execute scalable
  and secure CRUD operations  
- Implemented exception handling and control flow to support reliable data management within           SQLAlchemy ORM relational database  

1.2 Project structure:

- main.py - handles application security logic
- models.py - manages encrypted data by defining SQLAlchemy models and table relationships
- hashing.py - manages user login credentials and hashes passwords

2. Secure messaging application

2.1. Description: 

- Implemented end-to-end hybrid encryption for a real-time messaging app using AES-256 for fast        sender and receiver message encryption and RSA-2048 (or ECDH) for secure asymmetric key exchange.
- Managed user login credentials by using bcrypt password hashing alongside SHA-256 cryptographic hashing
- Developed 5 table relational SQLAlchemy ORM database to store and manage user records by
  executing full CRUD operations
- Supported reliable user data management through control flow and exception handling

2.2. Project structure:

- main.py - handles application logic, user login functionality
- models.py - stores and manages user data

3. Digital signature manager

3.1. Desription:

- Secured user signatures by utilizing 256-bit authenticated symmetric encryption and RSA asymmetric   encryption
- Managed user data by implementing 3 SQLAlchemy ORM table relationships
- Maintained application structure by applying core OOP fundamentals
 
3.2. Project structure:

- main.py - stores encrypted signatures
- login.py - manages user login information
- models - stores user data

4.Encrypted personal journal

4.1. Description:

- Enhanced private journal data security by using authenticated symmetric
  key encryption
- Managed private journal user data by implementing 3 SQLAlchemy ORM
  table models and relationships
- Developed scalable data encryption functionality by applying OOP
  principles to design reusable classes
 
4.2. Project structure:
- main.py - handles diary security logic
- models.py - stores encrypted diary notes information
- hashing.py - manages user login information

5. Key Takeaways & Technical Implementation

• Cryptographic Implementation: Built secure data protection workflows using     256-bit authenticated symmetric encryption and RSA asymmetric key pairs.
• Object-Oriented Architecture: Structured the application using core OOP principles to separate encryption logic, key management, and user interface handling.
• Defensive Programming: Implemented robust exception handling and input validation to safely manage invalid keys, corrupted payloads, and runtime errors.
• CLI Experience: Designed clean, formatted console outputs and control flow to make cryptographic operations intuitive to execute.


6. Tech stack:
- Python (OOP, data types, formatted console output, control flow, exception handling)
- cryptography.Fernet: authenticated symmetric key encryption
- RSA: asymmetric key encryption
- bcrypt: password hashing
- SHA-256: cryptographic hashing
- SQLAlchemy ORM: secure application data storage and management   
    
  
 
 

  
    

