from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

def simple_hash(data: bytes) -> str:
    h = SHA256.new()
    h.update(data)
    return h.hexdigest()

def hash_password_with_salt(password: str, salt: bytes) -> str:
    h = SHA256.new()
    h.update(salt + password.encode())
    return h.hexdigest()

def main():
    # Simple SHA-256 hashing
    data = b"This is my hashing test message"
    digest = simple_hash(data)
    print("Data:", data)
    print("SHA-256 Hash:", digest)

    # Password hashing with salt
    password = "MySecurePassword123"
    salt = get_random_bytes(16)

    stored_hash = hash_password_with_salt(password, salt)

    print("\nPassword:", password)
    print("Salt:", salt)
    print("Stored Hash:", stored_hash)

    # Password verification
    attempt = input("\nEnter password to verify: ")

    if hash_password_with_salt(attempt, salt) == stored_hash:
        print("Password Verification: SUCCESS")
    else:
        print("Password Verification: FAILED")

if __name__ == "__main__":
    main()
