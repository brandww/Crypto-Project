from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

# ---------------- AES FUNCTIONS ---------------- #

def aes_encrypt(message: bytes):
    key = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(message)
    return key, cipher.nonce, ciphertext, tag

def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes):
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

# ---------------- RSA FUNCTIONS ---------------- #

def generate_rsa_keys():
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()

def rsa_encrypt(public_key, message: bytes):
    key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(key)
    return cipher.encrypt(message)

def rsa_decrypt(private_key, ciphertext: bytes):
    key = RSA.import_key(private_key)
    cipher = PKCS1_OAEP.new(key)
    return cipher.decrypt(ciphertext)

# ---------------- HASHING FUNCTIONS ---------------- #

def sha256_hash(data: str):
    h = SHA256.new()
    h.update(data.encode())
    return h.hexdigest()

def salted_hash(password: str, salt: bytes):
    h = SHA256.new()
    h.update(salt + password.encode())
    return h.hexdigest()

# ---------------- MENU TOOL ---------------- #

def main():
    print("\n=== Crypto Project Tool ===")
    print("1. AES Encrypt")
    print("2. AES Decrypt")
    print("3. RSA Encrypt")
    print("4. RSA Decrypt")
    print("5. SHA-256 Hash")
    print("6. Salted Password Hash")
    print("7. Verify Password with Salt")
    print("0. Exit")

    choice = input("\nChoose an option: ")

    if choice == "1":
        message = input("Enter message to AES encrypt: ").encode()
        key, nonce, ciphertext, tag = aes_encrypt(message)
        print("\nAES Encryption Successful!")
        print("Key:", key)
        print("Nonce:", nonce)
        print("Ciphertext:", ciphertext)
        print("Tag:", tag)

    elif choice == "2":
        key = bytes.fromhex(input("Enter AES key (hex format): "))
        nonce = bytes.fromhex(input("Enter nonce (hex format): "))
        ciphertext = bytes.fromhex(input("Enter ciphertext (hex format): "))
        tag = bytes.fromhex(input("Enter tag (hex format): "))
        try:
            plaintext = aes_decrypt(key, nonce, ciphertext, tag)
            print("\nDecrypted Message:", plaintext.decode())
        except:
            print("Decryption failed!")

    elif choice == "3":
        private, public = generate_rsa_keys()
        message = input("Enter message to RSA encrypt: ").encode()
        ciphertext = rsa_encrypt(public, message)
        print("\nRSA Encryption Successful!")
        print("Public Key:\n", public.decode())
        print("Private Key:\n", private.decode())
        print("Ciphertext:", ciphertext)

    elif choice == "4":
        private_key = input("Paste RSA Private Key:\n").encode()
        ciphertext = bytes.fromhex(input("\nPaste ciphertext (hex): "))
        plaintext = rsa_decrypt(private_key, ciphertext)
        print("\nDecrypted Message:", plaintext.decode())

    elif choice == "5":
        data = input("Enter text to hash: ")
        print("\nSHA-256 Hash:", sha256_hash(data))

    elif choice == "6":
        password = input("Enter password: ")
        salt = get_random_bytes(16)
        hashed = salted_hash(password, salt)
        print("\nSalt:", salt.hex())
        print("Salted Hash:", hashed)

    elif choice == "7":
        password = input("Enter original password: ")
        salt = bytes.fromhex(input("Enter stored salt (hex): "))
        stored_hash = input("Enter stored hash: ")

        attempt = input("\nEnter password to verify: ")
        if salted_hash(attempt, salt) == stored_hash:
            print("Password Match!")
        else:
            print("Password Incorrect!")

    elif choice == "0":
        print("Exiting...")
        return

    else:
        print("Invalid choice!")

if __name__ == "__main__":
    while True:
        main()
