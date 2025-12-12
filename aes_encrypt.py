from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

def encrypt_message(plaintext: bytes):
    key = get_random_bytes(16)  # AES-128
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return key, cipher.nonce, ciphertext, tag

def decrypt_message(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes):
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext

def main():
    plaintext = b"Hello, this is my first AES encryption project!"
    print("Original Message:", plaintext)

    key, nonce, ciphertext, tag = encrypt_message(plaintext)

    print("\n--- Encrypted Output ---")
    print("Key:", key)
    print("Nonce:", nonce)
    print("Ciphertext:", ciphertext)
    print("Tag:", tag)

    decrypted = decrypt_message(key, nonce, ciphertext, tag)
    print("\nDecrypted Message:", decrypted)

if __name__ == "__main__":
    main()
