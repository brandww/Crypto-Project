from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

def generate_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def encrypt_message(public_key, message: bytes):
    rsa_key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(rsa_key)
    ciphertext = cipher.encrypt(message)
    return ciphertext

def decrypt_message(private_key, ciphertext: bytes):
    rsa_key = RSA.import_key(private_key)
    cipher = PKCS1_OAEP.new(rsa_key)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext

def main():
    private_key, public_key = generate_keys()

    print("\n--- Public Key ---")
    print(public_key.decode())

    print("\n--- Private Key ---")
    print(private_key.decode())

    message = b"My first RSA encrypted message!"
    print("\nOriginal Message:", message)

    ciphertext = encrypt_message(public_key, message)
    print("\nCiphertext:", ciphertext)

    decrypted = decrypt_message(private_key, ciphertext)
    print("\nDecrypted Message:", decrypted)

if __name__ == "__main__":
    main()
