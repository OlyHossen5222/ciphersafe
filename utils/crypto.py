"""
CipherSafe — Cryptography Utilities
===================================
AES-256-GCM encryption and PBKDF2 key derivation.
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    return kdf.derive(master_password.encode())

def encrypt(data: str, key: bytes) -> str:
    """Encrypt string data using AES-256-GCM. Returns base64 string containing nonce + ciphertext."""
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, data.encode(), None)
    return base64.b64encode(nonce + ciphertext).decode('utf-8')

def decrypt(token: str, key: bytes) -> str:
    """Decrypt base64 token using AES-256-GCM. Returns original string."""
    try:
        raw_data = base64.b64decode(token)
        nonce = raw_data[:12]
        ciphertext = raw_data[12:]
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode('utf-8')
    except InvalidTag:
        raise ValueError("Decryption failed. Incorrect master password or corrupted data.")
    except Exception as e:
        raise ValueError(f"Decryption error: {e}")
