"""AES-128/192/256 encryption, decryption, and Base64 key management utilities."""

import base64
import binascii
import os
from enum import Enum
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_BLOCK_SIZE = 16  # AES block size is always 16 bytes (128 bits)
DEFAULT_KEY_SIZE_BITS = 128
VALID_KEY_BYTES = (16, 24, 32)  # Allowed AES key lengths: 128, 192, 256 bits


class EncryptionMode(str, Enum):
    """Supported AES block cipher modes and their IV requirements."""

    ECB = "ECB"
    CBC = "CBC"
    CTR = "CTR"

    # Returns True if the selected mode requires a 16-byte IV/nonce
    @property
    def iv_required(self) -> bool:
        return self != EncryptionMode.ECB


# Generates a cryptographically random AES key of 128, 192, or 256 bits
def generate_key(key_size: int = DEFAULT_KEY_SIZE_BITS) -> bytes:
    if key_size not in (128, 192, 256):
        raise ValueError("Invalid AES key size. Must be 128, 192, or 256 bits.")
    return os.urandom(key_size // 8)  # OS CSPRNG generates unpredictable key bytes


# Encodes raw AES key bytes into a printable Base64 string
def encode_key(key: bytes) -> str:
    if not key:
        raise ValueError("AES key cannot be empty.")
    return base64.b64encode(key).decode("ascii")  # Binary key -> ASCII text


# Decodes and validates a Base64-encoded AES key (16, 24, or 32 bytes)
def decode_key(encoded_key: str) -> bytes:
    if not encoded_key or not encoded_key.strip():
        raise ValueError("Encoded key cannot be null or empty.")
    try:
        key_bytes = base64.b64decode(encoded_key.strip(), validate=True)  # Reject invalid Base64 chars
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64 AES key.") from exc

    if len(key_bytes) not in VALID_KEY_BYTES:  # Ensure 128, 192, or 256-bit key
        raise ValueError(
            f"Invalid AES key length: {len(key_bytes)} bytes. Must be 16, 24, or 32 bytes."
        )
    return key_bytes


# Saves the Base64-encoded AES key to a text file
def save_key_to_file(key: bytes, file_path: str | Path) -> None:
    Path(file_path).write_text(encode_key(key), encoding="utf-8")


# Reads and validates a Base64-encoded AES key from a file
def load_key_from_file(file_path: str | Path) -> bytes:
    encoded = Path(file_path).read_text(encoding="utf-8")
    return decode_key(encoded)


# Generates a random 16-byte Initialization Vector (IV)
def generate_iv() -> bytes:
    return os.urandom(AES_BLOCK_SIZE)  # Unique random IV per encryption


# Validates key/IV and builds the AES Cipher object for the chosen mode
def _build_cipher(key: bytes, mode: EncryptionMode, iv: bytes | None) -> Cipher:
    if len(key) not in VALID_KEY_BYTES:  # Enforce valid AES key size
        raise ValueError("Invalid AES key length.")
    if mode.iv_required:  # CBC and CTR require a 16-byte IV/nonce
        if iv is None or len(iv) != AES_BLOCK_SIZE:
            raise ValueError(f"Valid 16-byte IV is required for {mode.value}.")
        cipher_mode = modes.CBC(iv) if mode == EncryptionMode.CBC else modes.CTR(iv)
    else:  # ECB encrypts each block independently without an IV
        cipher_mode = modes.ECB()
    return Cipher(algorithms.AES(key), cipher_mode)


# Encrypts raw bytes using AES in ECB, CBC, or CTR mode
def encrypt_bytes(
    plaintext: bytes, key: bytes, mode: EncryptionMode, iv: bytes | None = None
) -> bytes:
    if plaintext is None:
        raise ValueError("Plaintext data cannot be None.")

    data = plaintext
    if mode != EncryptionMode.CTR:  # ECB and CBC require PKCS#7 padding to 16-byte blocks
        padder = padding.PKCS7(AES_BLOCK_SIZE * 8).padder()
        data = padder.update(plaintext) + padder.finalize()

    encryptor = _build_cipher(key, mode, iv).encryptor()  # Configure AES encryptor
    return encryptor.update(data) + encryptor.finalize()  # Produce full ciphertext


# Decrypts ciphertext bytes using AES in ECB, CBC, or CTR mode
def decrypt_bytes(
    ciphertext: bytes, key: bytes, mode: EncryptionMode, iv: bytes | None = None
) -> bytes:
    if ciphertext is None:
        raise ValueError("Ciphertext data cannot be None.")

    decryptor = _build_cipher(key, mode, iv).decryptor()  # Configure AES decryptor
    data = decryptor.update(ciphertext) + decryptor.finalize()  # Recover raw decrypted bytes

    if mode != EncryptionMode.CTR:  # Strip PKCS#7 padding after decryption (fails on wrong key)
        unpadder = padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
        data = unpadder.update(data) + unpadder.finalize()

    return data
