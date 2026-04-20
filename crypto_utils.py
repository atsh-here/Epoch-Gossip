import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

def hkdf_derive(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
        backend=default_backend()
    )
    return hkdf.derive(ikm)

def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, aad)
    return nonce + ct

def aes_gcm_decrypt(key: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    nonce = ciphertext[:12]
    ct = ciphertext[12:]
    aes = AESGCM(key)
    return aes.decrypt(nonce, ct, aad)

def deterministic_aes_gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Deterministic encryption using SHA-256 of plaintext as nonce."""
    nonce = hashlib.sha256(plaintext).digest()[:12]
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, plaintext, None)
    return nonce + ct

def deterministic_aes_gcm_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    nonce = ciphertext[:12]
    ct = ciphertext[12:]
    aes = AESGCM(key)
    return aes.decrypt(nonce, ct, None)

def bin_function(key: bytes, num_bins: int) -> int:
    h = hashlib.sha256(key).digest()
    return int.from_bytes(h, 'big') % num_bins
