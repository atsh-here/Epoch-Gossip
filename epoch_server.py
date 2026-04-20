import os
import struct
import secrets
import hashlib
import pickle
from typing import Dict, List, Optional, Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from crypto_utils import hkdf_derive, aes_gcm_encrypt, aes_gcm_decrypt
from storage import StorageDB

# ==========================================
# CONSTANTS
# ==========================================
MAX_USERS = 100
USER_PLAIN_SIZE = 490
AONT_OVERHEAD = 60
USER_PAYLOAD_SIZE = USER_PLAIN_SIZE + AONT_OVERHEAD
SERVER_OVERHEAD = 28
TOTAL_BLOB_SIZE = MAX_USERS * (USER_PAYLOAD_SIZE + SERVER_OVERHEAD)

# ==========================================
# AONT
# ==========================================
class AONT:
    @staticmethod
    def transform(plaintext: bytes) -> bytes:
        k0 = os.urandom(32)
        aes = AESGCM(k0)
        nonce = os.urandom(12)
        m_prime = nonce + aes.encrypt(nonce, plaintext, None)
        h = hashlib.sha256(m_prime).digest()
        t = bytes(a ^ b for a, b in zip(k0, h))
        return m_prime + t

    @staticmethod
    def invert(package: bytes) -> bytes:
        m_prime = package[:-32]
        t = package[-32:]
        h = hashlib.sha256(m_prime).digest()
        k0 = bytes(a ^ b for a, b in zip(t, h))
        aes = AESGCM(k0)
        nonce = m_prime[:12]
        ct = m_prime[12:]
        return aes.decrypt(nonce, ct, None)

# ==========================================
# USER CLIENT (simplified for epoch operations)
# ==========================================
class User:
    def __init__(self, user_key: bytes):
        self.user_key = user_key

    def prepare_upload(self, plaintext: bytes) -> bytes:
        aont_data = AONT.transform(plaintext)
        nonce = hashlib.sha256(self.user_key + b"user_nonce").digest()[:16]
        cipher = Cipher(algorithms.AES(self.user_key), modes.CTR(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        return encryptor.update(aont_data) + encryptor.finalize()

    def recover(self, server_ciphertext: bytes, server_nonce: bytes, server_key: bytes) -> bytes:
        full_gcm = server_nonce + server_ciphertext
        user_ciphertext = aes_gcm_decrypt(server_key, full_gcm, None)
        nonce = hashlib.sha256(self.user_key + b"user_nonce").digest()[:16]
        cipher = Cipher(algorithms.AES(self.user_key), modes.CTR(nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        aont_data = decryptor.update(user_ciphertext) + decryptor.finalize()
        return AONT.invert(aont_data)

# ==========================================
# EPOCH DATA STRUCTURE
# ==========================================
class Epoch:
    def __init__(self, epoch_id: int, prev_hash: bytes):
        self.id = epoch_id
        self.prev_hash = prev_hash
        self.users: List[Dict[str, bytes]] = []
        self.control_plane: Dict[bytes, bytes] = {}
        self.data_blob = bytearray(TOTAL_BLOB_SIZE)
        self.hash: Optional[bytes] = None
        self.rebuild_counter = 0

    def is_full(self) -> bool:
        return len(self.users) >= MAX_USERS

    def finalize(self) -> bytes:
        self.hash = hashlib.sha256(self.data_blob).digest()
        return self.hash

# ==========================================
# SERVER
# ==========================================
class Server:
    def __init__(self, storage: Optional[StorageDB] = None):
        self.storage = storage
        if storage:
            loaded_epoch, finalized = storage.load_epoch_state()
            if loaded_epoch is not None:
                self.current_epoch = loaded_epoch
                self.finalized_epochs = finalized
            else:
                genesis_hash = bytes(32)
                self.current_epoch = Epoch(0, genesis_hash)
                self.finalized_epochs: List[Epoch] = []
                self._initialize_blob_with_random(self.current_epoch.data_blob)
        else:
            genesis_hash = bytes(32)
            self.current_epoch = Epoch(0, genesis_hash)
            self.finalized_epochs = []
            self._initialize_blob_with_random(self.current_epoch.data_blob)

    def _initialize_blob_with_random(self, blob: bytearray):
        for i in range(len(blob)):
            blob[i] = secrets.randbits(8)

    def _derive_instruction_position(self, shared_secret: bytes, epoch_id: int,
                                     rebuild_counter: int, byte_idx: int) -> int:
        seed = hashlib.sha256(
            shared_secret +
            epoch_id.to_bytes(8, 'big') +
            rebuild_counter.to_bytes(4, 'big') +
            byte_idx.to_bytes(2, 'big')
        ).digest()
        return int.from_bytes(seed, 'big') % TOTAL_BLOB_SIZE

    def _find_free_byte_linear(self, occupied: List[bool], start: int) -> int:
        pos = start
        while occupied[pos]:
            pos = (pos + 1) % TOTAL_BLOB_SIZE
            if pos == start:
                raise RuntimeError("No free bytes left")
        return pos

    def _derive_server_key(self, shared_secret: bytes, epoch_id: int,
                           rebuild_counter: int, purpose: str) -> bytes:
        info = f"{purpose}_epoch_{epoch_id}_update_{rebuild_counter}".encode()
        return hkdf_derive(shared_secret, b"", info, 32)

    def _derive_ephemeral_tag(self, shared_secret: bytes, epoch_id: int,
                              rebuild_counter: int) -> bytes:
        info = f"TAG_epoch_{epoch_id}_update_{rebuild_counter}".encode()
        return hkdf_derive(shared_secret, b"", info, 32)

    def _encrypt_deviation_log(self, shared_secret: bytes, epoch_id: int,
                               rebuild_counter: int, shifts_bytes: bytes) -> bytes:
        key = self._derive_server_key(shared_secret, epoch_id, rebuild_counter, "DEVIATION_LOG")
        return aes_gcm_encrypt(key, shifts_bytes)

    def _decrypt_deviation_log(self, shared_secret: bytes, epoch_id: int,
                               rebuild_counter: int, encrypted_entry: bytes) -> bytes:
        key = self._derive_server_key(shared_secret, epoch_id, rebuild_counter, "DEVIATION_LOG")
        return aes_gcm_decrypt(key, encrypted_entry)

    def _rebuild_current_epoch(self):
        epoch = self.current_epoch
        rebuild_counter = epoch.rebuild_counter
        self._initialize_blob_with_random(epoch.data_blob)
        occupied = [False] * TOTAL_BLOB_SIZE
        new_control_plane = {}
        for user_entry in epoch.users:
            shared_secret = user_entry['shared_secret']
            user_ciphertext = user_entry['user_ciphertext']
            data_key = self._derive_server_key(shared_secret, epoch.id, rebuild_counter, "DATA")
            encrypted_payload = aes_gcm_encrypt(data_key, user_ciphertext, None)
            payload_len = len(encrypted_payload)
            shifts = [0] * payload_len
            for byte_idx, byte_val in enumerate(encrypted_payload):
                target = self._derive_instruction_position(shared_secret, epoch.id, rebuild_counter, byte_idx)
                actual = self._find_free_byte_linear(occupied, target)
                epoch.data_blob[actual] = byte_val
                occupied[actual] = True
                shifts[byte_idx] = (actual - target) % TOTAL_BLOB_SIZE
            shifts_bytes = b''.join(struct.pack('<H', s) for s in shifts)
            encrypted_log = self._encrypt_deviation_log(shared_secret, epoch.id, rebuild_counter, shifts_bytes)
            tag = self._derive_ephemeral_tag(shared_secret, epoch.id, rebuild_counter)
            new_control_plane[tag] = encrypted_log
        epoch.control_plane = new_control_plane

    def add_user(self, shared_secret: bytes, user_ciphertext: bytes):
        if self.current_epoch.is_full():
            self._finalize_current_epoch()
        self.current_epoch.users.append({
            'shared_secret': shared_secret,
            'user_ciphertext': user_ciphertext
        })
        self.current_epoch.rebuild_counter += 1
        self._rebuild_current_epoch()
        if self.storage:
            self.storage.save_epoch_state(self.current_epoch, self.finalized_epochs)

    def _finalize_current_epoch(self):
        finalized_hash = self.current_epoch.finalize()
        self.finalized_epochs.append(self.current_epoch)
        self.current_epoch = Epoch(self.current_epoch.id + 1, finalized_hash)
        self._initialize_blob_with_random(self.current_epoch.data_blob)
        if self.storage:
            self.storage.save_epoch_state(self.current_epoch, self.finalized_epochs)

    def retrieve_user(self, shared_secret: bytes, user: User) -> bytes:
        epochs_to_search = [self.current_epoch] + list(reversed(self.finalized_epochs))
        for epoch in epochs_to_search:
            rebuild_counter = epoch.rebuild_counter
            tag = self._derive_ephemeral_tag(shared_secret, epoch.id, rebuild_counter)
            if tag not in epoch.control_plane:
                continue
            encrypted_log = epoch.control_plane[tag]
            shifts_bytes = self._decrypt_deviation_log(shared_secret, epoch.id, rebuild_counter, encrypted_log)
            shifts = [struct.unpack('<H', shifts_bytes[i:i+2])[0] for i in range(0, len(shifts_bytes), 2)]
            payload_len = len(shifts)
            encrypted_payload = bytearray(payload_len)
            for byte_idx, shift in enumerate(shifts):
                target = self._derive_instruction_position(shared_secret, epoch.id, rebuild_counter, byte_idx)
                actual = (target + shift) % TOTAL_BLOB_SIZE
                encrypted_payload[byte_idx] = epoch.data_blob[actual]
            server_key = self._derive_server_key(shared_secret, epoch.id, rebuild_counter, "DATA")
            return user.recover(bytes(encrypted_payload[12:]), encrypted_payload[:12], server_key)
        raise ValueError("User not found in any epoch")
