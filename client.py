import secrets
from typing import Optional, Tuple, Dict
from epoch_server import User, AONT, USER_PLAIN_SIZE
from gossip import GossipChain
from storage import StorageDB
from crypto_utils import hkdf_derive
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

class Client:
    def __init__(self, seed: bytes, storage: StorageDB, device_index: int):
        self.seed = seed
        self.user_key = hkdf_derive(seed, b"", b"user_key", 32)
        self.user = User(self.user_key)
        self.gossip = GossipChain(seed, storage, device_index)
        self.device_index = device_index

    def prepare_data(self, plaintext: bytes) -> bytes:
        return self.user.prepare_upload(plaintext)

    def write_data(self, plaintext: bytes, metadata: dict, epoch_id: int) -> Tuple[Dict, bytes, bytes]:
        user_ciphertext = self.prepare_data(plaintext)
        entry_nonce = secrets.token_bytes(16)
        goss_data = {
            "version": 1,
            "epoch_id": epoch_id,
            "entry_nonce": entry_nonce.hex(),
            "metadata": metadata,
        }
        current_head = self.gossip.read_latest(fallback_milestone=True)
        K, V, new_goss = self.gossip.write_update(goss_data, current_head)
        shared_secret = self.gossip.get_shared_secret(new_goss)
        return new_goss, shared_secret, user_ciphertext

    def read_latest_data(self, server) -> Optional[bytes]:
        latest_goss = self.gossip.read_latest()
        if not latest_goss:
            return None
        shared_secret = self.gossip.get_shared_secret(latest_goss)
        return server.retrieve_user(shared_secret, self.user)

    def create_milestone(self):
        head = self.gossip.read_latest()
        if head:
            return self.gossip.create_milestone(head)
        return None
