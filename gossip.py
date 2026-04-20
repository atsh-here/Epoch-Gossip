import os
import json
import secrets
import hashlib
from typing import Optional, Dict, Any, List, Tuple, Set
from crypto_utils import (
    hkdf_derive, deterministic_aes_gcm_encrypt, deterministic_aes_gcm_decrypt,
    bin_function
)
from storage import StorageDB

DEFAULT_NUM_BINS = 16
MILESTONE_INTERVAL = 5   # For testing; production would use 50

class GossipChain:
    def __init__(self, seed: bytes, storage: StorageDB, device_index: int = 1):
        self.seed = seed
        self.storage = storage
        self.device_index = device_index
        self.user_id = hashlib.sha256(seed).digest()
        self.root_secret = hkdf_derive(seed, b"", b"root_secret", 32)
        self.user_key = hkdf_derive(seed, b"", b"user_key", 32)
        self.known_devices = [1, 2, 3]   # Example; should be synced externally

    # ---------- Shared Secret ----------
    def _derive_shared_secret(self, epoch_id: int, entry_nonce: bytes) -> bytes:
        info = f"shared_secret_{epoch_id}_{entry_nonce.hex()}".encode()
        return hkdf_derive(self.seed, b"", info, 32)

    def get_shared_secret(self, goss: Dict) -> bytes:
        return self._derive_shared_secret(goss["epoch_id"], bytes.fromhex(goss["entry_nonce"]))

    # ---------- Gossipdata Encryption ----------
    def encrypt_gossipdata(self, goss: Dict) -> bytes:
        plain = json.dumps(goss, sort_keys=True).encode()
        return deterministic_aes_gcm_encrypt(self.user_key, plain)

    def decrypt_gossipdata(self, ciphertext: bytes) -> Dict:
        plain = deterministic_aes_gcm_decrypt(self.user_key, ciphertext)
        return json.loads(plain.decode())

    # ---------- Link Key ----------
    def _derive_link_key(self, old_hash: bytes, device_idx: int) -> bytes:
        info = f"link_{old_hash.hex()}_{device_idx}".encode()
        return hkdf_derive(self.root_secret, b"", info, 32)

    # ---------- Write ----------
    def write_update(self, new_gossipdata: Dict, old_gossipdata: Optional[Dict] = None) -> Tuple[bytes, bytes, Dict]:
        if old_gossipdata is None:
            old_hash = bytes(32)
        else:
            old_enc = self.encrypt_gossipdata(old_gossipdata)
            old_hash = hashlib.sha256(old_enc).digest()

        new_gossipdata["device_index"] = self.device_index
        new_gossipdata["prev_hash"] = old_hash.hex()

        K = self._derive_link_key(old_hash, self.device_index)
        V = self.encrypt_gossipdata(new_gossipdata)

        pp_version = self.storage.get_current_pp_version()
        num_bins = self.storage.get_num_bins(pp_version)
        bin_id = bin_function(K, num_bins)
        self.storage.put_bin(K, V, bin_id, pp_version)

        return K, V, new_gossipdata

    # ---------- Graph Traversal Helpers ----------
    def _fetch_children(self, parent_hash: bytes) -> List[Tuple[int, Dict]]:
        children = []
        for dev in self.known_devices:
            K = self._derive_link_key(parent_hash, dev)
            V = self.storage.get_bin(K)
            if V is not None:
                child = self.decrypt_gossipdata(V)
                children.append((dev, child))
        return children

    def _collect_full_dag(self) -> Tuple[Dict[str, Dict], Set[str]]:
        """
        Traverse from genesis to collect all gossipdata nodes.
        Returns (nodes_by_hash, leaf_hashes).
        """
        genesis = bytes(32)
        nodes: Dict[str, Dict] = {}
        leaf_hashes: Set[str] = set()

        # BFS queue of hashes to explore
        queue: List[bytes] = [genesis]
        visited: Set[bytes] = set([genesis])

        while queue:
            current_hash = queue.pop(0)
            children = self._fetch_children(current_hash)
            if not children:
                # current_hash is a leaf (but genesis is not a real node, skip it)
                if current_hash != genesis:
                    leaf_hashes.add(current_hash.hex())
            else:
                for dev, child in children:
                    child_enc = self.encrypt_gossipdata(child)
                    child_hash = hashlib.sha256(child_enc).digest()
                    child_hash_hex = child_hash.hex()
                    if child_hash not in visited:
                        visited.add(child_hash)
                        nodes[child_hash_hex] = child
                        queue.append(child_hash)
        return nodes, leaf_hashes

    # ---------- Milestones (Full Snapshot) ----------
    def create_milestone(self, head_gossipdata: Optional[Dict] = None) -> int:
        """
        Create a full snapshot milestone of the entire current DAG.
        The 'head_gossipdata' is optional; if not provided, we compute the latest tip.
        """
        latest = self.storage.get_latest_milestone_id(self.user_id)
        milestone_id = latest + 1

        # Collect full DAG state
        nodes, leaf_hashes = self._collect_full_dag()

        # Determine the "main" head (the one with highest device_index and seq)
        if not nodes:
            # No updates yet
            head_goss = None
            head_hash = ""
        else:
            # Find best tip among leaves
            best_tip = None
            best_score = (-1, -1)
            for leaf_hex in leaf_hashes:
                leaf = nodes[leaf_hex]
                score = (leaf.get("device_index", 0), leaf.get("metadata", {}).get("seq", 0))
                if score > best_score:
                    best_score = score
                    best_tip = leaf
            head_goss = best_tip
            head_hash = hashlib.sha256(self.encrypt_gossipdata(head_goss)).hexdigest() if head_goss else ""

        snapshot = {
            "milestone_id": milestone_id,
            "nodes": nodes,                     # all gossipdata keyed by hash
            "leaf_hashes": list(leaf_hashes),   # current tips
            "head_gossipdata": head_goss,
            "head_hash": head_hash,
            "device_indices": self.known_devices,
            "pp_version": self.storage.get_current_pp_version(),
        }
        snapshot_plain = json.dumps(snapshot).encode()
        snapshot_enc = deterministic_aes_gcm_encrypt(self.user_key, snapshot_plain)
        pp_version = self.storage.get_current_pp_version()
        self.storage.put_milestone(self.user_id, milestone_id, snapshot_enc, pp_version)
        return milestone_id

    def _traverse_from_snapshot(self, snapshot: Dict) -> Dict[str, Dict]:
        """
        Given a snapshot with 'nodes' and 'leaf_hashes', traverse forward
        from the leaf hashes to collect any newer gossipdata not in the snapshot.
        Returns updated nodes dict.
        """
        nodes = snapshot["nodes"].copy()
        leaf_hashes = set(snapshot["leaf_hashes"])
        queue = [bytes.fromhex(h) for h in leaf_hashes]
        visited = set(nodes.keys())

        while queue:
            current_hash = queue.pop(0)
            children = self._fetch_children(current_hash)
            for dev, child in children:
                child_enc = self.encrypt_gossipdata(child)
                child_hash = hashlib.sha256(child_enc).digest()
                child_hex = child_hash.hex()
                if child_hex not in visited:
                    visited.add(child_hex)
                    nodes[child_hex] = child
                    queue.append(child_hash)
        return nodes

    def read_latest(self, fallback_milestone: bool = True) -> Optional[Dict]:
        """
        Read the latest state using the most recent milestone as starting point.
        """
        latest_milestone_id = self.storage.get_latest_milestone_id(self.user_id)
        if latest_milestone_id >= 0:
            snapshot_bytes = self.storage.get_milestone(self.user_id, latest_milestone_id)
            snapshot = json.loads(deterministic_aes_gcm_decrypt(self.user_key, snapshot_bytes).decode())
            # Traverse forward from snapshot's leaves
            nodes = self._traverse_from_snapshot(snapshot)
        else:
            if not fallback_milestone:
                return None
            # No milestone: collect full DAG from genesis
            nodes, _ = self._collect_full_dag()

        if not nodes:
            return None

        # Find best tip among all nodes (using leaf detection)
        # We can recompute leaves or just take max over all nodes based on score.
        best_tip = max(nodes.values(), key=lambda g: (
            g.get("device_index", 0),
            g.get("metadata", {}).get("seq", 0)
        ))
        return best_tip

    # ---------- Bin Scaling ----------
    def trigger_bin_scaling(self, new_num_bins: int):
        old_pp = self.storage.get_current_pp_version()
        new_pp = self.storage.create_new_pp_version(new_num_bins)
        self.storage.migrate_bins_to_new_pp(old_pp, new_pp, new_num_bins, bin_function)
        print(f"Bin scaling completed: pp_version {old_pp} -> {new_pp}, bins={new_num_bins}")

    def sync_device_list(self, device_indices: List[int]):
        self.known_devices = device_indices
