import sqlite3
import json
import pickle
from typing import Optional, List, Tuple, Dict, Any

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS bins (
    key BLOB PRIMARY KEY,
    value BLOB NOT NULL,
    bin_id INTEGER NOT NULL,
    pp_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS milestones (
    user_id BLOB NOT NULL,
    milestone_id INTEGER NOT NULL,
    snapshot BLOB NOT NULL,
    pp_version INTEGER NOT NULL,
    PRIMARY KEY (user_id, milestone_id)
);

CREATE TABLE IF NOT EXISTS epoch_state (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    current_epoch_id INTEGER NOT NULL,
    finalized_epochs BLOB,
    current_epoch_data BLOB
);

CREATE TABLE IF NOT EXISTS server_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pp_versions (
    version INTEGER PRIMARY KEY AUTOINCREMENT,
    num_bins INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

class StorageDB:
    def __init__(self, db_path: str = ":memory:"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.executescript(DB_SCHEMA)
        self.conn.commit()
        self._init_config()

    def _init_config(self):
        cur = self.conn.execute("SELECT COUNT(*) FROM pp_versions")
        if cur.fetchone()[0] == 0:
            self.conn.execute("INSERT INTO pp_versions (num_bins) VALUES (16)")
            self.conn.commit()
        cur = self.conn.execute("SELECT value FROM server_config WHERE key = 'current_pp_version'")
        if not cur.fetchone():
            self.conn.execute(
                "INSERT INTO server_config (key, value) VALUES ('current_pp_version', '1')"
            )
            self.conn.commit()

    def get_current_pp_version(self) -> int:
        row = self.conn.execute(
            "SELECT value FROM server_config WHERE key = 'current_pp_version'"
        ).fetchone()
        return int(row[0])

    def get_num_bins(self, pp_version: int) -> int:
        row = self.conn.execute(
            "SELECT num_bins FROM pp_versions WHERE version = ?", (pp_version,)
        ).fetchone()
        if not row:
            raise ValueError(f"PP version {pp_version} not found")
        return row[0]

    def create_new_pp_version(self, new_num_bins: int) -> int:
        cur = self.conn.execute(
            "INSERT INTO pp_versions (num_bins) VALUES (?)", (new_num_bins,)
        )
        new_version = cur.lastrowid
        self.conn.execute(
            "UPDATE server_config SET value = ? WHERE key = 'current_pp_version'",
            (str(new_version),)
        )
        self.conn.commit()
        return new_version

    def put_bin(self, key: bytes, value: bytes, bin_id: int, pp_version: int):
        self.conn.execute(
            "INSERT OR REPLACE INTO bins (key, value, bin_id, pp_version) VALUES (?, ?, ?, ?)",
            (key, value, bin_id, pp_version)
        )
        self.conn.commit()

    def get_bin(self, key: bytes, pp_version: Optional[int] = None) -> Optional[bytes]:
        if pp_version is None:
            pp_version = self.get_current_pp_version()
        row = self.conn.execute(
            "SELECT value FROM bins WHERE key = ? AND pp_version = ?",
            (key, pp_version)
        ).fetchone()
        return row[0] if row else None

    def get_bin_by_id(self, bin_id: int, pp_version: Optional[int] = None) -> List[Tuple[bytes, bytes]]:
        if pp_version is None:
            pp_version = self.get_current_pp_version()
        rows = self.conn.execute(
            "SELECT key, value FROM bins WHERE bin_id = ? AND pp_version = ?",
            (bin_id, pp_version)
        ).fetchall()
        return [(row[0], row[1]) for row in rows]

    def migrate_bins_to_new_pp(self, old_pp: int, new_pp: int, new_num_bins: int, bin_func):
        rows = self.conn.execute(
            "SELECT key, value FROM bins WHERE pp_version = ?", (old_pp,)
        ).fetchall()
        for key, value in rows:
            new_bin_id = bin_func(key, new_num_bins)
            self.put_bin(key, value, new_bin_id, new_pp)
        self.conn.commit()

    def put_milestone(self, user_id: bytes, milestone_id: int, snapshot: bytes, pp_version: int):
        self.conn.execute(
            "INSERT OR REPLACE INTO milestones (user_id, milestone_id, snapshot, pp_version) VALUES (?, ?, ?, ?)",
            (user_id, milestone_id, snapshot, pp_version)
        )
        self.conn.commit()

    def get_milestone(self, user_id: bytes, milestone_id: int) -> Optional[bytes]:
        row = self.conn.execute(
            "SELECT snapshot FROM milestones WHERE user_id = ? AND milestone_id = ?",
            (user_id, milestone_id)
        ).fetchone()
        return row[0] if row else None

    def get_latest_milestone_id(self, user_id: bytes) -> int:
        row = self.conn.execute(
            "SELECT MAX(milestone_id) FROM milestones WHERE user_id = ?",
            (user_id,)
        ).fetchone()
        return row[0] if row[0] is not None else -1

    def save_epoch_state(self, current_epoch, finalized_epochs: list):
        data = (
            current_epoch.id,
            pickle.dumps(finalized_epochs),
            pickle.dumps(current_epoch)
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO epoch_state (id, current_epoch_id, finalized_epochs, current_epoch_data) VALUES (0, ?, ?, ?)",
            data
        )
        self.conn.commit()

    def load_epoch_state(self):
        row = self.conn.execute(
            "SELECT current_epoch_id, finalized_epochs, current_epoch_data FROM epoch_state WHERE id = 0"
        ).fetchone()
        if not row:
            return None, None
        current_epoch = pickle.loads(row[2])
        finalized_epochs = pickle.loads(row[1])
        return current_epoch, finalized_epochs
