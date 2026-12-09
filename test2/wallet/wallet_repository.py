"""SQLite repository: persistence only, with atomic write transactions.

AI assistance was used for the initial repository structure; adapt and document it.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from typing import Iterator

from test2.entities import (
    Block,
    DuplicateWalletError,
    RepositoryDataError,
    Wallet,
)


class WalletRepository:
    def __init__(self, database_path: str | Path = ":memory:"):
        self._lock = threading.RLock()
        self._savepoint_ids = count(1)
        self._connection = sqlite3.connect(
            str(database_path), timeout=10, check_same_thread=False
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA busy_timeout = 10000")
        if str(database_path) != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._create_schema()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            nested = self._connection.in_transaction
            savepoint = f"wallet_nested_{next(self._savepoint_ids)}"
            if nested:
                self._connection.execute(f"SAVEPOINT {savepoint}")
            else:
                self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                if nested:
                    self._connection.execute(f"ROLLBACK TO {savepoint}")
                    self._connection.execute(f"RELEASE {savepoint}")
                else:
                    self._connection.rollback()
                raise
            else:
                if nested:
                    self._connection.execute(f"RELEASE {savepoint}")
                else:
                    self._connection.commit()

    def _create_schema(self) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS wallets (
                    wallet_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    role TEXT NOT NULL CHECK (role IN ('user', 'issuer')),
                    public_key TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS blocks (
                    block_index INTEGER PRIMARY KEY,
                    block_json TEXT NOT NULL
                )
                """
            )

    def save_wallet(self, wallet: Wallet) -> None:
        with self._lock:
            try:
                self._connection.execute(
                    """
                    INSERT INTO wallets
                    (wallet_id, name, role, public_key, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        wallet.wallet_id,
                        wallet.name,
                        wallet.role,
                        wallet.public_key_pem,
                        wallet.created_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateWalletError from exc

    def get_wallet(self, wallet_id: str) -> Wallet | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM wallets WHERE wallet_id = ?", (wallet_id,)
            ).fetchone()
        return self._wallet_from_row(row) if row is not None else None

    def list_wallets(self, include_issuer: bool = True) -> list[Wallet]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM wallets ORDER BY name COLLATE NOCASE"
            ).fetchall()
        wallets = [self._wallet_from_row(row) for row in rows]
        if include_issuer:
            return wallets
        return [wallet for wallet in wallets if wallet.role == "user"]

    @staticmethod
    def _wallet_from_row(row: sqlite3.Row) -> Wallet:
        return Wallet(
            wallet_id=row["wallet_id"],
            name=row["name"],
            role=row["role"],
            public_key_pem=row["public_key"],
            encrypted_private_key=None,
            created_at=row["created_at"],
        )

    def load_blocks(self) -> list[Block]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT block_json FROM blocks ORDER BY block_index"
            ).fetchall()
        try:
            return [Block.from_dict(json.loads(row["block_json"])) for row in rows]
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise RepositoryDataError("저장된 블록을 읽을 수 없습니다.") from exc

    def save_block(self, block: Block) -> None:
        encoded = json.dumps(
            block.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        with self._lock:
            self._connection.execute(
                "INSERT INTO blocks (block_index, block_json) VALUES (?, ?)",
                (block.index, encoded),
            )

