"""Typed domain entities used by the wallet controller and services.

AI assistance was used to draft these models; adapt and document your changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


ISSUER_ID = "__issuer__"
BURN_ID = "__burn__"
INITIAL_GRANT = 100
POW_DIFFICULTY = 2


class WalletError(Exception):
    """Expected domain or validation error that can be shown in the UI."""


class InvalidPasswordError(WalletError):
    """A wallet password is incorrect or its encrypted key is damaged."""


class LedgerIntegrityError(WalletError):
    """A persisted block or transaction fails chain validation."""


class DuplicateWalletError(Exception):
    """A wallet ID or display name already exists in storage."""


class RepositoryDataError(Exception):
    """Persisted data cannot be decoded into domain entities."""


@dataclass(frozen=True)
class EncryptedPrivateKey:
    salt: str
    nonce: str
    ciphertext: str
    tag: str


@dataclass(frozen=True)
class Wallet:
    wallet_id: str
    name: str
    role: str
    public_key_pem: str
    encrypted_private_key: EncryptedPrivateKey | None
    created_at: str

    def public_record(self) -> dict[str, str]:
        return {
            "wallet_id": self.wallet_id,
            "name": self.name,
            "role": self.role,
            "public_key": self.public_key_pem,
        }


@dataclass(frozen=True)
class Transaction:
    kind: str
    sender: str
    recipient: str
    amount: int
    sequence: int
    created_at: str
    signature: str
    memo: dict[str, Any] | None = None
    public_key_pem: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "type": self.kind,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "sequence": self.sequence,
            "created_at": self.created_at,
            "memo": self.memo,
            "public_key": self.public_key_pem,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.signing_payload(), "signature": self.signature}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transaction:
        return cls(
            kind=data["type"],
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            sequence=data["sequence"],
            created_at=data["created_at"],
            signature=data["signature"],
            memo=data["memo"],
            public_key_pem=data["public_key"],
        )


@dataclass(frozen=True)
class Block:
    index: int
    previous_hash: str
    timestamp: str
    transactions: tuple[Transaction, ...]
    nonce: int
    hash: str

    def hash_payload(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "transactions": [transaction.to_dict() for transaction in self.transactions],
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.hash_payload(), "hash": self.hash}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Block:
        return cls(
            index=data["index"],
            previous_hash=data["previous_hash"],
            timestamp=data["timestamp"],
            transactions=tuple(
                Transaction.from_dict(item) for item in data["transactions"]
            ),
            nonce=data["nonce"],
            hash=data["hash"],
        )
