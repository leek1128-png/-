"""Class-based SHA-512 blockchain, proof-of-work, and replay validation.

AI assistance was used in drafting this integration; adapt and document it.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from itertools import count
from typing import Callable

from Crypto.PublicKey import RSA

from test2.entities import (
    BURN_ID,
    INITIAL_GRANT,
    ISSUER_ID,
    POW_DIFFICULTY,
    Block,
    LedgerIntegrityError,
    RepositoryDataError,
    Transaction,
    Wallet,
    WalletError,
)
from test2.services.chain_validator import ChainValidator
from test2.services.crypto_service import CryptoService
from test2.wallet.wallet_repository import WalletRepository


ProgressCallback = Callable[[str], None] | None


class Blockchain:
    """Validates wallet transactions and appends mined blocks to a repository."""

    def __init__(self, repository: WalletRepository, crypto: CryptoService):
        self.repository = repository
        self.crypto = crypto
        self.validator = ChainValidator(
            repository, crypto, self._hash, self.genesis_block
        )

    @staticmethod
    def _canonical(data: dict) -> bytes:
        return json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @classmethod
    def _hash(cls, block: Block) -> str:
        return hashlib.sha512(cls._canonical(block.hash_payload())).hexdigest()

    @classmethod
    def mine_block(
        cls,
        index: int,
        transactions: tuple[Transaction, ...],
        previous_hash: str,
        timestamp: str | None = None,
    ) -> Block:
        created_at = timestamp or str(time.time_ns())
        for nonce in count():
            candidate = Block(
                index=index,
                previous_hash=previous_hash,
                timestamp=created_at,
                transactions=transactions,
                nonce=nonce,
                hash="",
            )
            block_hash = cls._hash(candidate)
            if block_hash.startswith("0" * POW_DIFFICULTY):
                return replace(candidate, hash=block_hash)
        raise RuntimeError("Proof-of-work search exhausted.")

    @classmethod
    def genesis_block(cls) -> Block:
        return cls.mine_block(0, (), "0", timestamp="GENESIS")

    def _load_chain(self) -> list[Block]:
        try:
            chain = self.repository.load_blocks()
        except (RepositoryDataError, ValueError, TypeError) as exc:
            raise LedgerIntegrityError("SQLite 블록 데이터를 읽을 수 없습니다.") from exc
        return chain or [self.genesis_block()]

    def chain(self) -> list[Block]:
        chain = self._load_chain()
        self.replay(chain)
        return chain

    def state(self) -> tuple[dict[str, int], dict[str, int]]:
        return self.replay(self._load_chain())

    def transactions(self) -> list[tuple[int, Transaction]]:
        return [
            (block.index, transaction)
            for block in self.chain()
            for transaction in block.transactions
        ]

    def replay(
        self, chain: list[Block]
    ) -> tuple[dict[str, int], dict[str, int]]:
        return self.validator.replay(chain)

    def register_wallet(
        self,
        wallet: Wallet,
        issuer_private_key: RSA.RsaKey,
        progress: ProgressCallback = None,
    ) -> Transaction:
        return self._append(
            kind="register",
            sender=ISSUER_ID,
            recipient=wallet.wallet_id,
            amount=INITIAL_GRANT,
            private_key=issuer_private_key,
            public_key_pem=wallet.public_key_pem,
            progress=progress,
        )

    def top_up(
        self,
        wallet_id: str,
        amount: int,
        issuer_private_key: RSA.RsaKey,
    ) -> Transaction:
        return self._append(
            "deposit", ISSUER_ID, wallet_id, amount, issuer_private_key
        )

    def withdraw(
        self, wallet_id: str, amount: int, private_key: RSA.RsaKey
    ) -> Transaction:
        return self._append("withdraw", wallet_id, BURN_ID, amount, private_key)

    def transfer(
        self,
        sender: str,
        recipient: str,
        amount: int,
        private_key: RSA.RsaKey,
        memo_text: str = "",
        progress: ProgressCallback = None,
    ) -> Transaction:
        return self._append(
            "transfer",
            sender,
            recipient,
            amount,
            private_key,
            memo_text=memo_text,
            progress=progress,
        )

    def _append(
        self,
        kind: str,
        sender: str,
        recipient: str,
        amount: int,
        private_key: RSA.RsaKey,
        memo_text: str = "",
        public_key_pem: str | None = None,
        progress: ProgressCallback = None,
    ) -> Transaction:
        if type(amount) is not int or amount <= 0:
            raise WalletError("금액은 1 이상의 정수로 입력해 주세요.")

        with self.repository.transaction():
            chain = self._load_chain()
            balances, sequences = self.replay(chain)
            wallets = {
                wallet.wallet_id: wallet
                for wallet in self.repository.list_wallets(include_issuer=True)
            }
            sender_wallet = wallets.get(sender)
            recipient_wallet = wallets.get(recipient)
            if sender_wallet is None:
                raise WalletError("송신 지갑을 찾을 수 없습니다.")
            try:
                registered_sender_key = RSA.import_key(sender_wallet.public_key_pem)
            except (TypeError, ValueError) as exc:
                raise LedgerIntegrityError("송신 공개키가 손상되었습니다.") from exc
            if private_key.publickey().export_key() != registered_sender_key.export_key():
                raise WalletError("잠금 해제된 키가 송신 지갑과 일치하지 않습니다.")
            if sequences.get(sender) is None:
                raise WalletError("송신 지갑의 공개키가 아직 등록되지 않았습니다.")
            if kind in {"transfer", "withdraw"} and balances.get(sender, 0) < amount:
                raise WalletError("잔액이 부족합니다.")
            if kind == "transfer" and (
                sender_wallet.role != "user"
                or recipient_wallet is None
                or recipient not in {
                    transaction.recipient
                    for block in chain
                    for transaction in block.transactions
                    if transaction.kind == "register"
                }
                or sender == recipient
            ):
                raise WalletError("송금할 수신 지갑의 공개키 등록을 확인해 주세요.")
            if kind == "deposit" and (
                sender != ISSUER_ID
                or recipient not in balances
                or recipient_wallet is None
                or recipient_wallet.role != "user"
            ):
                raise WalletError("발행자는 등록된 사용자 지갑에만 충전할 수 있습니다.")
            if kind == "withdraw" and sender_wallet.role != "user":
                raise WalletError("사용자 지갑만 출금할 수 있습니다.")
            if kind == "register" and (
                sender != ISSUER_ID
                or recipient_wallet is None
                or recipient_wallet.role != "user"
                or recipient in {
                    transaction.recipient
                    for block in chain
                    for transaction in block.transactions
                    if transaction.kind == "register"
                }
            ):
                raise WalletError("지갑 공개키를 등록할 수 없습니다.")

            memo = None
            if kind == "transfer" and memo_text and memo_text.strip():
                if recipient_wallet is None:
                    raise WalletError("수신 지갑을 찾을 수 없습니다.")
                if progress:
                    progress("AES-GCM으로 메모 암호화")
                memo = self.crypto.encrypt_memo(
                    memo_text,
                    recipient,
                    RSA.import_key(recipient_wallet.public_key_pem),
                )
                if progress:
                    progress("RSA-OAEP/SHA-512로 수신자 키 잠금")

            transaction = Transaction(
                kind=kind,
                sender=sender,
                recipient=recipient,
                amount=amount,
                sequence=sequences[sender],
                created_at=str(time.time_ns()),
                signature="",
                memo=memo,
                public_key_pem=public_key_pem,
            )
            if progress:
                progress("RSA-PSS/SHA-512 전자서명")
            transaction = replace(
                transaction,
                signature=self.crypto.sign(
                    transaction.signing_payload(), private_key
                ),
            )
            if progress:
                progress("잔액·nonce·서명 검증 및 SHA-512 PoW 채굴")
            block = self.mine_block(
                len(chain), (transaction,), chain[-1].hash
            )
            self.replay(chain + [block])
            if not self.repository.load_blocks():
                self.repository.save_block(chain[0])
            self.repository.save_block(block)
            if progress:
                progress(f"블록 #{block.index} 채굴 완료")
            return transaction

    @staticmethod
    def tampered_copy(chain: list[Block], block_index: int) -> list[Block]:
        if block_index <= 0 or block_index >= len(chain):
            raise WalletError("변조 시연에는 제네시스 이후 블록을 선택하세요.")
        copied = list(chain)
        original = copied[block_index]
        if original.transactions:
            first = original.transactions[0]
            changed = replace(first, amount=first.amount + 1)
            transactions = (changed, *original.transactions[1:])
            copied[block_index] = replace(original, transactions=transactions)
        else:
            copied[block_index] = replace(original, timestamp=original.timestamp + "x")
        return copied

    def replayed_copy(self, chain: list[Block], transaction: Transaction) -> list[Block]:
        replay_block = self.mine_block(
            len(chain), (transaction,), chain[-1].hash
        )
        return [*chain, replay_block]

