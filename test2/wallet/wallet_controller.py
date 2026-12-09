"""Use-case controller joining Streamlit views to domain services.

AI assistance was used for initial use-case wiring; adapt and document your changes.
"""

from __future__ import annotations

import time
import secrets
from pathlib import Path
from typing import Any

from Crypto.PublicKey import RSA

from test2.entities import (
    ISSUER_ID,
    Block,
    DuplicateWalletError,
    LedgerIntegrityError,
    Wallet,
    WalletError,
)
from test2.services.blockchain_service import Blockchain
from test2.services.crypto_service import CryptoService
from test2.wallet.wallet_key_store import WalletKeyStore
from test2.wallet.wallet_repository import WalletRepository


class WalletController:
    def __init__(
        self,
        database_path: str | Path = ":memory:",
        repository: WalletRepository | None = None,
        key_store: WalletKeyStore | None = None,
    ):
        self.repository = repository or WalletRepository(database_path)
        if key_store is not None:
            self.key_store = key_store
        elif str(database_path) == ":memory:":
            self.key_store = WalletKeyStore()
        else:
            self.key_store = WalletKeyStore(
                Path(database_path).with_name("wallets.json")
            )
        self.crypto = CryptoService()
        self.blockchain = Blockchain(self.repository, self.crypto)

    def close(self) -> None:
        self.repository.close()

    def issuer_exists(self) -> bool:
        return self.repository.get_wallet(ISSUER_ID) is not None

    def create_issuer(self, password: str) -> None:
        if self.issuer_exists():
            raise WalletError("시스템 발행자 지갑이 이미 있습니다.")
        private_key = self.crypto.generate_key_pair()
        encrypted = self.crypto.encrypt_private_key(private_key, password)
        issuer = Wallet(
            wallet_id=ISSUER_ID,
            name="System issuer",
            role="issuer",
            public_key_pem=private_key.publickey().export_key().decode("ascii"),
            encrypted_private_key=encrypted,
            created_at=str(time.time_ns()),
        )
        key_saved = False
        try:
            with self.repository.transaction():
                self.repository.save_wallet(issuer)
                self.key_store.save(issuer.wallet_id, encrypted)
                key_saved = True
        except DuplicateWalletError as exc:
            if key_saved:
                self.key_store.remove(issuer.wallet_id)
            raise WalletError("시스템 발행자 지갑을 만들 수 없습니다.") from exc
        except Exception:
            if key_saved:
                self.key_store.remove(issuer.wallet_id)
            raise

    def create_wallet(
        self,
        name: str,
        password: str,
        issuer_private_key: RSA.RsaKey,
    ) -> tuple[str, RSA.RsaKey]:
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 32:
            raise WalletError("지갑 이름은 1~32자여야 합니다.")
        if len(password) < 8:
            raise WalletError("비밀번호는 8자 이상으로 설정해 주세요.")
        if clean_name.casefold() == "system issuer":
            raise WalletError("사용할 수 없는 지갑 이름입니다.")
        if self.repository.get_wallet(ISSUER_ID) is None:
            raise WalletError("먼저 시스템 발행자 지갑을 설정하세요.")

        private_key = self.crypto.generate_key_pair()
        encrypted = self.crypto.encrypt_private_key(private_key, password)
        wallet = Wallet(
            wallet_id=secrets.token_hex(12),
            name=clean_name,
            role="user",
            public_key_pem=private_key.publickey().export_key().decode("ascii"),
            encrypted_private_key=encrypted,
            created_at=str(time.time_ns()),
        )
        key_saved = False
        try:
            with self.repository.transaction():
                self.repository.save_wallet(wallet)
                self.blockchain.register_wallet(wallet, issuer_private_key)
                self.key_store.save(wallet.wallet_id, encrypted)
                key_saved = True
        except DuplicateWalletError as exc:
            if key_saved:
                self.key_store.remove(wallet.wallet_id)
            raise WalletError("이 지갑 이름은 이미 사용 중입니다.") from exc
        except Exception:
            if key_saved:
                self.key_store.remove(wallet.wallet_id)
            raise
        return wallet.wallet_id, private_key

    def unlock_wallet(self, wallet_id: str, password: str) -> RSA.RsaKey:
        wallet = self.repository.get_wallet(wallet_id)
        if wallet is None:
            raise WalletError("지갑을 찾을 수 없습니다.")
        return self.crypto.unlock_private_key(
            self.key_store.get(wallet_id), password
        )

    def list_wallets(self) -> list[dict[str, str]]:
        registered_ids = {
            transaction.recipient
            for _, transaction in self.blockchain.transactions()
            if transaction.kind == "register"
        }
        return [
            wallet.public_record()
            for wallet in self.repository.list_wallets(include_issuer=False)
            if wallet.wallet_id in registered_ids
        ]

    def public_key_registry(self) -> list[dict[str, str]]:
        return [
            {
                "wallet_id": transaction.recipient,
                "name": self.wallet_name(transaction.recipient),
                "public_key": transaction.public_key_pem or "",
                "block": str(block_index),
            }
            for block_index, transaction in self.blockchain.transactions()
            if transaction.kind == "register"
        ]

    def wallet_name(self, wallet_id: str) -> str:
        wallet = self.repository.get_wallet(wallet_id)
        if wallet is None:
            raise WalletError("지갑을 찾을 수 없습니다.")
        return wallet.name

    def state(self) -> tuple[dict[str, int], dict[str, int]]:
        return self.blockchain.state()

    def chain(self) -> list[Block]:
        return self.blockchain.chain()

    def transactions(self):
        return self.blockchain.transactions()

    def top_up(
        self, wallet_id: str, amount: int, issuer_private_key: RSA.RsaKey
    ):
        return self.blockchain.top_up(wallet_id, amount, issuer_private_key)

    def withdraw(
        self, wallet_id: str, amount: int, private_key: RSA.RsaKey
    ):
        return self.blockchain.withdraw(wallet_id, amount, private_key)

    def transfer(
        self,
        sender: str,
        recipient: str,
        amount: int,
        private_key: RSA.RsaKey,
        memo: str = "",
        progress: Any = None,
    ):
        return self.blockchain.transfer(
            sender, recipient, amount, private_key, memo, progress
        )

    def decrypt_memo(
        self, transaction, wallet_id: str, private_key: RSA.RsaKey
    ) -> str:
        if transaction.kind != "transfer" or transaction.memo is None:
            raise WalletError("이 거래에는 비밀 메모가 없습니다.")
        if transaction.recipient != wallet_id:
            raise WalletError("비밀 메모는 수신자 지갑만 열 수 있습니다.")
        return self.crypto.decrypt_memo(transaction.memo, wallet_id, private_key)

    def test_tampering(self, block_index: int) -> str:
        altered = self.blockchain.tampered_copy(
            self.blockchain.chain(), block_index
        )
        try:
            self.blockchain.replay(altered)
        except LedgerIntegrityError as exc:
            return f"위변조 탐지 성공: {exc}"
        return "위변조 탐지 실패: 변경된 체인이 검증을 통과했습니다."

    def test_replay(self, block_index: int, transaction_index: int) -> str:
        chain = self.blockchain.chain()
        if block_index <= 0 or block_index >= len(chain):
            raise WalletError("재전송할 거래 블록을 선택하세요.")
        block = chain[block_index]
        if transaction_index < 0 or transaction_index >= len(block.transactions):
            raise WalletError("재전송할 거래를 선택하세요.")
        replayed = self.blockchain.replayed_copy(
            chain, block.transactions[transaction_index]
        )
        try:
            self.blockchain.replay(replayed)
        except LedgerIntegrityError as exc:
            return f"재전송 차단 성공: {exc}"
        return "재전송 차단 실패: 중복 거래가 검증을 통과했습니다."

