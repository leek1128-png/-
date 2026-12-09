"""Replay balances/nonces and validate signatures, registry, hashes, and PoW."""

from __future__ import annotations

from typing import Any, Callable

from Crypto.PublicKey import RSA

from test2.entities import (
    BURN_ID,
    INITIAL_GRANT,
    ISSUER_ID,
    POW_DIFFICULTY,
    Block,
    LedgerIntegrityError,
    Transaction,
    Wallet,
)
from test2.services.crypto_service import CryptoService
from test2.wallet.wallet_repository import WalletRepository


class ChainValidator:
    def __init__(
        self,
        repository: WalletRepository,
        crypto: CryptoService,
        block_hasher: Callable[[Block], str],
        genesis_factory: Callable[[], Block],
    ):
        self.repository = repository
        self.crypto = crypto
        self.block_hasher = block_hasher
        self.genesis_factory = genesis_factory

    def replay(
        self, chain: list[Block]
    ) -> tuple[dict[str, int], dict[str, int]]:
        wallets = {
            wallet.wallet_id: wallet
            for wallet in self.repository.list_wallets(include_issuer=True)
        }
        issuer = wallets.get(ISSUER_ID)
        if issuer is None:
            if chain != [self.genesis_factory()]:
                raise LedgerIntegrityError("체인 거래를 검증할 시스템 발행자가 없습니다.")
            return {}, {}

        try:
            issuer_public_key = RSA.import_key(issuer.public_key_pem)
        except (TypeError, ValueError) as exc:
            raise LedgerIntegrityError("시스템 발행자 공개키가 올바르지 않습니다.") from exc

        balances: dict[str, int] = {}
        sequences = {ISSUER_ID: 1}
        registry: dict[str, RSA.RsaKey] = {}
        if not chain or chain[0] != self.genesis_factory():
            raise LedgerIntegrityError("제네시스 블록이 올바르지 않습니다.")

        for index, block in enumerate(chain):
            if type(block.index) is not int or block.index != index:
                raise LedgerIntegrityError("블록 인덱스 순서가 올바르지 않습니다.")
            if index > 0 and block.previous_hash != chain[index - 1].hash:
                raise LedgerIntegrityError(
                    f"블록 {index}의 이전 해시 연결이 끊겼습니다."
                )
            if block.hash != self.block_hasher(block):
                raise LedgerIntegrityError(
                    f"블록 {index}의 SHA-512 해시가 일치하지 않습니다."
                )
            if not block.hash.startswith("0" * POW_DIFFICULTY):
                raise LedgerIntegrityError(
                    f"블록 {index}의 proof-of-work가 유효하지 않습니다."
                )
            for transaction in block.transactions:
                self._validate_transaction(
                    transaction,
                    wallets,
                    issuer_public_key,
                    balances,
                    sequences,
                    registry,
                )
        return balances, sequences

    def _validate_transaction(
        self,
        transaction: Transaction,
        wallets: dict[str, Wallet],
        issuer_public_key: RSA.RsaKey,
        balances: dict[str, int],
        sequences: dict[str, int],
        registry: dict[str, RSA.RsaKey],
    ) -> None:
        if (
            not isinstance(transaction.sender, str)
            or not isinstance(transaction.recipient, str)
            or not isinstance(transaction.kind, str)
            or type(transaction.amount) is not int
            or type(transaction.sequence) is not int
            or not isinstance(transaction.signature, str)
        ):
            raise LedgerIntegrityError("거래 데이터 형식이 올바르지 않습니다.")
        if transaction.amount < 0:
            raise LedgerIntegrityError("거래 금액은 음수일 수 없습니다.")
        if transaction.sequence != sequences.get(transaction.sender, 1):
            raise LedgerIntegrityError(
                f"{transaction.sender} 지갑의 nonce/순번이 올바르지 않습니다."
            )
        if not isinstance(transaction.created_at, str):
            raise LedgerIntegrityError("거래 시각 데이터가 올바르지 않습니다.")

        signer_key = (
            issuer_public_key
            if transaction.sender == ISSUER_ID
            else registry.get(transaction.sender)
        )
        if signer_key is None or not self.crypto.verify(
            transaction.signing_payload(), transaction.signature, signer_key
        ):
            raise LedgerIntegrityError(
                "RSA-PSS/SHA-512 거래 서명이 유효하지 않습니다."
            )

        if transaction.kind == "register":
            wallet = wallets.get(transaction.recipient)
            if (
                transaction.sender != ISSUER_ID
                or wallet is None
                or wallet.role != "user"
                or transaction.recipient in registry
                or transaction.public_key_pem != wallet.public_key_pem
                or transaction.amount != INITIAL_GRANT
                or transaction.memo is not None
            ):
                raise LedgerIntegrityError(
                    "공개키 등록 또는 가입 포인트 발행이 잘못됐습니다."
                )
            try:
                registry[transaction.recipient] = RSA.import_key(
                    transaction.public_key_pem
                )
            except (TypeError, ValueError) as exc:
                raise LedgerIntegrityError("등록된 공개키가 올바르지 않습니다.") from exc
            balances[transaction.recipient] = INITIAL_GRANT
            sequences[transaction.recipient] = 1
            sequences[ISSUER_ID] += 1
            return

        if transaction.amount <= 0 or transaction.public_key_pem is not None:
            raise LedgerIntegrityError(
                "거래 금액 또는 공개키 필드가 올바르지 않습니다."
            )
        if transaction.kind == "deposit":
            if (
                transaction.sender != ISSUER_ID
                or transaction.recipient not in registry
                or transaction.memo is not None
            ):
                raise LedgerIntegrityError(
                    "충전은 등록된 지갑에만 발행자가 승인할 수 있습니다."
                )
            balances[transaction.recipient] += transaction.amount
            sequences[ISSUER_ID] += 1
            return

        if transaction.sender not in registry:
            raise LedgerIntegrityError(
                "송신자의 공개키가 블록체인에 등록되지 않았습니다."
            )
        if transaction.kind == "withdraw":
            if transaction.recipient != BURN_ID or transaction.memo is not None:
                raise LedgerIntegrityError("출금 거래 형식이 올바르지 않습니다.")
            if balances[transaction.sender] < transaction.amount:
                raise LedgerIntegrityError(
                    "잔액보다 큰 출금이 기록되어 있습니다."
                )
            balances[transaction.sender] -= transaction.amount
            sequences[transaction.sender] += 1
            return

        if transaction.kind != "transfer":
            raise LedgerIntegrityError("지원하지 않는 거래 유형입니다.")
        if (
            transaction.recipient not in registry
            or transaction.sender == transaction.recipient
        ):
            raise LedgerIntegrityError("등록되지 않았거나 잘못된 수신 지갑입니다.")
        if balances[transaction.sender] < transaction.amount:
            raise LedgerIntegrityError("잔액보다 큰 송금이 기록되어 있습니다.")
        if transaction.memo is not None and not self.crypto.valid_memo(
            transaction.memo, transaction.recipient
        ):
            raise LedgerIntegrityError("수신자용 암호화 메모가 올바르지 않습니다.")
        balances[transaction.sender] -= transaction.amount
        balances[transaction.recipient] += transaction.amount
        sequences[transaction.sender] += 1

