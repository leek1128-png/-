"""Atomic JSON persistence for PBE-encrypted wallet private-key records."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from test2.entities import EncryptedPrivateKey, WalletError


class WalletKeyStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else None
        self._lock = threading.RLock()
        self._memory: dict[str, dict[str, str]] = {}

    def save(self, wallet_id: str, encrypted_key: EncryptedPrivateKey) -> None:
        entry = {
            "salt": encrypted_key.salt,
            "nonce": encrypted_key.nonce,
            "ciphertext": encrypted_key.ciphertext,
            "tag": encrypted_key.tag,
        }
        with self._lock:
            data = self._read()
            data[wallet_id] = entry
            self._write(data)

    def get(self, wallet_id: str) -> EncryptedPrivateKey:
        with self._lock:
            entry = self._read().get(wallet_id)
        if entry is None:
            raise WalletError("wallets.json에 이 지갑의 암호화 키가 없습니다.")
        try:
            return EncryptedPrivateKey(
                salt=entry["salt"],
                nonce=entry["nonce"],
                ciphertext=entry["ciphertext"],
                tag=entry["tag"],
            )
        except (KeyError, TypeError) as exc:
            raise WalletError("wallets.json의 지갑 키 데이터가 손상되었습니다.") from exc

    def remove(self, wallet_id: str) -> None:
        with self._lock:
            data = self._read()
            if wallet_id in data:
                del data[wallet_id]
                self._write(data)

    def _read(self) -> dict[str, dict[str, str]]:
        if self.path is None:
            return dict(self._memory)
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise WalletError("wallets.json을 읽을 수 없습니다.") from exc
        if not isinstance(data, dict):
            raise WalletError("wallets.json의 최상위 형식이 올바르지 않습니다.")
        return data

    def _write(self, data: dict[str, dict[str, str]]) -> None:
        if self.path is None:
            self._memory = dict(data)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.path.with_suffix(self.path.suffix + ".tmp")
        encoded = json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False)
        try:
            temporary_path.write_text(encoded, encoding="utf-8")
            os.replace(temporary_path, self.path)
        except OSError as exc:
            raise WalletError("wallets.json을 안전하게 저장할 수 없습니다.") from exc
        finally:
            if temporary_path.exists():
                temporary_path.unlink()

