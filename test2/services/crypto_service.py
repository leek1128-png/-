"""RSA-PSS, RSA-OAEP, AES-GCM, and PBE operations.

AI assistance was used in drafting crypto integration; record your modifications.
"""

from __future__ import annotations

import secrets
from typing import Any

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA512
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from test2.entities import EncryptedPrivateKey, InvalidPasswordError, WalletError


PBKDF2_ROUNDS = 200_000
AES_KEY_BYTES = 32


class CryptoService:
    """Owns cryptographic primitives; it has no UI or persistence code."""

    @staticmethod
    def generate_key_pair() -> RSA.RsaKey:
        return RSA.generate(2048)

    @staticmethod
    def encrypt_private_key(
        private_key: RSA.RsaKey, password: str
    ) -> EncryptedPrivateKey:
        if len(password) < 8:
            raise WalletError("비밀번호는 8자 이상으로 설정해 주세요.")
        salt = secrets.token_bytes(16)
        key = PBKDF2(
            password.encode("utf-8"),
            salt,
            dkLen=AES_KEY_BYTES,
            count=PBKDF2_ROUNDS,
            hmac_hash_module=SHA512,
        )
        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(
            private_key.export_key(format="DER")
        )
        return EncryptedPrivateKey(
            salt=salt.hex(),
            nonce=cipher.nonce.hex(),
            ciphertext=ciphertext.hex(),
            tag=tag.hex(),
        )

    @staticmethod
    def unlock_private_key(
        encrypted: EncryptedPrivateKey, password: str
    ) -> RSA.RsaKey:
        if not password:
            raise WalletError("비밀번호를 입력해 주세요.")
        key = PBKDF2(
            password.encode("utf-8"),
            bytes.fromhex(encrypted.salt),
            dkLen=AES_KEY_BYTES,
            count=PBKDF2_ROUNDS,
            hmac_hash_module=SHA512,
        )
        try:
            cipher = AES.new(
                key, AES.MODE_GCM, nonce=bytes.fromhex(encrypted.nonce)
            )
            private_der = cipher.decrypt_and_verify(
                bytes.fromhex(encrypted.ciphertext),
                bytes.fromhex(encrypted.tag),
            )
            return RSA.import_key(private_der)
        except (ValueError, KeyError, TypeError) as exc:
            raise InvalidPasswordError(
                "비밀번호가 틀렸거나 지갑 데이터가 손상되었습니다."
            ) from exc

    @staticmethod
    def sign(payload: dict[str, Any], private_key: RSA.RsaKey) -> str:
        digest = SHA512.new(CryptoService._canonical(payload))
        return pss.new(private_key).sign(digest).hex()

    @staticmethod
    def verify(
        payload: dict[str, Any], signature: str, public_key: RSA.RsaKey
    ) -> bool:
        try:
            digest = SHA512.new(CryptoService._canonical(payload))
            pss.new(public_key).verify(digest, bytes.fromhex(signature))
            return True
        except (ValueError, TypeError, KeyError):
            return False

    @staticmethod
    def _canonical(payload: dict[str, Any]) -> bytes:
        import json

        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @staticmethod
    def encrypt_memo(
        plaintext: str,
        recipient_id: str,
        recipient_public_key: RSA.RsaKey,
    ) -> dict[str, str]:
        aes_key = secrets.token_bytes(AES_KEY_BYTES)
        cipher = AES.new(aes_key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
        wrapped_key = PKCS1_OAEP.new(
            recipient_public_key, hashAlgo=SHA512
        ).encrypt(aes_key)
        return {
            "recipient_id": recipient_id,
            "nonce": cipher.nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
            "wrapped_key": wrapped_key.hex(),
        }

    @staticmethod
    def decrypt_memo(
        memo: dict[str, str],
        wallet_id: str,
        private_key: RSA.RsaKey,
    ) -> str:
        if memo.get("recipient_id") != wallet_id:
            raise WalletError("이 비밀 메모는 수신자 지갑만 열 수 있습니다.")
        try:
            aes_key = PKCS1_OAEP.new(
                private_key, hashAlgo=SHA512
            ).decrypt(bytes.fromhex(memo["wrapped_key"]))
            cipher = AES.new(
                aes_key, AES.MODE_GCM, nonce=bytes.fromhex(memo["nonce"])
            )
            plaintext = cipher.decrypt_and_verify(
                bytes.fromhex(memo["ciphertext"]), bytes.fromhex(memo["tag"])
            )
            return plaintext.decode("utf-8")
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise WalletError(
                "메모 복호화에 실패했습니다. 키 또는 암호문을 확인하세요."
            ) from exc

    @staticmethod
    def valid_memo(memo: Any, recipient_id: str) -> bool:
        if not isinstance(memo, dict) or set(memo) != {
            "recipient_id",
            "nonce",
            "ciphertext",
            "tag",
            "wrapped_key",
        }:
            return False
        if memo["recipient_id"] != recipient_id:
            return False
        try:
            return (
                len(bytes.fromhex(memo["nonce"])) == 16
                and len(bytes.fromhex(memo["tag"])) == 16
                and len(bytes.fromhex(memo["wrapped_key"])) > 0
                and isinstance(bytes.fromhex(memo["ciphertext"]), bytes)
            )
        except (ValueError, TypeError):
            return False

