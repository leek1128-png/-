import json
import tempfile
import unittest
from pathlib import Path

from test2.entities import LedgerIntegrityError, WalletError
from test2.wallet.wallet_controller import WalletController


class WalletControllerTests(unittest.TestCase):
    def setUp(self):
        self.controller = WalletController()
        self.controller.create_issuer("issuer-passphrase")
        self.issuer_key = self.controller.unlock_wallet(
            "__issuer__", "issuer-passphrase"
        )
        self.alice_id, self.alice_key = self.controller.create_wallet(
            "Alice", "alice-passphrase", self.issuer_key
        )
        self.bob_id, self.bob_key = self.controller.create_wallet(
            "Bob", "bob-passphrase", self.issuer_key
        )

    def tearDown(self):
        self.controller.close()

    def test_pbe_unlock_and_wrong_password(self):
        with self.assertRaises(WalletError):
            self.controller.unlock_wallet(self.alice_id, "wrong-password")
        key = self.controller.unlock_wallet(self.alice_id, "alice-passphrase")
        self.assertEqual(
            key.publickey().export_key(),
            self.alice_key.publickey().export_key(),
        )

    def test_public_keys_are_registered_and_new_wallet_receives_100(self):
        registry = self.controller.public_key_registry()
        self.assertEqual([item["name"] for item in registry], ["Alice", "Bob"])
        balances, _ = self.controller.state()
        self.assertEqual(balances[self.alice_id], 100)
        self.assertEqual(balances[self.bob_id], 100)

    def test_memo_is_decryptable_only_by_recipient(self):
        steps = []
        self.controller.transfer(
            self.alice_id,
            self.bob_id,
            30,
            self.alice_key,
            "lunch",
            progress=steps.append,
        )
        self.assertIn("AES-GCM으로 메모 암호화", steps)
        self.assertIn("RSA-PSS/SHA-512 전자서명", steps)
        self.assertTrue(any("PoW 채굴" in step for step in steps))
        transaction = self.controller.transactions()[-1][1]
        self.assertEqual(
            self.controller.decrypt_memo(transaction, self.bob_id, self.bob_key),
            "lunch",
        )
        with self.assertRaises(WalletError):
            self.controller.decrypt_memo(
                transaction, self.alice_id, self.alice_key
            )
        balances, _ = self.controller.state()
        self.assertEqual(balances[self.alice_id], 70)
        self.assertEqual(balances[self.bob_id], 130)

    def test_issuer_top_up_and_owner_withdrawal(self):
        self.controller.top_up(self.alice_id, 20, self.issuer_key)
        self.controller.withdraw(self.alice_id, 25, self.alice_key)
        balances, _ = self.controller.state()
        self.assertEqual(balances[self.alice_id], 95)
        with self.assertRaises(WalletError):
            self.controller.top_up(self.alice_id, 5, self.alice_key)
        with self.assertRaises(WalletError):
            self.controller.withdraw(self.alice_id, 96, self.alice_key)

    def test_blocks_are_sha512_pow_mined(self):
        for block in self.controller.chain():
            self.assertEqual(len(block.hash), 128)
            self.assertTrue(block.hash.startswith("00"))

    def test_tampering_and_replay_are_rejected(self):
        tamper_message = self.controller.test_tampering(1)
        self.assertTrue(tamper_message.startswith("위변조 탐지 성공"))

        self.controller.transfer(
            self.alice_id, self.bob_id, 10, self.alice_key
        )
        replay_message = self.controller.test_replay(3, 0)
        self.assertTrue(replay_message.startswith("재전송 차단 성공"))
        with self.assertRaises(LedgerIntegrityError):
            altered = self.controller.blockchain.tampered_copy(
                self.controller.chain(), 1
            )
            self.controller.blockchain.replay(altered)

    def test_wallet_and_chain_persist_in_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wallet.sqlite3"
            first = WalletController(path)
            first.create_issuer("issuer-passphrase")
            issuer_key = first.unlock_wallet("__issuer__", "issuer-passphrase")
            wallet_id, _ = first.create_wallet(
                "Persisted", "wallet-passphrase", issuer_key
            )
            first.close()
            key_file = path.with_name("wallets.json")
            stored_keys = key_file.read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE KEY", stored_keys)
            self.assertIn(wallet_id, json.loads(stored_keys))

            reopened = WalletController(path)
            try:
                balances, _ = reopened.state()
                self.assertEqual(balances[wallet_id], 100)
                self.assertEqual(reopened.wallet_name(wallet_id), "Persisted")
                reopened.unlock_wallet(wallet_id, "wallet-passphrase")
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
