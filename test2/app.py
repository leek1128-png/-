"""Streamlit entry point; use cases and page components live in separate modules.

AI assistance was used for initial UI wiring; document your own changes in the report.
"""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from test2.entities import LedgerIntegrityError, RepositoryDataError
from test2.views.attacks import render_attack_page
from test2.views.explorer import render_explorer_page
from test2.views.transfers import render_transfer_page
from test2.views.wallet import render_wallet_page
from test2.wallet.wallet_controller import WalletController


@st.cache_resource
def get_controller() -> WalletController:
    database_path = os.environ.get(
        "WALLET_DB_PATH", str(Path(__file__).with_name("wallet.sqlite3"))
    )
    return WalletController(database_path)


def main() -> None:
    st.set_page_config(
        page_title="MiniChain Wallet", page_icon="🔐", layout="wide"
    )
    st.title("암호화 메모 미니 블록체인 지갑")
    st.caption(
        "RSA-PSS/SHA-512 · AES-GCM + RSA-OAEP · PBKDF2 PBE · "
        "SHA-512 Proof of Work · SQLite ledger · PBE-encrypted wallets.json keys"
    )
    st.info("시연용 포인트 앱이며 충전과 출금은 실제 금융 거래가 아닙니다.")

    controller = get_controller()
    try:
        controller.state()
        controller.chain()
    except (LedgerIntegrityError, RepositoryDataError) as exc:
        st.error(f"블록체인 데이터 검증 실패: {exc}")
        st.stop()

    wallet_tab, transfer_tab, explorer_tab, attack_tab = st.tabs(
        [
            "👛 지갑 / 공개키 등록부",
            "💸 송금 / 비밀 메모",
            "⛓️ 탐색기 / 내 메모함",
            "🚨 공격 방어 시연",
        ]
    )
    with wallet_tab:
        render_wallet_page(controller)
    with transfer_tab:
        render_transfer_page(controller)
    with explorer_tab:
        render_explorer_page(controller)
    with attack_tab:
        render_attack_page(controller)


if __name__ == "__main__":
    main()
