"""Balance chart, block explorer, and recipient's encrypted transaction view."""

from __future__ import annotations

import streamlit as st

from test2.entities import BURN_ID, ISSUER_ID, POW_DIFFICULTY
from test2.wallet.wallet_controller import WalletController


def render_explorer_page(controller: WalletController) -> None:
    balances, _ = controller.state()
    chain = controller.chain()
    wallets = controller.list_wallets()
    names = {wallet["wallet_id"]: wallet["name"] for wallet in wallets}

    st.subheader("사용자별 실시간 잔액")
    balance_rows = [
        {"지갑": names.get(wallet_id, wallet_id), "잔액": balance}
        for wallet_id, balance in balances.items()
    ]
    if balance_rows:
        st.bar_chart(balance_rows, x="지갑", y="잔액")
        st.dataframe(balance_rows, width="stretch", hide_index=True)
    else:
        st.info("표시할 지갑 잔액이 없습니다.")

    st.divider()
    st.subheader("검증된 블록체인")
    st.success(
        f"체인 유효 · {len(chain)}개 블록 · SHA-512 · "
        f"PoW 난이도 {POW_DIFFICULTY}개 선행 0"
    )
    transaction_labels = {
        "register": "공개키 등록 + 100 코인",
        "deposit": "충전",
        "withdraw": "출금/소각",
        "transfer": "송금",
    }
    rows = []
    for block in chain:
        for transaction in block.transactions:
            rows.append(
                {
                    "블록": block.index,
                    "유형": transaction_labels.get(
                        transaction.kind, transaction.kind
                    ),
                    "송신자": (
                        "시스템 발행자"
                        if transaction.sender == ISSUER_ID
                        else names.get(transaction.sender, transaction.sender)
                    ),
                    "수신자": (
                        "소각"
                        if transaction.recipient == BURN_ID
                        else names.get(transaction.recipient, transaction.recipient)
                    ),
                    "코인": transaction.amount,
                    "Nonce": transaction.sequence,
                    "메모": (
                        "수신자 전용 암호문"
                        if transaction.memo is not None
                        else "없음"
                    ),
                    "서명": transaction.signature[:24] + "...",
                }
            )
    if rows:
        st.dataframe(rows, width="stretch", hide_index=True)
    else:
        st.info("아직 거래가 없습니다.")

    for block in chain:
        with st.expander(
            f"Block #{block.index} · nonce={block.nonce} · hash={block.hash[:24]}..."
        ):
            st.write("Previous hash:", block.previous_hash)
            st.write("Current SHA-512 hash:", block.hash)
            st.write("PoW nonce:", block.nonce)
            st.json(block.to_dict())

