"""Transfer form and recipient-only encrypted memo inbox."""

from __future__ import annotations

from typing import Any

import streamlit as st

from test2.entities import WalletError
from test2.views.session import active_wallet
from test2.wallet.wallet_controller import WalletController


def render_transfer_page(controller: WalletController) -> None:
    st.subheader("코인 송금과 비밀 메모")
    wallet_id, private_key = active_wallet()
    if not wallet_id or not private_key:
        st.info("송금하려면 먼저 지갑 탭에서 지갑을 잠금 해제하세요.")
        return

    recipients = [
        wallet for wallet in controller.list_wallets()
        if wallet["wallet_id"] != wallet_id
    ]
    if not recipients:
        st.info("송금하려면 다른 사용자 지갑을 먼저 등록하세요.")
    else:
        recipient_by_id = {wallet["wallet_id"]: wallet for wallet in recipients}
        with st.form("send_transfer"):
            recipient_id = st.selectbox(
                "수신자",
                list(recipient_by_id),
                format_func=lambda key: recipient_by_id[key]["name"],
            )
            amount = st.number_input("송금액", min_value=1, step=1)
            memo = st.text_area(
                "비밀 메모 (선택)",
                max_chars=1000,
                help="메모 AES 키는 수신자의 RSA 공개키로만 암호화됩니다.",
            )
            submitted = st.form_submit_button("전자서명 및 블록 채굴")
        if submitted:
            _submit_transfer(
                controller, wallet_id, private_key, recipient_id, int(amount), memo
            )

    st.divider()
    st.subheader("내게 온 비밀 메모")
    incoming = [
        (block_index, transaction)
        for block_index, transaction in controller.transactions()
        if transaction.kind == "transfer"
        and transaction.recipient == wallet_id
        and transaction.memo is not None
    ]
    if not incoming:
        st.info("현재 지갑에 도착한 비밀 메모가 없습니다.")
        return

    def label(item: tuple[int, Any]) -> str:
        block_index, transaction = item
        return (
            f"블록 #{block_index} · {controller.wallet_name(transaction.sender)} → "
            f"나 · {transaction.amount} 코인"
        )

    selected = st.selectbox("메모 거래", incoming, format_func=label)
    if st.button("수신 메모 복호화"):
        try:
            text = controller.decrypt_memo(
                selected[1], wallet_id, private_key
            )
            st.success(text)
        except WalletError as exc:
            st.error(str(exc))


def _submit_transfer(
    controller: WalletController,
    wallet_id: str,
    private_key: Any,
    recipient_id: str,
    amount: int,
    memo: str,
) -> None:
    with st.status("거래 보안 처리 시작", expanded=True) as status:
        try:
            controller.transfer(
                wallet_id,
                recipient_id,
                amount,
                private_key,
                memo,
                progress=lambda message: status.update(label=message),
            )
            status.update(label="거래가 서명되고 블록에 기록되었습니다.", state="complete")
        except WalletError as exc:
            status.update(label="거래가 거부되었습니다.", state="error")
            st.error(str(exc))

