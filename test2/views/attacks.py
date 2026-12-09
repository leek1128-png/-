"""Local, non-persistent demonstrations of chain tampering and replay defense."""

import streamlit as st

from test2.entities import WalletError
from test2.wallet.wallet_controller import WalletController


def render_attack_page(controller: WalletController) -> None:
    st.warning(
        "공격 시연은 SQLite 원본을 변경하지 않고 메모리 복사본에만 적용됩니다."
    )
    chain = controller.chain()
    attack_blocks = {
        block.index: block for block in chain
        if block.index > 0 and block.transactions
    }

    st.subheader("시나리오 A · 블록 데이터 위변조")
    if not attack_blocks:
        st.info("먼저 지갑 등록 또는 송금 거래를 만들어 주세요.")
    else:
        selected_block = st.selectbox(
            "변조 대상 블록",
            list(attack_blocks),
            format_func=lambda index: f"Block #{index}",
            key="tamper_block",
        )
        if st.button("거래 금액 변조 후 전체 검증"):
            result = controller.test_tampering(selected_block)
            if result.startswith("위변조 탐지 성공"):
                st.error(result)
            else:
                st.success(result)

    st.divider()
    st.subheader("시나리오 B · 과거 서명 거래 재전송")
    replayable = {
        block.index: block for block in chain
        if block.index > 0
        and any(tx.kind in {"transfer", "withdraw"} for tx in block.transactions)
    }
    if not replayable:
        st.info("재전송 시연을 위해 먼저 송금 또는 출금 거래를 만들어 주세요.")
        return
    block_index = st.selectbox(
        "재전송할 거래 블록",
        list(replayable),
        format_func=lambda index: f"Block #{index}",
        key="replay_block",
    )
    transactions = replayable[block_index].transactions
    selected_tx_index = st.selectbox(
        "과거 거래",
        [
            index for index, tx in enumerate(transactions)
            if tx.kind in {"transfer", "withdraw"}
        ],
        format_func=lambda index: (
            f"{transactions[index].kind} · {transactions[index].amount} 코인 "
            f"· nonce {transactions[index].sequence}"
        ),
    )
    if st.button("동일 거래 재전송 시도"):
        try:
            result = controller.test_replay(block_index, selected_tx_index)
            if result.startswith("재전송 차단 성공"):
                st.error(result)
            else:
                st.success(result)
        except WalletError as exc:
            st.error(str(exc))

