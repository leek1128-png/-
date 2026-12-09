"""Wallet creation, PBE unlock, public-key registry, and point funding UI."""

from __future__ import annotations

import streamlit as st

from test2.entities import ISSUER_ID, WalletError
from test2.views.session import active_wallet
from test2.wallet.wallet_controller import WalletController


def render_wallet_page(controller: WalletController) -> None:
    st.subheader("시스템 발행자")
    if not controller.issuer_exists():
        with st.form("create_issuer"):
            issuer_password = st.text_input(
                "발행자 마스터 비밀번호 (8자 이상)", type="password"
            )
            issuer_confirm = st.text_input("비밀번호 확인", type="password")
            submitted = st.form_submit_button("발행자 지갑 생성")
        if submitted:
            if issuer_password != issuer_confirm:
                st.error("비밀번호가 서로 다릅니다.")
            else:
                try:
                    controller.create_issuer(issuer_password)
                    st.success("발행자 지갑을 만들었습니다.")
                    st.rerun()
                except WalletError as exc:
                    st.error(str(exc))
    else:
        _render_issuer_unlock(controller)

    st.divider()
    st.subheader("사용자 지갑")
    issuer_key = st.session_state.get("issuer_key")
    if issuer_key is None:
        st.info("새 지갑 등록에는 발행자 잠금 해제가 필요합니다.")
    else:
        with st.form("create_user_wallet"):
            wallet_name = st.text_input("닉네임", max_chars=32)
            password = st.text_input("마스터 비밀번호 (8자 이상)", type="password")
            confirm = st.text_input("비밀번호 확인", type="password")
            submitted = st.form_submit_button("지갑 생성 + 100 코인 지급")
        if submitted:
            if password != confirm:
                st.error("비밀번호가 서로 다릅니다.")
            else:
                try:
                    wallet_id, private_key = controller.create_wallet(
                        wallet_name, password, issuer_key
                    )
                    st.session_state["active_wallet_id"] = wallet_id
                    st.session_state["active_wallet_key"] = private_key
                    st.success(
                        "공개키를 등록하고 발행자 서명으로 100 코인을 지급했습니다."
                    )
                    st.rerun()
                except WalletError as exc:
                    st.error(str(exc))

    wallets = controller.list_wallets()
    if wallets:
        wallet_by_id = {wallet["wallet_id"]: wallet for wallet in wallets}
        with st.form("unlock_user_wallet"):
            selected_id = st.selectbox(
                "잠금 해제할 지갑",
                list(wallet_by_id),
                format_func=lambda wallet_id: wallet_by_id[wallet_id]["name"],
            )
            password = st.text_input("지갑 비밀번호", type="password")
            submitted = st.form_submit_button("지갑 잠금 해제")
        if submitted:
            try:
                private_key = controller.unlock_wallet(selected_id, password)
                st.session_state["active_wallet_id"] = selected_id
                st.session_state["active_wallet_key"] = private_key
                st.success("지갑을 잠금 해제했습니다.")
                st.rerun()
            except WalletError as exc:
                st.error(str(exc))
    else:
        st.info("아직 등록된 사용자 지갑이 없습니다.")

    wallet_id, private_key = active_wallet()
    if wallet_id and private_key:
        st.success(f"현재 로그인: {controller.wallet_name(wallet_id)}")
        if st.button("현재 지갑 잠금"):
            st.session_state.pop("active_wallet_id", None)
            st.session_state.pop("active_wallet_key", None)
            st.rerun()

    _render_funding(controller, wallets)
    _render_public_registry(controller)


def _render_issuer_unlock(controller: WalletController) -> None:
    with st.form("unlock_issuer"):
        password = st.text_input("발행자 비밀번호", type="password")
        submitted = st.form_submit_button("발행자 잠금 해제")
    if submitted:
        try:
            st.session_state["issuer_key"] = controller.unlock_wallet(
                ISSUER_ID, password
            )
            st.success("발행자 지갑을 잠금 해제했습니다.")
        except WalletError as exc:
            st.error(str(exc))
    if st.session_state.get("issuer_key") is not None:
        st.caption("현재 세션에서 발행자 권한이 활성화되어 있습니다.")
        if st.button("발행자 잠금"):
            st.session_state.pop("issuer_key", None)
            st.rerun()


def _render_funding(
    controller: WalletController, wallets: list[dict[str, str]]
) -> None:
    st.divider()
    st.subheader("추가 충전 / 출금")
    wallet_id, private_key = active_wallet()
    issuer_key = st.session_state.get("issuer_key")
    left, right = st.columns(2)
    with left:
        if wallets and issuer_key is not None:
            by_id = {wallet["wallet_id"]: wallet for wallet in wallets}
            with st.form("additional_top_up"):
                target = st.selectbox(
                    "충전 대상",
                    list(by_id),
                    format_func=lambda key: by_id[key]["name"],
                )
                amount = st.number_input("충전량", min_value=1, step=1)
                submitted = st.form_submit_button("서명 충전")
            if submitted:
                try:
                    controller.top_up(target, int(amount), issuer_key)
                    st.success(f"{int(amount)} 코인을 충전했습니다.")
                    st.rerun()
                except WalletError as exc:
                    st.error(str(exc))
        else:
            st.caption("충전하려면 발행자 잠금을 해제하고 지갑을 등록하세요.")
    with right:
        if wallet_id and private_key:
            with st.form("withdraw_points"):
                amount = st.number_input("출금량 (소각)", min_value=1, step=1)
                submitted = st.form_submit_button("내 지갑에서 출금")
            if submitted:
                try:
                    controller.withdraw(wallet_id, int(amount), private_key)
                    st.success(f"{int(amount)} 코인을 출금(소각)했습니다.")
                    st.rerun()
                except WalletError as exc:
                    st.error(str(exc))
        else:
            st.caption("출금하려면 사용자 지갑을 잠금 해제하세요.")


def _render_public_registry(controller: WalletController) -> None:
    st.divider()
    st.subheader("블록체인 공개키 등록부")
    registry = controller.public_key_registry()
    if registry:
        st.dataframe(registry, width="stretch", hide_index=True)
    else:
        st.info("등록된 공개키가 없습니다.")

