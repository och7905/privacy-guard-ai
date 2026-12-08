"""
sns_preview.py - 실제 SNS 피드 화면 흐름 시연 컴포넌트 모듈

역할:
    원본 이미지와 보정된 이미지를 실제 SNS 피드 카드(프로필 헤더, 위치 태그,
    피드 이미지, 좋아요/댓글 바, 본문 캡션·해시태그, 노출 위험 단서 요약) 안에
    나란히 배치하여 업로드 전후 프라이버시 보호 효과를 시연합니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import customtkinter as ctk
from PIL import Image

from src.detector import DetectionResult
from src.sanitizer import SanitizeResult


@dataclass
class SNSFeedPost:
    """SNS 피드 카드 렌더링에 필요한 메타데이터."""

    username: str
    handle: str
    before_location: str
    after_location: str
    caption: str
    hashtags: list[str] = field(default_factory=list)
    risk_summary: str = ""
    safety_badge: str = ""


def build_sns_post_data(
    detection_result: DetectionResult | None,
    sanitize_result: SanitizeResult | None,
) -> SNSFeedPost:
    """탐지 결과와 보정 결과를 바탕으로 시나리오 맞춤형 SNS 게시물 데이터를 구성합니다."""
    if detection_result is None:
        return SNSFeedPost(
            username="오창현",
            handle="@privacy_guard_demo",
            before_location="⚠️ 위치 단서 점검 대기",
            after_location="🛡️ 위치 정보 보호됨",
            caption="사진을 선택하고 '위험 요소 자동 탐지'를 실행하면 실제 SNS 피드 흐름이 여기에 표시됩니다.",
            hashtags=["#PrivacyGuardAI", "#SNS보안"],
            risk_summary="탐지 대기 중",
            safety_badge="대기",
        )

    name = detection_result.image_path.name.lower()
    if "01_university" in name:
        caption = "드디어 이번 학기 재학 증명서 발급 완료! 새 학기도 파이팅 🎓"
        hashtags = ["#대학생", "#개강", "#재학증명서", "#캠퍼스라이프"]
        before_loc = "⚠️ 학교·학과·학번 노출 위험"
    elif "02_bankbook" in name:
        caption = "동아리 회비 정산용 통장 개설 완료했습니다! 확인 부탁드려요 💳"
        hashtags = ["#모임정산", "#통장사본", "#일상공유"]
        before_loc = "⚠️ 계좌번호·개설지점 노출 위험"
    elif "03_id_card" in name:
        caption = "첫 주민등록증 발급 인증! 이제 진짜 성인이다 ✨"
        hashtags = ["#신분증", "#성인인증", "#기념사진"]
        before_loc = "⚠️ 주민번호·실거주지 노출 위험"
    elif "04_driver" in name:
        caption = "운전면허 한 번에 합격!! 주말에 드라이브 가실 분 🚗"
        hashtags = ["#운전면허합격", "#초보운전", "#인증샷"]
        before_loc = "⚠️ 면허번호·암호일련번호 노출 위험"
    elif "05_selfie" in name:
        caption = "집 앞 단골 카페 앞에서 기분 좋은 주말 셀카 ☕"
        hashtags = ["#주말일상", "#동네카페", "#셀카", "#데일리"]
        before_loc = "⚠️ 배경 간판·도로명 위치 특정 위험"
    else:
        caption = "오늘 찍은 사진 공유해요! 업로드 전 프라이버시 체크 완료 ✨"
        hashtags = ["#일상", "#데일리", "#사진공유"]
        before_loc = "⚠️ 개인정보·위치 단서 점검 필요"

    direct_cnt = detection_result.direct_pii_count
    ctx_cnt = detection_result.contextual_cue_count
    risk_summary = f"직접 개인정보 {direct_cnt}건 · 맥락적 위치/학교 단서 {ctx_cnt}건 탐지"

    if sanitize_result is not None:
        protected = sanitize_result.mosaic_count + sanitize_result.ai_replaced_count
        safety_badge = (
            f"🛡️ 보호 완료 (모자이크 {sanitize_result.mosaic_count}건 / "
            f"AI 대체 {sanitize_result.ai_replaced_count}건 · EXIF 제거)"
        )
        after_loc = "🛡️ 위치·개인정보 보호됨" if protected > 0 else "⚠️ 일부 항목 원본 유지됨"
    else:
        safety_badge = "⏳ 보정 적용 전 (좌측에서 '선택 보정 실행'을 눌러주세요)"
        after_loc = "⏳ 보정 대기 중"

    return SNSFeedPost(
        username="오창현",
        handle="@privacy_guard_demo",
        before_location=before_loc,
        after_location=after_loc,
        caption=caption,
        hashtags=hashtags,
        risk_summary=risk_summary,
        safety_badge=safety_badge,
    )


class SNSFeedPreviewFrame(ctk.CTkFrame):
    """
    원본(위험 노출) 피드 카드와 보정(보호 완료) 피드 카드를 나란히 시연하는 CustomTkinter 프레임.
    """

    def __init__(self, master: Any, **kwargs: Any) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self._photo_refs: list[ctk.CTkImage] = []
        self._build_layout()

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # 상단 위험 요약 배너
        self.summary_banner = ctk.CTkLabel(
            self,
            text="탐지 및 보정을 실행하면 실제 SNS 피드 화면 비교가 활성화됩니다.",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=("#E5E7EB", "#2B2F3A"),
            corner_radius=8,
            height=34,
        )
        self.summary_banner.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=(4, 8))

        # 좌측: 업로드 전 (원본 그대로 올렸을 때)
        self.before_card = self._create_feed_card(
            column=0,
            title_badge="❌ 업로드 전 (원본 노출 위험)",
            badge_color=("#FEE2E2", "#5F2120"),
            text_color=("#B91C1C", "#FCA5A5"),
        )
        # 우측: 보호 적용 후 (모자이크 / AI 자연 대체)
        self.after_card = self._create_feed_card(
            column=1,
            title_badge="✅ 보호 적용 후 (안전한 SNS 피드)",
            badge_color=("#DCFCE7", "#14532D"),
            text_color=("#15803D", "#86EFAC"),
        )

    def _create_feed_card(
        self,
        column: int,
        title_badge: str,
        badge_color: tuple[str, str],
        text_color: tuple[str, str],
    ) -> dict[str, Any]:
        card = ctk.CTkFrame(self, corner_radius=12, border_width=1, border_color=("#D1D5DB", "#374151"))
        card.grid(row=1, column=column, sticky="nsew", padx=6, pady=4)
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        # 상태 배지
        top_badge = ctk.CTkLabel(
            card,
            text=title_badge,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=badge_color,
            text_color=text_color,
            corner_radius=6,
            height=26,
        )
        top_badge.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))

        # 프로필 헤더 (아바타 + 닉네임 + 위치 태그)
        header = ctk.CTkFrame(card, fg_color="transparent")
        header.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))
        header.grid_columnconfigure(1, weight=1)

        avatar = ctk.CTkLabel(
            header,
            text="PG",
            width=32,
            height=32,
            corner_radius=16,
            fg_color=("#3B82F6", "#2563EB"),
            text_color="white",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        avatar.grid(row=0, column=0, rowspan=2, padx=(0, 8))

        user_lbl = ctk.CTkLabel(
            header, text="@privacy_guard_demo", anchor="w", font=ctk.CTkFont(size=12, weight="bold")
        )
        user_lbl.grid(row=0, column=1, sticky="w")

        loc_lbl = ctk.CTkLabel(
            header, text="위치 정보 대기", anchor="w", font=ctk.CTkFont(size=11), text_color="gray"
        )
        loc_lbl.grid(row=1, column=1, sticky="w")

        # 피드 이미지 영역
        img_lbl = ctk.CTkLabel(
            card,
            text="이미지 미리보기",
            fg_color=("#F3F4F6", "#1F2937"),
            corner_radius=8,
        )
        img_lbl.grid(row=2, column=0, sticky="nsew", padx=10, pady=4)

        # 좋아요 / 댓글 / 공유 바
        action_lbl = ctk.CTkLabel(
            card,
            text="♡ 좋아요 128   💬 댓글 14   ↗ 공유",
            anchor="w",
            font=ctk.CTkFont(size=11),
        )
        action_lbl.grid(row=3, column=0, sticky="ew", padx=12, pady=(4, 2))

        # 캡션 & 해시태그
        caption_lbl = ctk.CTkLabel(
            card,
            text="",
            anchor="w",
            justify="left",
            wraplength=310,
            font=ctk.CTkFont(size=12),
        )
        caption_lbl.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 10))

        return {
            "user_lbl": user_lbl,
            "loc_lbl": loc_lbl,
            "img_lbl": img_lbl,
            "caption_lbl": caption_lbl,
        }

    def update_preview(
        self,
        before_image: Image.Image | None,
        after_image: Image.Image | None,
        post: SNSFeedPost,
    ) -> None:
        """원본 및 보정 이미지와 SNS 피드 텍스트를 갱신합니다."""
        self._photo_refs.clear()

        self.summary_banner.configure(text=f"📊 {post.risk_summary}   |   {post.safety_badge}")

        hashtags_str = " ".join(post.hashtags)
        full_caption = f"{post.username}  {post.caption}\n{hashtags_str}"

        for card_dict, img, loc_text in (
            (self.before_card, before_image, post.before_location),
            (self.after_card, after_image, post.after_location),
        ):
            card_dict["user_lbl"].configure(text=f"{post.username} ({post.handle})")
            card_dict["loc_lbl"].configure(text=loc_text)
            card_dict["caption_lbl"].configure(text=full_caption)

            if img is not None:
                ctk_img = ctk.CTkImage(light_image=img, dark_image=img, size=(320, 230))
                self._photo_refs.append(ctk_img)
                card_dict["img_lbl"].configure(image=ctk_img, text="")
            else:
                card_dict["img_lbl"].configure(image=None, text="보정 실행 후 표시됩니다")
