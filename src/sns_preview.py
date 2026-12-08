"""
sns_preview.py - 통합 공유 전 시연 (SNS 피드 · 현장스케치 초상권 · 문서 공유) 모듈

역할:
    1. 상단 4분할 보안 KPI 카드를 통해
       - 🔴 직접 개인정보 차단 건수 (성명·주민/면허/계좌·주소 등)
       - 🟠 맥락 위치·기관 단서 보호 건수 (간판·도로명·학교·직인·기간 등)
       - 👤 초상권 얼굴 보호 건수 (증명사진·배경 행인·행사 참여자 얼굴)
       - 🛡️ 적용 보호 기법 (모자이크 / AI 자연 대체 / EXIF 제거)
       현황을 한눈에 요약 표시합니다.
    2. 원본(보호 전 위험 노출) 카드와 보정(보호 후 안심 공유) 카드를 실제 SNS 피드 /
       현장스케치·사업단 후기 / 문서 공유 맥락에 맞춰 나란히 비교 시연합니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import customtkinter as ctk
from PIL import Image

from src.detector import DetectionResult, RiskCategory
from src.sanitizer import SanitizeMode, SanitizeResult


@dataclass
class SNSFeedPost:
    """공유 전 시연 카드 및 상단 보안 KPI 렌더링에 필요한 메타데이터."""

    username: str
    handle: str
    context_badge: str
    before_location: str
    after_location: str
    caption: str
    hashtags: list[str] = field(default_factory=list)
    direct_total: int = 0
    direct_blocked: int = 0
    contextual_total: int = 0
    contextual_protected: int = 0
    face_total: int = 0
    face_protected: int = 0
    mosaic_applied: int = 0
    ai_applied: int = 0
    is_sanitized: bool = False
    security_report_badge: str = ""


def _is_face_region(label: str) -> bool:
    return "얼굴" in label


def build_sns_post_data(
    detection_result: DetectionResult | None,
    sanitize_result: SanitizeResult | None,
    applied_modes_override: dict[str, str] | None = None,
    active_scenario_hint: str | None = None,
) -> SNSFeedPost:
    """탐지 결과와 보정 결과를 바탕으로 문서·SNS·현장초상권 맞춤형 시연 데이터를 생성합니다."""
    if detection_result is None:
        return SNSFeedPost(
            username="오창현",
            handle="@privacy_guard_demo",
            context_badge="공유 전 통합 점검 대기",
            before_location="⚠️ 노출 위험 점검 대기",
            after_location="🛡️ 비식별화 보호 완료",
            caption="공문·증명서, SNS 일상 사진, 현장스케치·행사 사진을 열면 온디바이스 로컬 AI가 개인정보·위치 단서·초상권을 자동 분석합니다.",
            hashtags=["#PrivacyGuardAI", "#문서보안", "#초상권보호", "#온디바이스AI"],
            security_report_badge="⏳ 파일을 열어 위험 요소 자동 탐지를 실행하세요 (100% 로컬 처리)",
        )

    name = detection_result.image_path.name.lower()
    ext = detection_result.image_path.suffix.lower()
    is_doc_ext = ext in (".pdf", ".docx", ".pptx", ".txt", ".md", ".csv", ".zip")
    is_pdf_page = detection_result.page_index is not None and is_doc_ext

    face_regions = [r for r in detection_result.regions if _is_face_region(r.label)]
    non_face_direct = [
        r
        for r in detection_result.regions
        if r.category == RiskCategory.DIRECT_PII and not _is_face_region(r.label)
    ]
    ctx_regions = [
        r for r in detection_result.regions if r.category == RiskCategory.CONTEXTUAL_CUE
    ]

    # 활용 시나리오 맥락 자동 판별 (공문·문서 / 현장·사업단 초상권 / SNS 피드)
    if is_pdf_page or any(
        k in name for k in ("01_university", "02_bankbook", "03_id_card", "04_driver")
    ):
        context_badge = "📄 공문·증명·문서 공유 시연"
        if is_pdf_page:
            page_num = (detection_result.page_index or 0) + 1
            caption = f"공문·증명 문서({page_num}단위) 외부 공유 전 개인정보·기관 직인 로컬 비식별화 완료 📄"
            hashtags = ["#공문서보안", "#문서비식별화", "#온디바이스AI"]
            before_loc = f"⚠️ 문서 {page_num}단위 개인정보·직인 노출 위험"
        elif "01_university" in name:
            caption = "재학 증명서 발급 인증 및 제출 전 학번·성명·진위번호 보호 완료 🎓"
            hashtags = ["#재학증명서", "#문서보안", "#개인정보보호"]
            before_loc = "⚠️ 학교·학번·생년월일·진위번호 노출 위험"
        elif "02_bankbook" in name:
            caption = "회비·사업비 정산용 통장사본 공유 전 계좌번호·인감·지점 보호 완료 💳"
            hashtags = ["#정산서류", "#통장사본", "#금융정보보호"]
            before_loc = "⚠️ 계좌번호·예금주·개설지점 노출 위험"
        elif "03_id_card" in name:
            caption = "신분증 스캔본 제출 전 주민등록번호·주소·증명사진 비식별화 완료 ✨"
            hashtags = ["#신분증보안", "#민감정보차단", "#PrivacyGuard"]
            before_loc = "⚠️ 주민번호·실거주지·증명사진 노출 위험"
        else:
            caption = "운전면허증 합격 인증 및 서류 제출 전 면허번호·암호일련번호 보호 완료 🚗"
            hashtags = ["#운전면허", "#신분증보안", "#인증샷보호"]
            before_loc = "⚠️ 면허번호·주민번호·암호일련번호 노출 위험"
    elif active_scenario_hint == "초상권(현장)" or (
        len(face_regions) >= 2 and "05_selfie" not in name
    ):
        context_badge = "📸 현장스케치·사업단 후기 초상권 시연"
        caption = "행사 현장스케치·사업단 활동 후기 게시 전 참여자 얼굴 초상권 일괄 보호 완료 📸"
        hashtags = ["#현장스케치", "#사업단후기", "#초상권보호", "#행사사진"]
        before_loc = f"⚠️ 현장 인물 얼굴 {len(face_regions)}건 초상권 노출 위험"
    else:
        context_badge = "📱 SNS 피드 업로드 전 시연"
        caption = "일상 스냅 업로드 전 배경 상호 간판·도로명 위치 단서 및 초상권 보호 완료 ☕"
        hashtags = ["#SNS업로드전", "#위치정보보호", "#일상스냅", "#온디바이스AI"]
        before_loc = "⚠️ 배경 간판·도로명 위치 역추적 위험"

    direct_total = len(non_face_direct)
    ctx_total = len(ctx_regions)
    face_total = len(face_regions)

    modes_map = applied_modes_override or (
        sanitize_result.applied_modes if sanitize_result else None
    )
    if modes_map is not None:
        direct_blocked = 0
        ctx_protected = 0
        face_protected = 0
        mosaic_applied = 0
        ai_applied = 0

        for r in detection_result.regions:
            m_val = modes_map.get(r.region_id, SanitizeMode.KEEP.value)
            if m_val == SanitizeMode.KEEP.value:
                continue
            if m_val == SanitizeMode.AI_REPLACE.value:
                ai_applied += 1
            else:
                mosaic_applied += 1

            if _is_face_region(r.label):
                face_protected += 1
            elif r.category == RiskCategory.DIRECT_PII:
                direct_blocked += 1
            else:
                ctx_protected += 1

        security_report_badge = (
            f"🛡️ 직접 개인정보 {direct_blocked}건 차단 · "
            f"위치·학교 단서 {ctx_protected}건 보호 · "
            f"초상권 얼굴 {face_protected}건 보호 완료"
        )
        after_loc = (
            "🛡️ 개인정보·위치·초상권 보호됨 (EXIF 제거)"
            if (direct_blocked + ctx_protected + face_protected) > 0
            else "⚠️ 모든 항목이 원본 유지됨"
        )
        is_sanitized = True
    else:
        direct_blocked = 0
        ctx_protected = 0
        face_protected = 0
        mosaic_applied = 0
        ai_applied = 0
        security_report_badge = (
            f"⏳ 보정 대기 중 — 직접 정보 {direct_total}건 · "
            f"위치·학교 단서 {ctx_total}건 · 초상권 얼굴 {face_total}건 탐지"
        )
        after_loc = "⏳ 좌측 '선택 보정 실행 및 저장' 클릭 시 반영"
        is_sanitized = False

    return SNSFeedPost(
        username="오창현",
        handle="@privacy_guard_demo",
        context_badge=context_badge,
        before_location=before_loc,
        after_location=after_loc,
        caption=caption,
        hashtags=hashtags,
        direct_total=direct_total,
        direct_blocked=direct_blocked,
        contextual_total=ctx_total,
        contextual_protected=ctx_protected,
        face_total=face_total,
        face_protected=face_protected,
        mosaic_applied=mosaic_applied,
        ai_applied=ai_applied,
        is_sanitized=is_sanitized,
        security_report_badge=security_report_badge,
    )


class SNSFeedPreviewFrame(ctk.CTkFrame):
    """
    상단 4분할 보안 KPI(직접 개인정보 / 위치·기관 단서 / 초상권 얼굴 / 적용 기법) +
    하단 Before/After 통합 공유 전 시연 프레임.
    """

    def __init__(self, master: Any, **kwargs: Any) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self._sns_before_ctk_img: ctk.CTkImage | None = None
        self._sns_after_ctk_img: ctk.CTkImage | None = None
        self._build_layout()

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # 1) 최상단 통합 보안 리포트 배지
        self.report_badge = ctk.CTkLabel(
            self,
            text="🛡️ 직접 개인정보 0건 차단 · 위치·학교 단서 0건 보호 · 초상권 얼굴 0건 보호 완료",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=("#DCFCE7", "#14532D"),
            text_color=("#15803D", "#86EFAC"),
            corner_radius=8,
            height=30,
        )
        self.report_badge.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=(4, 4))

        # 2) 한눈에 보는 4분할 보안 KPI 바 (직접정보 / 위치단서 / 초상권 / 기법)
        kpi_bar = ctk.CTkFrame(self, fg_color="transparent")
        kpi_bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=6, pady=(0, 6))
        kpi_bar.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.direct_kpi_lbl = self._create_kpi_pill(
            kpi_bar,
            col=0,
            title="🔴 직접 개인정보",
            init_val="0 / 0 건",
            bg=("#FEF2F2", "#3B1818"),
            fg=("#DC2626", "#FCA5A5"),
        )
        self.ctx_kpi_lbl = self._create_kpi_pill(
            kpi_bar,
            col=1,
            title="🟠 위치·기관 단서",
            init_val="0 / 0 건",
            bg=("#FFFBEB", "#3B2610"),
            fg=("#D97706", "#FCD34D"),
        )
        self.face_kpi_lbl = self._create_kpi_pill(
            kpi_bar,
            col=2,
            title="👤 초상권 얼굴",
            init_val="0 / 0 건",
            bg=("#F5F3FF", "#2E1065"),
            fg=("#7C3AED", "#C4B5FD"),
        )
        self.method_kpi_lbl = self._create_kpi_pill(
            kpi_bar,
            col=3,
            title="🛡️ 적용 보호 기법",
            init_val="대기 (100% 로컬)",
            bg=("#EFF6FF", "#172554"),
            fg=("#2563EB", "#93C5FD"),
        )

        # 3) 좌/우 공유 전·후 비교 카드
        self.before_card = self._create_feed_card(
            column=0,
            title_badge="❌ 보호 전 (원본 공유 위험)",
            badge_color=("#FEE2E2", "#5F2120"),
            text_color=("#B91C1C", "#FCA5A5"),
        )
        self.after_card = self._create_feed_card(
            column=1,
            title_badge="✅ 보호 후 (안심 공유 미리보기)",
            badge_color=("#DCFCE7", "#14532D"),
            text_color=("#15803D", "#86EFAC"),
        )

    @staticmethod
    def _create_kpi_pill(
        parent: ctk.CTkFrame,
        col: int,
        title: str,
        init_val: str,
        bg: tuple[str, str],
        fg: tuple[str, str],
    ) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color=bg, corner_radius=8)
        padx = (0, 3) if col == 0 else ((3, 0) if col == 3 else (3, 3))
        box.grid(row=0, column=col, sticky="ew", padx=padx)
        box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            box,
            text=title,
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=fg,
        ).grid(row=0, column=0, padx=6, pady=(4, 0))

        val_lbl = ctk.CTkLabel(
            box,
            text=init_val,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        val_lbl.grid(row=1, column=0, padx=6, pady=(0, 4))
        return val_lbl

    def _create_feed_card(
        self,
        column: int,
        title_badge: str,
        badge_color: tuple[str, str],
        text_color: tuple[str, str],
    ) -> dict[str, Any]:
        card = ctk.CTkFrame(
            self, corner_radius=12, border_width=1, border_color=("#D1D5DB", "#374151")
        )
        card.grid(row=2, column=column, sticky="nsew", padx=6, pady=2)
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        top_badge = ctk.CTkLabel(
            card,
            text=title_badge,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=badge_color,
            text_color=text_color,
            corner_radius=6,
            height=24,
        )
        top_badge.grid(row=0, column=0, sticky="ew", padx=10, pady=(8, 4))

        header = ctk.CTkFrame(card, fg_color="transparent")
        header.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 4))
        header.grid_columnconfigure(1, weight=1)

        avatar = ctk.CTkLabel(
            header,
            text="PG",
            width=30,
            height=30,
            corner_radius=15,
            fg_color=("#3B82F6", "#2563EB"),
            text_color="white",
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        avatar.grid(row=0, column=0, rowspan=2, padx=(0, 8))

        user_lbl = ctk.CTkLabel(
            header, text="@privacy_guard_demo", anchor="w", font=ctk.CTkFont(size=12, weight="bold")
        )
        user_lbl.grid(row=0, column=1, sticky="w")

        loc_lbl = ctk.CTkLabel(
            header, text="위치·보안 정보 대기", anchor="w", font=ctk.CTkFont(size=11), text_color="gray"
        )
        loc_lbl.grid(row=1, column=1, sticky="w")

        img_lbl = ctk.CTkLabel(
            card,
            text="미리보기",
            fg_color=("#F3F4F6", "#1F2937"),
            corner_radius=8,
        )
        img_lbl.grid(row=2, column=0, sticky="nsew", padx=10, pady=4)

        ctx_bar = ctk.CTkLabel(
            card,
            text="공유 전 통합 점검",
            anchor="w",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=("#2563EB", "#60A5FA"),
        )
        ctx_bar.grid(row=3, column=0, sticky="ew", padx=12, pady=(2, 1))

        caption_lbl = ctk.CTkLabel(
            card,
            text="",
            anchor="w",
            justify="left",
            wraplength=310,
            font=ctk.CTkFont(size=11),
        )
        caption_lbl.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 8))

        return {
            "user_lbl": user_lbl,
            "loc_lbl": loc_lbl,
            "img_lbl": img_lbl,
            "ctx_bar": ctx_bar,
            "caption_lbl": caption_lbl,
        }

    @staticmethod
    def _fit_size(img: Image.Image, max_w: int = 320, max_h: int = 200) -> tuple[int, int]:
        iw, ih = img.size
        if iw <= 0 or ih <= 0:
            return (max_w, max_h)
        scale = min(max_w / iw, max_h / ih)
        return (max(1, int(iw * scale)), max(1, int(ih * scale)))

    def update_preview(
        self,
        before_image: Image.Image | None,
        after_image: Image.Image | None,
        post: SNSFeedPost,
    ) -> None:
        """원본 및 보정 이미지와 4분할 보안 KPI·공유 시연 카드를 갱신합니다."""
        if post.is_sanitized:
            self.report_badge.configure(
                text=post.security_report_badge,
                fg_color=("#DCFCE7", "#14532D"),
                text_color=("#15803D", "#86EFAC"),
            )
            self.direct_kpi_lbl.configure(
                text=f"{post.direct_blocked}건 차단 (전체 {post.direct_total}건)"
            )
            self.ctx_kpi_lbl.configure(
                text=f"{post.contextual_protected}건 보호 (전체 {post.contextual_total}건)"
            )
            self.face_kpi_lbl.configure(
                text=f"{post.face_protected}건 보호 (전체 {post.face_total}건)"
            )
            self.method_kpi_lbl.configure(
                text=f"모자이크 {post.mosaic_applied} · AI {post.ai_applied} · EXIF제거"
            )
        else:
            self.report_badge.configure(
                text=post.security_report_badge,
                fg_color=("#FEF3C7", "#451A03"),
                text_color=("#B45309", "#FCD34D"),
            )
            self.direct_kpi_lbl.configure(text=f"탐지 {post.direct_total}건 (대기)")
            self.ctx_kpi_lbl.configure(text=f"탐지 {post.contextual_total}건 (대기)")
            self.face_kpi_lbl.configure(text=f"탐지 {post.face_total}건 (대기)")
            self.method_kpi_lbl.configure(text="보정 실행 시 적용")

        hashtags_str = " ".join(post.hashtags)
        full_caption = f"{post.username}  {post.caption}\n{hashtags_str}"

        for is_before, card_dict, img, loc_text in (
            (True, self.before_card, before_image, post.before_location),
            (False, self.after_card, after_image, post.after_location),
        ):
            card_dict["user_lbl"].configure(text=f"{post.username} ({post.handle})")
            card_dict["loc_lbl"].configure(text=loc_text)
            card_dict["ctx_bar"].configure(text=post.context_badge)
            card_dict["caption_lbl"].configure(text=full_caption)

            if img is not None:
                try:
                    disp_img = img.copy()
                    ctk_img = ctk.CTkImage(
                        light_image=disp_img,
                        dark_image=disp_img,
                        size=self._fit_size(disp_img, 320, 200),
                    )
                    card_dict["img_lbl"].configure(image=ctk_img, text="")
                    if is_before:
                        self._sns_before_ctk_img = ctk_img
                    else:
                        self._sns_after_ctk_img = ctk_img
                except Exception:
                    pass
            else:
                try:
                    card_dict["img_lbl"].configure(image="", text="보정 실행 후 표시됩니다")
                except Exception:
                    pass
                if is_before:
                    self._sns_before_ctk_img = None
                else:
                    self._sns_after_ctk_img = None
