"""
main.py - Privacy Guard AI 통합 온디바이스 비식별화 데스크톱 GUI (CustomTkinter)

구성:
    - 창 크기: 1150x760
    - 좌측 패널:
      * 로컬 처리 상태 카드(외부 전송 없음)
      * 파일 열기(이미지·PDF·DOCX·PPTX·TXT·MD·CSV·ZIP) 및 활용 시나리오 필터(공문·문서 / SNS 단서 / 초상권(현장))
      * 위험 요소 자동 탐지 실행, 일괄 프리셋, `+ 수동 추가`
      * 탐지 항목별 선택 컨트롤 (`원본 유지` / `모자이크` / `AI 자연 대체`)
      * 선택 보정 실행 및 저장 (결과는 로컬 `outputs/`에 저장)
    - 우측 메인:
      * 문서·ZIP 단위 이동 컨트롤 (`◀ 이전`, `페이지 N / M`, `다음 ▶`)
      * [원본 vs 보정 비교] 탭, [공유 전 시연 (SNS·현장·문서)] 탭
    - 하단 패널: 개인 경로·키 형태 문자열이 자동 마스킹되는 안전 로그 콘솔
"""

from __future__ import annotations

import sys
from pathlib import Path
import tkinter as tk
from tkinter import filedialog

import customtkinter as ctk
from PIL import Image, ImageDraw, ImageTk

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.detector import (
    BoundingBox,
    DetectedRegion,
    DetectionResult,
    PrivacyDetector,
    RiskCategory,
    RiskLevel,
)
from src.doc_processor import (
    SUPPORTED_ALL_EXTS,
    SUPPORTED_IMAGE_EXTS,
    DocumentProcessError,
    DocumentProcessor,
    LoadedDocumentBundle,
    cleanup_stale_zip_staging,
    is_multi_format_document,
)
from src.sanitizer import ImageSanitizer, SanitizeMode, SanitizeResult
from src.security_manager import (
    ensure_isolated_dirs,
    safe_log,
    to_safe_display_path,
    verify_gitignore_security,
)
from src.sns_preview import SNSFeedPreviewFrame, build_sns_post_data

EMPTY_GUIDE_TEXT = "파일을 열어 위험 요소 자동 탐지를 실행하세요 (100% 로컬 처리)"
SUPPORTED_FORMATS_TEXT = "지원: 이미지 · PDF · DOCX · PPTX · TXT · MD · CSV · ZIP"


class PrivacyGuardApp(ctk.CTk):
    """Privacy Guard AI 메인 데스크톱 애플리케이션 (이미지·문서·ZIP 온디바이스 비식별화)."""

    def __init__(self) -> None:
        super().__init__()
        self.withdraw()
        ensure_isolated_dirs()

        self.title("Privacy Guard AI — 문서·SNS·초상권 통합 로컬 보안")

        ctk.set_appearance_mode("System")
        ctk.set_default_color_theme("blue")

        self.detector = PrivacyDetector()
        self.sanitizer = ImageSanitizer()
        self.doc_processor = DocumentProcessor(dpi=180)

        self.current_file_path: Path | None = None
        self.is_pdf_mode: bool = False
        self.doc_bundle: LoadedDocumentBundle | None = None
        self.pdf_pages: list[Image.Image] = []
        self.current_page_idx: int = 0
        self.page_detections: dict[int, DetectionResult] = {}
        self.page_modes: dict[int, dict[str, str]] = {}
        self.page_after_images: dict[int, Image.Image] = {}

        self.current_sanitize: SanitizeResult | None = None
        self.last_saved_pdf_path: Path | None = None
        self.current_before_img: Image.Image | None = None
        self.current_after_img: Image.Image | None = None

        self.region_mode_vars: dict[str, ctk.StringVar] = {}
        self._before_ctk_img: ctk.CTkImage | None = None
        self._after_ctk_img: ctk.CTkImage | None = None
        self.show_bbox_var = ctk.BooleanVar(value=True)

        self._build_ui()
        self._startup_security_check()
        self._show_initial_state()
        self._center_window(1150, 760)
        self.deiconify()

    def _center_window(self, target_w: int = 1150, target_h: int = 760) -> None:
        """모니터 해상도와 Windows 배율을 고려해 작업 영역(90% 이내)으로 창 크기를 보정하고 화면 정중앙에 배치합니다."""
        self.update_idletasks()
        screen_w = max(800, self.winfo_screenwidth())
        screen_h = max(600, self.winfo_screenheight())

        max_w = int(screen_w * 0.90)
        max_h = int(screen_h * 0.90)
        win_w = min(target_w, max_w)
        win_h = min(target_h, max_h)

        min_w = min(1050, max_w)
        min_h = min(680, max_h)
        self.minsize(min_w, min_h)

        pos_x = max(0, (screen_w - win_w) // 2)
        pos_y = max(0, (screen_h - win_h) // 2)
        self.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=390)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0, minsize=130)

        # === 좌측 제어 패널 ===
        left_frame = ctk.CTkFrame(self, width=390, corner_radius=10)
        left_frame.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=(12, 6))
        left_frame.grid_propagate(False)
        left_frame.grid_columnconfigure(0, weight=1)
        left_frame.grid_rowconfigure(7, weight=1)

        ctk.CTkLabel(
            left_frame,
            text="🛡️ Privacy Guard AI (문서·SNS·초상권)",
            font=ctk.CTkFont(size=15, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 4))

        # 0) 온디바이스 로컬 탐지 엔진 상태 카드 (외부 API 키 불필요)
        engine_box = ctk.CTkFrame(left_frame, fg_color=("gray92", "gray18"), corner_radius=8)
        engine_box.grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 4))
        engine_box.grid_columnconfigure(0, weight=1)

        engine_hdr = ctk.CTkFrame(engine_box, fg_color="transparent")
        engine_hdr.grid(row=0, column=0, sticky="ew", padx=10, pady=(6, 2))
        engine_hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            engine_hdr,
            text="🖥️ 온디바이스 로컬 AI 탐지",
            font=ctk.CTkFont(size=11, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.local_badge_lbl = ctk.CTkLabel(
            engine_hdr,
            text="🔒 외부 전송 없음 (100% 로컬)",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=("#16A34A", "#4ADE80"),
            anchor="e",
        )
        self.local_badge_lbl.grid(row=0, column=1, sticky="e")

        self.engine_detail_lbl = ctk.CTkLabel(
            engine_box,
            text=self.detector.get_engine_status_summary(),
            font=ctk.CTkFont(size=10),
            text_color="gray",
            anchor="w",
        )
        self.engine_detail_lbl.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 6))

        # 1) 파일 열기 (이미지·문서·ZIP)
        open_box = ctk.CTkFrame(left_frame, fg_color=("gray92", "gray18"), corner_radius=8)
        open_box.grid(row=2, column=0, sticky="ew", padx=12, pady=4)
        open_box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            open_box,
            text="1. 파일 열기",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=10, pady=(6, 2))

        self.open_btn = ctk.CTkButton(
            open_box,
            text="📂 파일 열기 (이미지·문서·ZIP)",
            height=34,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._browse_external_file,
        )
        self.open_btn.grid(row=1, column=0, sticky="ew", padx=8, pady=(2, 2))

        ctk.CTkLabel(
            open_box,
            text=SUPPORTED_FORMATS_TEXT,
            font=ctk.CTkFont(size=10),
            text_color="gray",
            anchor="w",
        ).grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 6))

        # 1-b) 3대 활용 시나리오 빠른 필터 / 가이드 바 (공문·문서 / SNS 단서 / 초상권(현장))
        scenario_box = ctk.CTkFrame(left_frame, fg_color=("gray92", "gray18"), corner_radius=8)
        scenario_box.grid(row=3, column=0, sticky="ew", padx=12, pady=(2, 2))
        scenario_box.grid_columnconfigure(0, weight=1)

        self.scenario_var = ctk.StringVar(value="공문·문서")
        self.scenario_seg = ctk.CTkSegmentedButton(
            scenario_box,
            values=["공문·문서", "SNS 단서", "초상권(현장)"],
            variable=self.scenario_var,
            command=self._on_scenario_mode_changed,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.scenario_seg.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 2))

        self.scenario_guide_lbl = ctk.CTkLabel(
            scenario_box,
            text="공문·문서: 성명·주민/면허/계좌·주소·기간·직인·바코드 및 문서/ZIP 보호",
            font=ctk.CTkFont(size=10),
            text_color="gray",
            wraplength=340,
            justify="left",
            anchor="w",
        )
        self.scenario_guide_lbl.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 6))

        self.selected_file_lbl = ctk.CTkLabel(
            left_frame,
            text="선택된 파일: 없음",
            font=ctk.CTkFont(size=11),
            text_color="gray",
            anchor="w",
        )
        self.selected_file_lbl.grid(row=4, column=0, sticky="ew", padx=14, pady=(2, 2))

        # 2) 자동 탐지 버튼
        self.detect_btn = ctk.CTkButton(
            left_frame,
            text="🔍 위험 요소 자동 탐지 실행",
            height=30,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._run_detection_for_current_page,
        )
        self.detect_btn.grid(row=5, column=0, sticky="ew", padx=12, pady=3)

        # 3) 일괄 프리셋 버튼 3종 + 수동 영역 추가 버튼
        preset_frame = ctk.CTkFrame(left_frame, fg_color="transparent")
        preset_frame.grid(row=6, column=0, sticky="ew", padx=12, pady=(2, 2))
        preset_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        ctk.CTkButton(
            preset_frame,
            text="전체 모자이크",
            height=26,
            font=ctk.CTkFont(size=10),
            fg_color=("gray75", "gray30"),
            hover_color=("gray65", "gray38"),
            command=lambda: self._apply_batch_preset("all_mosaic"),
        ).grid(row=0, column=0, sticky="ew", padx=(0, 2))

        ctk.CTkButton(
            preset_frame,
            text="직접·얼굴만",
            height=26,
            font=ctk.CTkFont(size=10),
            fg_color=("#DC2626", "#991B1B"),
            hover_color=("#B91C1C", "#7F1D1D"),
            command=lambda: self._apply_batch_preset("direct_only"),
        ).grid(row=0, column=1, sticky="ew", padx=2)

        ctk.CTkButton(
            preset_frame,
            text="위치·배경 AI",
            height=26,
            font=ctk.CTkFont(size=10),
            fg_color=("#D97706", "#92400E"),
            hover_color=("#B45309", "#78350F"),
            command=lambda: self._apply_batch_preset("contextual_ai"),
        ).grid(row=0, column=2, sticky="ew", padx=2)

        ctk.CTkButton(
            preset_frame,
            text="+ 수동 추가",
            height=26,
            font=ctk.CTkFont(size=10, weight="bold"),
            fg_color=("#2563EB", "#1D4ED8"),
            hover_color=("#1D4ED8", "#1E40AF"),
            command=self._open_manual_region_dialog,
        ).grid(row=0, column=3, sticky="ew", padx=(2, 0))

        # 4) 탐지 영역별 선택 스크롤 프레임
        self.regions_scroll = ctk.CTkScrollableFrame(
            left_frame,
            label_text="2. 탐지된 위험 요소 (항목별 보호 방식 선택)",
            label_font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.regions_scroll.grid(row=7, column=0, sticky="nsew", padx=12, pady=4)
        self.regions_scroll.grid_columnconfigure(0, weight=1)

        # 5) 보정 실행 버튼
        self.sanitize_btn = ctk.CTkButton(
            left_frame,
            text="✨ 선택 보정 실행 및 저장",
            height=34,
            fg_color=("#16A34A", "#15803D"),
            hover_color=("#15803D", "#166534"),
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._run_sanitization,
        )
        self.sanitize_btn.grid(row=8, column=0, sticky="ew", padx=12, pady=(4, 10))

        # === 우측 메인 비교 & SNS 피드 시연 영역 ===
        right_frame = ctk.CTkFrame(self, corner_radius=10)
        right_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=(12, 6))
        right_frame.grid_columnconfigure(0, weight=1)
        right_frame.grid_rowconfigure(1, weight=1)

        # 우측 상단 PDF 페이지 이동 컨트롤 바
        top_bar = ctk.CTkFrame(right_frame, fg_color="transparent")
        top_bar.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 0))
        top_bar.grid_columnconfigure(0, weight=1)

        self.doc_type_lbl = ctk.CTkLabel(
            top_bar,
            text="미리보기 모드: 이미지",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
        )
        self.doc_type_lbl.grid(row=0, column=0, sticky="w")

        self.pdf_nav_frame = ctk.CTkFrame(top_bar, fg_color=("gray90", "gray20"), corner_radius=8)
        self.pdf_nav_frame.grid(row=0, column=1, sticky="e")

        self.prev_page_btn = ctk.CTkButton(
            self.pdf_nav_frame, text="◀ 이전", width=60, height=26, command=self._prev_pdf_page
        )
        self.prev_page_btn.grid(row=0, column=0, padx=(4, 4), pady=3)

        self.page_status_lbl = ctk.CTkLabel(
            self.pdf_nav_frame, text="페이지 1 / 1", width=88, font=ctk.CTkFont(size=12, weight="bold")
        )
        self.page_status_lbl.grid(row=0, column=1, padx=4, pady=3)

        self.next_page_btn = ctk.CTkButton(
            self.pdf_nav_frame, text="다음 ▶", width=60, height=26, command=self._next_pdf_page
        )
        self.next_page_btn.grid(row=0, column=2, padx=(4, 4), pady=3)
        self._update_pdf_nav_controls()

        # 탭 뷰
        self.tabview = ctk.CTkTabview(right_frame)
        self.tabview.grid(row=1, column=0, sticky="nsew", padx=10, pady=(2, 8))

        self.compare_tab = self.tabview.add("원본 vs 보정 비교")
        self.sns_tab = self.tabview.add("공유 전 시연 (SNS·현장·문서)")

        self._build_compare_tab()
        self._build_sns_tab()

        # === 하단 안전 로그 콘솔 ===
        log_frame = ctk.CTkFrame(self, corner_radius=10)
        log_frame.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=12, pady=(0, 12))
        log_frame.grid_columnconfigure(0, weight=1)
        log_frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            log_frame,
            text="🔒 보안 로그 (계정 경로 · API 키 자동 마스킹)",
            font=ctk.CTkFont(size=11, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=10, pady=(6, 2))

        self.log_box = ctk.CTkTextbox(log_frame, height=92, font=ctk.CTkFont(size=11))
        self.log_box.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 8))
        self.log_box.configure(state="disabled")

    def _build_compare_tab(self) -> None:
        self.compare_tab.grid_columnconfigure((0, 1), weight=1)
        self.compare_tab.grid_rowconfigure(1, weight=1)

        ctrl_bar = ctk.CTkFrame(self.compare_tab, fg_color="transparent")
        ctrl_bar.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=(2, 6))
        ctrl_bar.grid_columnconfigure(1, weight=1)

        bbox_chk = ctk.CTkCheckBox(
            ctrl_bar,
            text="원본에 탐지 영역(BBox) 표시",
            variable=self.show_bbox_var,
            command=self._refresh_compare_views,
            font=ctk.CTkFont(size=12),
        )
        bbox_chk.grid(row=0, column=0, sticky="w")

        self.output_status_lbl = ctk.CTkLabel(
            ctrl_bar,
            text="저장 경로: 보정 실행 전",
            font=ctk.CTkFont(size=11),
            text_color="gray",
            anchor="e",
        )
        self.output_status_lbl.grid(row=0, column=1, sticky="e")

        self.orig_preview_lbl = ctk.CTkLabel(
            self.compare_tab,
            text=EMPTY_GUIDE_TEXT,
            wraplength=300,
            fg_color=("#F3F4F6", "#1F2937"),
            corner_radius=10,
        )
        self.orig_preview_lbl.grid(row=1, column=0, sticky="nsew", padx=6, pady=4)

        self.sanitized_preview_lbl = ctk.CTkLabel(
            self.compare_tab,
            text="보정을 실행하면 결과가 여기에 표시됩니다.",
            wraplength=300,
            fg_color=("#F3F4F6", "#1F2937"),
            corner_radius=10,
        )
        self.sanitized_preview_lbl.grid(row=1, column=1, sticky="nsew", padx=6, pady=4)

    def _build_sns_tab(self) -> None:
        self.sns_tab.grid_columnconfigure(0, weight=1)
        self.sns_tab.grid_rowconfigure(0, weight=1)
        self.sns_preview_frame = SNSFeedPreviewFrame(self.sns_tab)
        self.sns_preview_frame.grid(row=0, column=0, sticky="nsew")

    def append_log(self, message: str, level: str = "INFO") -> None:
        formatted = safe_log(message, level=level)
        self.log_box.configure(state="normal")
        self.log_box.insert("end", formatted + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _startup_security_check(self) -> None:
        missing = verify_gitignore_security()
        if missing:
            self.append_log(f".gitignore 누락 항목 발견: {', '.join(missing)}", level="WARN")
        else:
            self.append_log("로컬 보안 경로 격리 및 .gitignore 검증 완료.")

        removed_cnt, remain_cnt = cleanup_stale_zip_staging()
        if removed_cnt:
            self.append_log(f"이전 실행의 ZIP 임시 폴더 {removed_cnt}개를 정리했습니다.")
        if remain_cnt:
            self.append_log(
                f"ZIP 임시 폴더 {remain_cnt}개를 삭제하지 못했습니다(파일 사용 중일 수 있음). "
                "local_vault/_zip_staging* 폴더를 수동으로 삭제해 주세요.",
                level="WARN",
            )

        self.append_log(
            f"온디바이스 로컬 탐지 엔진 준비 완료 (외부 API 전송 없음) -> {self.detector.get_engine_status_summary()}"
        )

    def _show_regions_message(self, message: str) -> None:
        """탐지 항목 리스트 영역에 안내 문구만 표시합니다 (초기 상태, 파일 오류 등)."""
        for widget in self.regions_scroll.winfo_children():
            widget.destroy()
        self.region_mode_vars.clear()
        ctk.CTkLabel(
            self.regions_scroll,
            text=message,
            font=ctk.CTkFont(size=11),
            text_color="gray",
            wraplength=310,
            justify="left",
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=8, pady=12)

    def _show_initial_state(self) -> None:
        """파일이 선택되지 않은 초기 상태의 안내 화면을 표시합니다."""
        self.doc_type_lbl.configure(text="미리보기: 파일 대기 중")
        self._show_regions_message(f"{EMPTY_GUIDE_TEXT}\n\n{SUPPORTED_FORMATS_TEXT}")
        self._update_pdf_nav_controls()
        self._refresh_compare_views()
        self._refresh_sns_preview()

    def _select_file(self, path: Path) -> None:
        # 사전 검증: 지원하지 않는 형식·빈 파일·손상 이미지는 현재 작업 상태를 바꾸지 않고 안내만 남긴다.
        ext = path.suffix.lower()
        if ext not in SUPPORTED_ALL_EXTS:
            self.append_log(f"지원하지 않는 파일 형식입니다: {ext or '(확장자 없음)'} — {SUPPORTED_FORMATS_TEXT}", level="WARN")
            return
        try:
            if not path.is_file():
                self.append_log(f"파일을 찾을 수 없습니다: {to_safe_display_path(path)}", level="WARN")
                return
            if path.stat().st_size == 0:
                self.append_log(f"빈 파일(0 byte)입니다: {to_safe_display_path(path)}", level="WARN")
                return
        except OSError as exc:
            self.append_log(f"파일에 접근할 수 없습니다: {exc}", level="WARN")
            return
        if ext in SUPPORTED_IMAGE_EXTS:
            try:
                with Image.open(path) as probe:
                    probe.verify()
            except Exception as exc:
                self.append_log(
                    f"이미지를 열 수 없습니다(손상되었거나 이미지가 아님): {to_safe_display_path(path)} ({exc})",
                    level="WARN",
                )
                return

        self.current_file_path = path
        self.is_pdf_mode = is_multi_format_document(path)
        self.doc_bundle = None
        self.pdf_pages.clear()
        self.current_page_idx = 0
        self.page_detections.clear()
        self.page_modes.clear()
        self.page_after_images.clear()
        self.current_sanitize = None
        self.last_saved_pdf_path = None
        self.current_before_img = None
        self.current_after_img = None

        self.selected_file_lbl.configure(text=f"선택된 파일: {to_safe_display_path(path)}")
        self.output_status_lbl.configure(text="저장 경로: 보정 실행 전")

        if self.is_pdf_mode:
            try:
                bundle = self.doc_processor.load_document_bundle(
                    path, self.detector, self.sanitizer
                )
                self.doc_bundle = bundle
                self.pdf_pages = [u.before_image for u in bundle.pages]
                self.page_detections = {u.page_index: u.detection for u in bundle.pages}
                for warn_msg in bundle.warnings:
                    self.append_log(warn_msg, level="WARN")
                total_det = sum(len(u.detection.regions) for u in bundle.pages)
                self.append_log(
                    f"문서/압축파일 로컬 분석 완료: {to_safe_display_path(path)} "
                    f"(총 {len(bundle.pages)}단위, 민감 항목 {total_det}건)"
                )
            except DocumentProcessError as exc:
                self.doc_type_lbl.configure(text="미리보기 모드: 파일 로드 오류")
                self.append_log(f"문서 열기 안내: {exc}", level="WARN")
                self._update_pdf_nav_controls()
                self._show_regions_message(f"⚠️ 파일을 열 수 없습니다.\n{exc}\n\n다른 파일을 열어 주세요.")
                self._refresh_compare_views()
                self._refresh_sns_preview()
                return
            except Exception as exc:
                self.doc_type_lbl.configure(text="미리보기 모드: 파일 로드 오류")
                self.append_log(f"문서 처리 중 예외 발생: {exc}", level="ERROR")
                self._update_pdf_nav_controls()
                self._show_regions_message("⚠️ 문서 처리 중 오류가 발생했습니다. 보안 로그를 확인하세요.")
                self._refresh_compare_views()
                self._refresh_sns_preview()
                return
        else:
            self.doc_type_lbl.configure(text="미리보기 모드: 이미지")
            self.append_log(f"이미지 선택됨: {to_safe_display_path(path)}")

        self._update_pdf_nav_controls()
        self._run_detection_for_current_page()

    def _browse_external_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="분석할 이미지·문서·압축파일 선택 (100% 로컬 처리)",
            filetypes=[
                (
                    "지원하는 모든 파일",
                    "*.jpg *.jpeg *.png *.webp *.bmp *.pdf *.docx *.pptx *.txt *.md *.csv *.zip",
                ),
                ("이미지 파일", "*.jpg *.jpeg *.png *.webp *.bmp"),
                ("문서 파일 (PDF/Word/PPT/TXT/MD/CSV)", "*.pdf *.docx *.pptx *.txt *.md *.csv"),
                ("ZIP 압축파일", "*.zip"),
            ],
        )
        if not selected:
            return
        self._select_file(Path(selected))

    def _update_pdf_nav_controls(self) -> None:
        if not self.is_pdf_mode or not self.pdf_pages:
            self.prev_page_btn.configure(state="disabled")
            self.next_page_btn.configure(state="disabled")
            self.page_status_lbl.configure(text="페이지 - / -")
            return

        total = len(self.pdf_pages)
        cur = self.current_page_idx + 1
        self.page_status_lbl.configure(text=f"페이지 {cur} / {total}")
        self.prev_page_btn.configure(state="normal" if self.current_page_idx > 0 else "disabled")
        self.next_page_btn.configure(state="normal" if self.current_page_idx < total - 1 else "disabled")

    def _save_current_page_modes(self) -> None:
        if self.region_mode_vars:
            self.page_modes[self.current_page_idx] = {
                rid: var.get() for rid, var in self.region_mode_vars.items()
            }

    def _prev_pdf_page(self) -> None:
        if self.is_pdf_mode and self.current_page_idx > 0:
            self._save_current_page_modes()
            self.current_page_idx -= 1
            self._update_pdf_nav_controls()
            self._run_detection_for_current_page()

    def _next_pdf_page(self) -> None:
        if self.is_pdf_mode and self.current_page_idx < len(self.pdf_pages) - 1:
            self._save_current_page_modes()
            self.current_page_idx += 1
            self._update_pdf_nav_controls()
            self._run_detection_for_current_page()

    def _get_current_detection(self) -> DetectionResult | None:
        return self.page_detections.get(self.current_page_idx)

    def _run_detection_for_current_page(self) -> None:
        if self.current_file_path is None:
            self.append_log("먼저 좌측의 '파일 열기'로 분석할 파일을 선택하세요.", level="WARN")
            return

        if self.is_pdf_mode:
            if not self.pdf_pages or self.doc_bundle is None:
                return
            p_unit = self.doc_bundle.pages[self.current_page_idx]
            self.doc_type_lbl.configure(text=f"미리보기: {p_unit.title}")
            det = self.page_detections[self.current_page_idx]
            self.current_before_img = p_unit.before_image
            self.current_after_img = self.page_after_images.get(self.current_page_idx)
            self.append_log(
                f"[{p_unit.title}] 직접 {det.direct_pii_count}건, 맥락 {det.contextual_cue_count}건 표시"
            )
        else:
            det = self.detector.analyze_image(self.current_file_path)
            self.page_detections[0] = det
            before_img, _ = self.sanitizer.load_clean_image(self.current_file_path, det.regions)
            self.current_before_img = before_img
            self.current_after_img = self.page_after_images.get(0)
            self.append_log(
                f"탐지 완료 [{det.detection_mode}]: 총 {len(det.regions)}건 "
                f"(직접 개인정보 {det.direct_pii_count}건, 맥락 단서 {det.contextual_cue_count}건)"
            )
            for note in det.notes:
                self.append_log(note)

        self._populate_region_controls(det)
        self._refresh_compare_views()
        self._refresh_sns_preview()

    def _populate_region_controls(self, result: DetectionResult) -> None:
        for widget in self.regions_scroll.winfo_children():
            widget.destroy()
        self.region_mode_vars.clear()

        if not result.regions:
            empty_lbl = ctk.CTkLabel(
                self.regions_scroll,
                text="✅ 자동 탐지된 개인정보/위치 단서가 없습니다.\n추가 보호가 필요하면 상단 '+ 수동 추가' 버튼을 눌러 영역을 지정하세요.",
                font=ctk.CTkFont(size=11),
                text_color="gray",
                wraplength=310,
                justify="left",
                anchor="w",
            )
            empty_lbl.grid(row=0, column=0, sticky="ew", padx=8, pady=12)
            return

        saved_modes = self.page_modes.get(self.current_page_idx, {})

        for idx, region in enumerate(result.regions):
            item_card = ctk.CTkFrame(
                self.regions_scroll, fg_color=("gray94", "gray20"), corner_radius=8
            )
            item_card.grid(row=idx, column=0, sticky="ew", padx=2, pady=4)
            item_card.grid_columnconfigure(0, weight=1)

            cat_color = (
                ("#DC2626", "#F87171")
                if region.category == RiskCategory.DIRECT_PII
                else ("#D97706", "#FBBF24")
            )
            ctk.CTkLabel(
                item_card,
                text=f"#{idx + 1} [{region.category.value}] {region.label}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=cat_color,
                anchor="w",
            ).grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 1))

            x1, y1, x2, y2 = region.bbox.as_tuple()
            fb_tag = " | [폴백 안전모드]" if region.fallback_safe else ""
            ctk.CTkLabel(
                item_card,
                text=f"📍 영역: ({x1}, {y1})~({x2}, {y2}) | {region.risk_level.value.upper()}{fb_tag}",
                font=ctk.CTkFont(size=10),
                text_color="gray",
                anchor="w",
            ).grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 2))

            ctk.CTkLabel(
                item_card,
                text=region.reason,
                font=ctk.CTkFont(size=11),
                wraplength=320,
                justify="left",
                anchor="w",
            ).grid(row=2, column=0, sticky="ew", padx=8, pady=(0, 6))

            initial_mode = saved_modes.get(region.region_id, region.recommended_action)
            mode_var = ctk.StringVar(value=initial_mode)
            self.region_mode_vars[region.region_id] = mode_var

            ctk.CTkSegmentedButton(
                item_card,
                values=[
                    SanitizeMode.KEEP.value,
                    SanitizeMode.MOSAIC.value,
                    SanitizeMode.AI_REPLACE.value,
                ],
                variable=mode_var,
                font=ctk.CTkFont(size=11),
            ).grid(row=3, column=0, sticky="ew", padx=8, pady=(0, 8))

    def _apply_batch_preset(self, preset_key: str) -> None:
        """일괄 프리셋 버튼 동작: 전체 모자이크 / 직접 개인정보만 / 맥락적 위치 단서만 AI 자연 대체."""
        det = self._get_current_detection()
        if det is None or not self.region_mode_vars:
            self.append_log("프리셋을 적용할 탐지 결과가 없습니다.", level="WARN")
            return

        for region in det.regions:
            var = self.region_mode_vars.get(region.region_id)
            if var is None:
                continue
            if preset_key == "all_mosaic":
                var.set(SanitizeMode.MOSAIC.value)
            elif preset_key == "direct_only":
                var.set(
                    SanitizeMode.MOSAIC.value
                    if region.category == RiskCategory.DIRECT_PII
                    else SanitizeMode.KEEP.value
                )
            elif preset_key == "contextual_ai":
                var.set(
                    SanitizeMode.AI_REPLACE.value
                    if region.category == RiskCategory.CONTEXTUAL_CUE
                    else SanitizeMode.KEEP.value
                )

        self._save_current_page_modes()
        preset_names = {
            "all_mosaic": "전체 모자이크",
            "direct_only": "직접·얼굴만 가리기",
            "contextual_ai": "위치·배경만 AI 자연 대체",
        }
        self.append_log(f"일괄 프리셋 적용됨: [{preset_names.get(preset_key, preset_key)}]")

    def _on_scenario_mode_changed(self, selected: str) -> None:
        """3대 활용 시나리오(공문·문서 / SNS 단서 / 초상권(현장)) 전환 시 안내와 추천 보호 방식을 반영합니다."""
        guides = {
            "공문·문서": "공문·문서: 성명·주민/면허/계좌·주소·기간·직인·바코드 및 문서/ZIP 보호",
            "SNS 단서": "SNS 단서: 본인 얼굴 유지 + 간판·도로명·배경 등 위치 유추 단서 AI 대체",
            "초상권(현장)": "초상권(현장·행사): 현장스케치·사업단 후기 사진 내 다수 인물 얼굴 일괄 보호",
        }
        self.scenario_guide_lbl.configure(text=guides.get(selected, ""))

        det = self._get_current_detection()
        if det is not None and self.region_mode_vars:
            for region in det.regions:
                var = self.region_mode_vars.get(region.region_id)
                if var is None:
                    continue
                if selected == "공문·문서":
                    var.set(SanitizeMode.MOSAIC.value)
                elif selected == "SNS 단서":
                    if "본인 얼굴" in region.label:
                        var.set(SanitizeMode.KEEP.value)
                    elif region.category == RiskCategory.CONTEXTUAL_CUE or "행인" in region.label:
                        var.set(SanitizeMode.AI_REPLACE.value)
                elif selected == "초상권(현장)":
                    if "얼굴" in region.label:
                        var.set(SanitizeMode.MOSAIC.value)
            self._save_current_page_modes()
            self._refresh_sns_preview()

        self.append_log(f"활용 시나리오 전환: [{selected}]")

    def _open_manual_region_dialog(self) -> None:
        """자동 탐지가 놓친 영역을 사용자가 마우스 드래그로 직접 지정·추가하는 팝업 창."""
        det = self._get_current_detection()
        if det is None or self.current_before_img is None:
            self.append_log("먼저 파일을 열어 위험 요소 탐지를 실행하세요.", level="WARN")
            return

        dlg = ctk.CTkToplevel(self)
        dlg.withdraw()
        dlg.title("수동 보호 영역 추가 (마우스 드래그로 영역 지정)")
        dlg_w, dlg_h = 700, 580
        self.update_idletasks()
        px = self.winfo_rootx() + max(0, (self.winfo_width() - dlg_w) // 2)
        py = self.winfo_rooty() + max(0, (self.winfo_height() - dlg_h) // 2)
        dlg.geometry(f"{dlg_w}x{dlg_h}+{px}+{py}")
        dlg.transient(self)
        dlg.deiconify()
        dlg.grab_set()

        orig_w, orig_h = self.current_before_img.size
        max_cw, max_ch = 640, 380
        scale = min(max_cw / orig_w, max_ch / orig_h)
        disp_w, disp_h = max(1, int(orig_w * scale)), max(1, int(orig_h * scale))

        disp_img = self.current_before_img.resize((disp_w, disp_h), resample=Image.Resampling.BILINEAR)
        tk_photo = ImageTk.PhotoImage(disp_img)

        ctk.CTkLabel(
            dlg,
            text="아래 이미지에서 가릴 영역을 마우스로 드래그한 뒤 항목 정보를 입력해 추가하세요.",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(pady=(10, 6))

        canvas = tk.Canvas(dlg, width=disp_w, height=disp_h, cursor="crosshair", bg="#111827")
        canvas.pack(pady=4)
        canvas.create_image(0, 0, anchor="nw", image=tk_photo)
        canvas._photo_ref = tk_photo  # type: ignore[attr-defined]

        drag_state = {"x0": 0, "y0": 0, "x1": 0, "y1": 0, "rect_id": None}

        def on_press(event: tk.Event) -> None:
            drag_state["x0"] = max(0, min(disp_w, event.x))
            drag_state["y0"] = max(0, min(disp_h, event.y))
            drag_state["x1"] = drag_state["x0"]
            drag_state["y1"] = drag_state["y0"]
            if drag_state["rect_id"] is not None:
                canvas.delete(drag_state["rect_id"])
            drag_state["rect_id"] = canvas.create_rectangle(
                drag_state["x0"], drag_state["y0"], drag_state["x1"], drag_state["y1"],
                outline="#38BDF8", width=2,
            )

        def on_drag(event: tk.Event) -> None:
            drag_state["x1"] = max(0, min(disp_w, event.x))
            drag_state["y1"] = max(0, min(disp_h, event.y))
            if drag_state["rect_id"] is not None:
                canvas.coords(
                    drag_state["rect_id"],
                    drag_state["x0"], drag_state["y0"], drag_state["x1"], drag_state["y1"],
                )

        canvas.bind("<ButtonPress-1>", on_press)
        canvas.bind("<B1-Motion>", on_drag)

        form = ctk.CTkFrame(dlg, fg_color="transparent")
        form.pack(fill="x", padx=20, pady=8)
        form.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(form, text="항목명:").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        label_entry = ctk.CTkEntry(form, placeholder_text="예: 카페 상호 간판 / 운전면허번호")
        label_entry.grid(row=0, column=1, sticky="ew", pady=4)

        cat_var = ctk.StringVar(value=RiskCategory.CONTEXTUAL_CUE.value)
        ctk.CTkLabel(form, text="구분:").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        ctk.CTkSegmentedButton(
            form,
            values=[RiskCategory.DIRECT_PII.value, RiskCategory.CONTEXTUAL_CUE.value],
            variable=cat_var,
        ).grid(row=1, column=1, sticky="ew", pady=4)

        act_var = ctk.StringVar(value=SanitizeMode.AI_REPLACE.value)
        ctk.CTkLabel(form, text="보호 방식:").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=4)
        ctk.CTkSegmentedButton(
            form,
            values=[SanitizeMode.MOSAIC.value, SanitizeMode.AI_REPLACE.value],
            variable=act_var,
        ).grid(row=2, column=1, sticky="ew", pady=4)

        def confirm_add() -> None:
            dx1, dx2 = sorted((drag_state["x0"], drag_state["x1"]))
            dy1, dy2 = sorted((drag_state["y0"], drag_state["y1"]))
            if dx2 - dx1 < 6 or dy2 - dy1 < 6:
                self.append_log("수동 영역이 너무 작습니다. 이미지 위를 드래그해 주세요.", level="WARN")
                return

            px1 = max(0, min(orig_w - 2, int(round(dx1 / scale))))
            py1 = max(0, min(orig_h - 2, int(round(dy1 / scale))))
            px2 = max(px1 + 2, min(orig_w, int(round(dx2 / scale))))
            py2 = max(py1 + 2, min(orig_h, int(round(dy2 / scale))))

            new_id = f"manual_{len(det.regions) + 1:02d}"
            item_label = label_entry.get().strip() or f"수동 지정 영역 {len(det.regions) + 1}"
            category = (
                RiskCategory.DIRECT_PII
                if cat_var.get() == RiskCategory.DIRECT_PII.value
                else RiskCategory.CONTEXTUAL_CUE
            )
            new_region = DetectedRegion(
                region_id=new_id,
                label=item_label,
                category=category,
                risk_level=RiskLevel.HIGH,
                bbox=BoundingBox(px1, py1, px2, py2),
                reason="사용자가 직접 지정한 보호 영역입니다.",
                confidence=1.0,
                recommended_action=act_var.get(),
            )
            det.regions.append(new_region)
            self._save_current_page_modes()
            self.page_modes.setdefault(self.current_page_idx, {})[new_id] = act_var.get()
            self._populate_region_controls(det)
            self._refresh_compare_views()
            self.append_log(f"수동 영역 추가됨: [{item_label}] ({px1},{py1})~({px2},{py2})")
            dlg.destroy()

        ctk.CTkButton(
            dlg,
            text="✅ 영역 추가 완료",
            height=34,
            fg_color=("#16A34A", "#15803D"),
            command=confirm_add,
        ).pack(pady=(4, 12))

    def _run_sanitization(self) -> None:
        if self.current_file_path is None:
            self.append_log("먼저 이미지 또는 PDF 파일을 선택하세요.", level="WARN")
            return

        self._save_current_page_modes()

        if self.is_pdf_mode:
            self._sanitize_all_pdf_pages()
            return

        det = self._get_current_detection()
        if det is None:
            self.append_log("먼저 위험 요소 자동 탐지를 실행하세요.", level="WARN")
            return

        selected_modes = self.page_modes.get(0, {})
        try:
            san_result = self.sanitizer.sanitize(
                image_path=self.current_file_path,
                regions=det.regions,
                mode_by_region=selected_modes,
            )
            self.current_sanitize = san_result

            if not san_result.output_path.is_file():
                raise FileNotFoundError(f"저장된 결과 파일을 찾을 수 없습니다: {to_safe_display_path(san_result.output_path)}")

            with Image.open(san_result.output_path) as out_img:
                self.current_after_img = out_img.convert("RGB").copy()
            self.page_after_images[0] = self.current_after_img
        except Exception as exc:
            self.append_log(f"이미지 보정/로드 중 오류가 발생했습니다: {exc}", level="ERROR")
            return

        safe_out = to_safe_display_path(san_result.output_path)
        self.output_status_lbl.configure(text=f"저장 완료: {safe_out}")
        self._refresh_compare_views()
        self._refresh_sns_preview()

        self.append_log(
            f"이미지 보정 저장 완료 -> {safe_out} "
            f"(모자이크 {san_result.mosaic_count}건, AI 대체 {san_result.ai_replaced_count}건, "
            f"원본 유지 {san_result.kept_count}건)"
        )
        for note in san_result.notes:
            self.append_log(note)

    def _sanitize_all_pdf_pages(self) -> None:
        """다중 문서(.pdf/.docx/.pptx/.txt/.md/.csv/.zip) 전체 항목을 로컬 비식별화해 outputs/에 저장합니다."""
        if not self.pdf_pages or self.current_file_path is None or self.doc_bundle is None:
            self.append_log("유효한 문서 데이터가 로드되지 않았습니다.", level="WARN")
            return

        try:
            out_doc_path, after_imgs, total_mosaic, total_ai, total_kept = (
                self.doc_processor.export_sanitized_bundle(
                    bundle=self.doc_bundle,
                    page_modes=self.page_modes,
                    detector=self.detector,
                    sanitizer=self.sanitizer,
                )
            )
        except Exception as exc:
            self.append_log(f"문서 보정 저장 중 오류가 발생했습니다: {exc}", level="ERROR")
            return

        for idx, out_im in enumerate(after_imgs):
            self.page_after_images[idx] = out_im

        self.last_saved_pdf_path = out_doc_path
        self.current_after_img = self.page_after_images.get(self.current_page_idx)

        safe_out = to_safe_display_path(out_doc_path)
        self.output_status_lbl.configure(text=f"문서 저장 완료: {safe_out}")
        self._refresh_compare_views()
        self._refresh_sns_preview()

        self.append_log(
            f"보안 문서/압축 저장 완료 ({len(after_imgs)}단위) -> {safe_out} "
            f"(모자이크 {total_mosaic}건, AI 대체 {total_ai}건, 원본 유지 {total_kept}건)"
        )

    def _draw_bbox_overlay(self, img: Image.Image, detection: DetectionResult) -> Image.Image:
        annotated = img.copy()
        draw = ImageDraw.Draw(annotated)
        for idx, region in enumerate(detection.regions, start=1):
            x1, y1, x2, y2 = region.bbox.as_tuple()
            color = (220, 38, 38) if region.category == RiskCategory.DIRECT_PII else (217, 119, 6)
            draw.rectangle([x1, y1, x2, y2], outline=color, width=3)
            tag = f"#{idx}"
            tag_y = max(0, y1 - 16)
            draw.rectangle([x1, tag_y, x1 + 26, tag_y + 16], fill=color)
            draw.text((x1 + 4, tag_y + 2), tag, fill=(255, 255, 255))
        return annotated

    @staticmethod
    def _fit_preview_size(img: Image.Image, max_w: int = 340, max_h: int = 260) -> tuple[int, int]:
        iw, ih = img.size
        if iw <= 0 or ih <= 0:
            return (max_w, max_h)
        scale = min(max_w / iw, max_h / ih)
        return (max(1, int(iw * scale)), max(1, int(ih * scale)))

    def _refresh_compare_views(self) -> None:
        det = self._get_current_detection()

        if self.current_before_img is not None:
            try:
                display_before = self.current_before_img.copy()
                if self.show_bbox_var.get() and det is not None:
                    display_before = self._draw_bbox_overlay(display_before, det)
                new_before = ctk.CTkImage(
                    light_image=display_before,
                    dark_image=display_before,
                    size=self._fit_preview_size(display_before, 340, 260),
                )
                self.orig_preview_lbl.configure(image=new_before, text="")
                self._before_ctk_img = new_before
            except Exception as exc:
                self.append_log(f"원본 미리보기 갱신 오류: {exc}", level="WARN")
        else:
            try:
                self.orig_preview_lbl.configure(image="", text=EMPTY_GUIDE_TEXT)
            except Exception:
                pass
            self._before_ctk_img = None

        if self.current_after_img is not None:
            try:
                display_after = self.current_after_img.copy()
                new_after = ctk.CTkImage(
                    light_image=display_after,
                    dark_image=display_after,
                    size=self._fit_preview_size(display_after, 340, 260),
                )
                self.sanitized_preview_lbl.configure(image=new_after, text="")
                self._after_ctk_img = new_after
            except Exception as exc:
                self.append_log(f"보정 미리보기 갱신 오류: {exc}", level="WARN")
        else:
            try:
                self.sanitized_preview_lbl.configure(image="", text="보정을 실행하면 결과가 여기에 표시됩니다.")
            except Exception:
                pass
            self._after_ctk_img = None

    def _refresh_sns_preview(self) -> None:
        det = self._get_current_detection()
        applied_override = (
            self.page_modes.get(self.current_page_idx)
            if self.current_after_img is not None
            else None
        )
        post = build_sns_post_data(
            det,
            self.current_sanitize,
            applied_modes_override=applied_override,
            active_scenario_hint=self.scenario_var.get(),
        )
        self.sns_preview_frame.update_preview(
            before_image=self.current_before_img,
            after_image=self.current_after_img,
            post=post,
        )


def main() -> None:
    app = PrivacyGuardApp()
    app.mainloop()


if __name__ == "__main__":
    main()
