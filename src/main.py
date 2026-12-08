"""
main.py - Privacy Guard AI 1단계 프로토타입 CustomTkinter 데스크톱 GUI

구성:
    - 창 크기: 1150x760
    - 좌측 패널: `test_samples/` 5종 빠른 선택 버튼, 외부 이미지 열기, 위험 요소 탐지,
      탐지 항목별(`직접 개인정보` vs `맥락적 위치/학교 단서`) 선택 컨트롤(`원본 유지`/`모자이크`/`AI 자연 대체`), 보정 실행
    - 우측 메인: [원본 vs 보정 비교] 탭, [실제 SNS 피드 시연] 탭
    - 하단 패널: 개인 경로/API 키가 마스킹되는 안전 로그 콘솔
"""

from __future__ import annotations

import sys
from pathlib import Path
from tkinter import filedialog
from typing import Any

import customtkinter as ctk
from PIL import Image, ImageDraw

# `python src/main.py` 직접 실행 시에도 `src.*` 임포트가 동작하도록 루트 경로 추가
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.detector import DetectionResult, PrivacyDetector, RiskCategory
from src.sanitizer import ImageSanitizer, SanitizeMode, SanitizeResult
from src.security_manager import (
    TEST_SAMPLES_DIR,
    ensure_isolated_dirs,
    safe_log,
    to_safe_display_path,
    verify_gitignore_security,
)
from src.sns_preview import SNSFeedPreviewFrame, build_sns_post_data


QUICK_SAMPLES: tuple[tuple[str, str], ...] = (
    ("01 대학 재학 증명서", "01_university_certificate.jpg"),
    ("02 통장사본", "02_bankbook_copy.jpg"),
    ("03 주민등록증", "03_id_card.jpg"),
    ("04 운전면허증", "04_driver_license.jpg"),
    ("05 간판 셀카", "05_selfie_with_signboard.jpg"),
)


class PrivacyGuardApp(ctk.CTk):
    """Privacy Guard AI 1단계 프로토타입 메인 데스크톱 애플리케이션."""

    def __init__(self) -> None:
        super().__init__()
        ensure_isolated_dirs()

        self.title("Privacy Guard AI - SNS 업로드 전 프라이버시 보안 프로토타입")
        self.geometry("1150x760")
        self.minsize(1050, 700)

        ctk.set_appearance_mode("System")
        ctk.set_default_color_theme("blue")

        self.detector = PrivacyDetector()
        self.sanitizer = ImageSanitizer()

        self.current_image_path: Path | None = None
        self.current_detection: DetectionResult | None = None
        self.current_sanitize: SanitizeResult | None = None
        self.current_before_img: Image.Image | None = None
        self.current_after_img: Image.Image | None = None

        self.region_mode_vars: dict[str, ctk.StringVar] = {}
        self._compare_img_refs: list[ctk.CTkImage] = []
        self.show_bbox_var = ctk.BooleanVar(value=True)

        self._build_ui()
        self._startup_security_check()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=380)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0, minsize=135)

        # === 좌측 제어 패널 ===
        left_frame = ctk.CTkFrame(self, width=380, corner_radius=10)
        left_frame.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=(12, 6))
        left_frame.grid_propagate(False)
        left_frame.grid_columnconfigure(0, weight=1)
        left_frame.grid_rowconfigure(4, weight=1)

        title_lbl = ctk.CTkLabel(
            left_frame,
            text="🛡️ Privacy Guard AI",
            font=ctk.CTkFont(size=18, weight="bold"),
            anchor="w",
        )
        title_lbl.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 4))

        # 1) 테스트 샘플 빠른 선택 (5종) + 외부 파일 열기
        sample_box = ctk.CTkFrame(left_frame, fg_color=("gray92", "gray18"), corner_radius=8)
        sample_box.grid(row=1, column=0, sticky="ew", padx=12, pady=6)
        sample_box.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkLabel(
            sample_box,
            text="1. 시나리오 샘플 / 이미지 선택",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, sticky="ew", padx=10, pady=(8, 4))

        for idx, (label, filename) in enumerate(QUICK_SAMPLES):
            r = 1 + (idx // 2)
            c = idx % 2
            btn = ctk.CTkButton(
                sample_box,
                text=label,
                height=28,
                font=ctk.CTkFont(size=11),
                command=lambda fn=filename: self._select_sample_file(TEST_SAMPLES_DIR / fn),
            )
            btn.grid(row=r, column=c, sticky="ew", padx=6, pady=3)

        browse_btn = ctk.CTkButton(
            sample_box,
            text="📂 외부 이미지 열기",
            height=28,
            fg_color=("gray75", "gray30"),
            hover_color=("gray65", "gray38"),
            font=ctk.CTkFont(size=11),
            command=self._browse_external_image,
        )
        browse_btn.grid(row=3, column=1, sticky="ew", padx=6, pady=(3, 8))

        self.selected_file_lbl = ctk.CTkLabel(
            left_frame,
            text="선택된 파일: 없음",
            font=ctk.CTkFont(size=11),
            text_color="gray",
            anchor="w",
        )
        self.selected_file_lbl.grid(row=2, column=0, sticky="ew", padx=14, pady=(2, 4))

        # 2) 자동 탐지 버튼
        self.detect_btn = ctk.CTkButton(
            left_frame,
            text="🔍 위험 요소 자동 탐지 실행",
            height=34,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._run_detection,
        )
        self.detect_btn.grid(row=3, column=0, sticky="ew", padx=12, pady=4)

        # 3) 탐지 영역별 선택 스크롤 프레임
        self.regions_scroll = ctk.CTkScrollableFrame(
            left_frame,
            label_text="2. 탐지된 위험 요소 (항목별 보호 방식 선택)",
            label_font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.regions_scroll.grid(row=4, column=0, sticky="nsew", padx=12, pady=6)
        self.regions_scroll.grid_columnconfigure(0, weight=1)

        # 4) 보정 실행 버튼
        self.sanitize_btn = ctk.CTkButton(
            left_frame,
            text="✨ 선택 보정 실행 및 저장",
            height=36,
            fg_color=("#16A34A", "#15803D"),
            hover_color=("#15803D", "#166534"),
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._run_sanitization,
        )
        self.sanitize_btn.grid(row=5, column=0, sticky="ew", padx=12, pady=(4, 12))

        # === 우측 메인 비교 & SNS 피드 시연 탭 ===
        right_frame = ctk.CTkFrame(self, corner_radius=10)
        right_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=(12, 6))
        right_frame.grid_columnconfigure(0, weight=1)
        right_frame.grid_rowconfigure(0, weight=1)

        self.tabview = ctk.CTkTabview(right_frame)
        self.tabview.grid(row=0, column=0, sticky="nsew", padx=10, pady=8)

        self.compare_tab = self.tabview.add("원본 vs 보정 비교")
        self.sns_tab = self.tabview.add("실제 SNS 피드 시연")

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

        self.log_box = ctk.CTkTextbox(log_frame, height=96, font=ctk.CTkFont(size=11))
        self.log_box.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 8))
        self.log_box.configure(state="disabled")

    def _build_compare_tab(self) -> None:
        self.compare_tab.grid_columnconfigure((0, 1), weight=1)
        self.compare_tab.grid_rowconfigure(1, weight=1)

        # 상단 컨트롤 바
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

        # 좌측 원본 / 우측 보정 이미지 카드
        self.orig_preview_lbl = ctk.CTkLabel(
            self.compare_tab,
            text="원본 이미지가 여기에 표시됩니다.",
            fg_color=("#F3F4F6", "#1F2937"),
            corner_radius=10,
        )
        self.orig_preview_lbl.grid(row=1, column=0, sticky="nsew", padx=6, pady=4)

        self.sanitized_preview_lbl = ctk.CTkLabel(
            self.compare_tab,
            text="보정 완료 이미지가 여기에 표시됩니다.",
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

        mode_hint = "Gemini Vision API 활성화" if self.detector.gemini_api_key else "시나리오 폴백 탐지 모드 (API 키 미설정)"
        self.append_log(f"탐지 엔진 상태: {mode_hint}")

    def _select_sample_file(self, path: Path) -> None:
        self.current_image_path = path
        self.current_detection = None
        self.current_sanitize = None
        self.current_after_img = None
        self.selected_file_lbl.configure(text=f"선택된 파일: {to_safe_display_path(path)}")
        self.append_log(f"샘플 선택됨: {to_safe_display_path(path)}")
        self._run_detection()

    def _browse_external_image(self) -> None:
        selected = filedialog.askopenfilename(
            title="분석할 이미지 선택",
            filetypes=[("Image Files", "*.jpg *.jpeg *.png *.webp *.bmp")],
        )
        if not selected:
            return
        self._select_sample_file(Path(selected))

    def _run_detection(self) -> None:
        if self.current_image_path is None:
            self.append_log("먼저 좌측에서 샘플 또는 이미지 파일을 선택하세요.", level="WARN")
            return

        result = self.detector.analyze_image(self.current_image_path)
        self.current_detection = result
        self.current_sanitize = None
        self.current_after_img = None

        # 원본 미리보기 이미지 로드 (0-byte 플레이스홀더면 합성 이미지 생성)
        before_img, _ = self.sanitizer.load_clean_image(self.current_image_path, result.regions)
        self.current_before_img = before_img

        self._populate_region_controls(result)
        self._refresh_compare_views()
        self._refresh_sns_preview()

        self.append_log(
            f"탐지 완료 [{result.detection_mode}]: 총 {len(result.regions)}건 "
            f"(직접 개인정보 {result.direct_pii_count}건, 맥락 단서 {result.contextual_cue_count}건)"
        )
        for note in result.notes:
            self.append_log(note)

    def _populate_region_controls(self, result: DetectionResult) -> None:
        for widget in self.regions_scroll.winfo_children():
            widget.destroy()
        self.region_mode_vars.clear()

        for idx, region in enumerate(result.regions):
            item_card = ctk.CTkFrame(
                self.regions_scroll, fg_color=("gray94", "gray20"), corner_radius=8
            )
            item_card.grid(row=idx, column=0, sticky="ew", padx=2, pady=4)
            item_card.grid_columnconfigure(0, weight=1)

            cat_color = ("#DC2626", "#F87171") if region.category == RiskCategory.DIRECT_PII else ("#D97706", "#FBBF24")
            header_lbl = ctk.CTkLabel(
                item_card,
                text=f"[{region.category.value}] {region.label}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=cat_color,
                anchor="w",
            )
            header_lbl.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 2))

            reason_lbl = ctk.CTkLabel(
                item_card,
                text=region.reason,
                font=ctk.CTkFont(size=11),
                wraplength=310,
                justify="left",
                anchor="w",
            )
            reason_lbl.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 6))

            mode_var = ctk.StringVar(value=region.recommended_action)
            self.region_mode_vars[region.region_id] = mode_var

            seg_btn = ctk.CTkSegmentedButton(
                item_card,
                values=[SanitizeMode.KEEP.value, SanitizeMode.MOSAIC.value, SanitizeMode.AI_REPLACE.value],
                variable=mode_var,
                font=ctk.CTkFont(size=11),
            )
            seg_btn.grid(row=2, column=0, sticky="ew", padx=8, pady=(0, 8))

    def _run_sanitization(self) -> None:
        if self.current_image_path is None or self.current_detection is None:
            self.append_log("먼저 위험 요소 자동 탐지를 실행하세요.", level="WARN")
            return

        selected_modes = {rid: var.get() for rid, var in self.region_mode_vars.items()}
        san_result = self.sanitizer.sanitize(
            image_path=self.current_image_path,
            regions=self.current_detection.regions,
            mode_by_region=selected_modes,
        )
        self.current_sanitize = san_result

        with Image.open(san_result.output_path) as out_img:
            self.current_after_img = out_img.convert("RGB").copy()

        safe_out = to_safe_display_path(san_result.output_path)
        self.output_status_lbl.configure(text=f"저장 완료: {safe_out}")
        self._refresh_compare_views()
        self._refresh_sns_preview()

        self.append_log(
            f"보정 저장 완료 -> {safe_out} "
            f"(모자이크 {san_result.mosaic_count}건, AI 대체 {san_result.ai_replaced_count}건, "
            f"원본 유지 {san_result.kept_count}건)"
        )
        for note in san_result.notes:
            self.append_log(note)

    def _draw_bbox_overlay(self, img: Image.Image, detection: DetectionResult) -> Image.Image:
        annotated = img.copy()
        draw = ImageDraw.Draw(annotated)
        for region in detection.regions:
            x1, y1, x2, y2 = region.bbox.as_tuple()
            color = (220, 38, 38) if region.category == RiskCategory.DIRECT_PII else (217, 119, 6)
            draw.rectangle([x1, y1, x2, y2], outline=color, width=3)
        return annotated

    def _refresh_compare_views(self) -> None:
        self._compare_img_refs.clear()

        if self.current_before_img is not None:
            display_before = self.current_before_img
            if self.show_bbox_var.get() and self.current_detection is not None:
                display_before = self._draw_bbox_overlay(display_before, self.current_detection)
            ctk_before = ctk.CTkImage(light_image=display_before, dark_image=display_before, size=(340, 260))
            self._compare_img_refs.append(ctk_before)
            self.orig_preview_lbl.configure(image=ctk_before, text="")
        else:
            self.orig_preview_lbl.configure(image=None, text="원본 이미지가 여기에 표시됩니다.")

        if self.current_after_img is not None:
            ctk_after = ctk.CTkImage(
                light_image=self.current_after_img, dark_image=self.current_after_img, size=(340, 260)
            )
            self._compare_img_refs.append(ctk_after)
            self.sanitized_preview_lbl.configure(image=ctk_after, text="")
        else:
            self.sanitized_preview_lbl.configure(image=None, text="보정 완료 이미지가 여기에 표시됩니다.")

    def _refresh_sns_preview(self) -> None:
        post = build_sns_post_data(self.current_detection, self.current_sanitize)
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
