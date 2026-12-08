"""
sanitizer.py - 선택적 모자이크(픽셀화/블러) 및 고도화된 AI 자연 대체 모듈 (2단계)

역할:
    1. 탐지된 위험 영역(`DetectedRegion`)별로 `원본 유지`, `모자이크`, `AI 자연 대체`를 수행
    2. 일반 이미지 파일뿐 아니라 PDF에서 렌더링된 `PIL.Image` 페이지 객체도 직접 보정(`sanitize_pil_image`)
    3. `AI 자연 대체`: 외부 생성형 인페인팅 API 훅과 함께, 주변 상하좌우 경계 색감·조명 그라데이션·
       미세 질감(Grain) 및 소프트 페더링 알파 마스크를 결합해 단순 모자이크 대비 시각적 위화감을 크게 낮춤
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageOps, ImageStat

from src.detector import DetectedRegion, RiskCategory
from src.security_manager import (
    AI_REPLACED_OUTPUT_DIR,
    MASKED_OUTPUT_DIR,
    ensure_isolated_dirs,
    load_api_keys,
)


class SanitizeMode(str, Enum):
    """영역별 사용자 선택 보호 모드."""

    KEEP = "원본 유지"
    MOSAIC = "모자이크"
    AI_REPLACE = "AI 자연 대체"


@dataclass
class SanitizeResult:
    """비식별화 보정 완료 결과 정보."""

    original_path: Path
    output_path: Path
    applied_modes: dict[str, str]
    mosaic_count: int
    ai_replaced_count: int
    kept_count: int
    exif_stripped: bool = True
    used_external_ai_api: bool = False
    notes: list[str] = field(default_factory=list)


def create_placeholder_preview_image(
    sample_path: Path,
    regions: list[DetectedRegion],
    size: tuple[int, int] = (800, 600),
) -> Image.Image:
    """
    `test_samples/` 파일이 0-byte 플레이스홀더일 때, 시연·테스트가 바로 동작하도록
    시나리오별 합성 미리보기 캔버스 이미지를 생성합니다.
    """
    w, h = size
    name = sample_path.name.lower()

    if "05_selfie" in name or "signboard" in name:
        bg_color = (224, 232, 240)
        title = "Scenario 05: Street Selfie with Signboard"
    elif "01_university" in name:
        bg_color = (244, 246, 250)
        title = "Scenario 01: University Enrollment Certificate"
    elif "02_bankbook" in name:
        bg_color = (238, 244, 238)
        title = "Scenario 02: Bankbook Copy"
    elif "03_id_card" in name:
        bg_color = (242, 238, 244)
        title = "Scenario 03: Resident ID Card"
    elif "04_driver" in name:
        bg_color = (236, 241, 246)
        title = "Scenario 04: Driver's License"
    else:
        bg_color = (240, 240, 242)
        title = f"Sample Preview: {sample_path.name}"

    img = Image.new("RGB", (w, h), bg_color)
    draw = ImageDraw.Draw(img)

    draw.rectangle([24, 24, w - 24, h - 24], outline=(180, 190, 205), width=2)
    draw.text((40, 36), f"[Synthetic Sample Preview] {title}", fill=(55, 65, 81))

    for region in regions:
        x1, y1, x2, y2 = region.bbox.as_tuple()
        if region.category == RiskCategory.DIRECT_PII:
            fill_col = (254, 226, 226)
            border_col = (220, 38, 38)
        else:
            fill_col = (254, 243, 199)
            border_col = (217, 119, 6)

        draw.rectangle([x1, y1, x2, y2], fill=fill_col, outline=border_col, width=2)
        for py in range(y1 + 8, y2 - 6, 14):
            draw.line([(x1 + 10, py), (max(x1 + 12, x2 - 10), py)], fill=border_col, width=2)
        draw.text((x1 + 10, y1 + 8), f"{region.label}", fill=(31, 41, 55))

    return img


def sanitize_text_span(original_value: str, label: str, mode: str | SanitizeMode) -> str:
    """
    문서(.docx/.pptx/.txt/.md/.csv) 내 민감 텍스트 조각을 선택된 모드에 맞게 로컬 비식별화합니다.
    - `원본 유지`: 원문 그대로 유지
    - `모자이크`: 글자 길이/형식에 맞춘 블록 마스킹(`███`, `******`)
    - `AI 자연 대체`: 문맥과 문서 레이아웃을 해치지 않는 자연스러운 가상/가명 데이터로 치환
    """
    norm = ImageSanitizer._normalize_mode(mode)
    if norm == SanitizeMode.KEEP:
        return original_value

    if norm == SanitizeMode.MOSAIC:
        # 하이픈/공백 구분자는 유지하고 문자/숫자를 블록 문자로 가려 가독성과 보안 동시 확보
        masked_chars = [ch if ch in ("-", " ", "@", ".") else "█" for ch in original_value]
        res = "".join(masked_chars)
        return res if "█" in res else ("█" * max(4, len(original_value)))

    # AI 자연 대체 (문맥 보존형 가상/가명 데이터 치환)
    lbl = label.lower()
    if "주민등록" in lbl:
        return "990101-*******"
    if "면허" in lbl:
        return "11-00-000000-00"
    if "계좌" in lbl or "금융번호" in lbl:
        return "000-0000-0000-00"
    if "휴대전화" in lbl or "연락처" in lbl:
        return "010-0000-0000"
    if "전화번호" in lbl:
        return "02-000-0000"
    if "이메일" in lbl:
        return "privacy_user@example.com"
    if "성명" in lbl or "예금주" in lbl:
        return "Hong Gil-dong" if original_value.isascii() else "홍길동"
    if "생년월일" in lbl:
        return "2000.01.01"
    if "학번" in lbl or "사번" in lbl or "식별번호" in lbl:
        return "ID-20260000"
    if "문서" in lbl or "발급번호" in lbl:
        return "DOC-0000-0000"
    if "주소" in lbl:
        return "서울특별시 중구 세종대로 110 (가상주소)"
    if "기간" in lbl or "발급일" in lbl:
        return "2026.01.01 ~ 2026.12.31" if ("~" in original_value or "-" in original_value[5:]) else "2026.01.01"
    if "금액" in lbl or "잔액" in lbl:
        return "000,000원"
    if "학교" in lbl or "학과" in lbl:
        return "한국대학교 미래학부"
    if "은행" in lbl or "지점" in lbl or "기관" in lbl:
        return "한국은행 중앙지점"
    return "[비식별 대체 항목]"


class ImageSanitizer:
    """선택적 모자이크 및 고도화된 AI 자연 대체 이미지 보정기."""

    def __init__(self, mosaic_block_size: int = 16) -> None:
        self.mosaic_block_size = max(6, mosaic_block_size)
        keys = load_api_keys()
        self.gemini_api_key = keys.get("gemini_api_key")
        self.openai_api_key = keys.get("openai_api_key")

    @staticmethod
    def _normalize_mode(raw_mode: str | SanitizeMode) -> SanitizeMode:
        if isinstance(raw_mode, SanitizeMode):
            return raw_mode
        val = str(raw_mode).strip().lower()
        if val in ("원본 유지", "keep", "original"):
            return SanitizeMode.KEEP
        if val in ("ai 자연 대체", "ai 대체", "ai_replace", "ai"):
            return SanitizeMode.AI_REPLACE
        return SanitizeMode.MOSAIC

    def load_clean_image(
        self, image_path: str | Path, regions: list[DetectedRegion] | None = None
    ) -> tuple[Image.Image, bool]:
        """
        원본 이미지를 로드하고 EXIF를 제거한 RGB 이미지를 반환합니다.
        파일이 0-byte 플레이스홀더면 합성 미리보기 이미지를 생성합니다.
        """
        path = Path(image_path)
        if path.is_file() and path.stat().st_size > 0:
            try:
                with Image.open(path) as raw_src:
                    src = ImageOps.exif_transpose(raw_src)
                    rgb = Image.new("RGB", src.size)
                    rgb.paste(src.convert("RGB"))
                    return rgb, False
            except Exception:
                pass

        placeholder = create_placeholder_preview_image(path, regions or [])
        return placeholder, True

    @staticmethod
    def _clamp_region_box(image: Image.Image, region: DetectedRegion) -> tuple[int, int, int, int]:
        img_w, img_h = image.size
        x1, y1, x2, y2 = region.bbox.as_tuple()
        cx1 = max(0, min(max(0, img_w - 2), x1))
        cy1 = max(0, min(max(0, img_h - 2), y1))
        cx2 = max(cx1 + 2, min(img_w, x2))
        cy2 = max(cy1 + 2, min(img_h, y2))
        return (cx1, cy1, cx2, cy2)

    def apply_mosaic(
        self, image: Image.Image, region: DetectedRegion, block_size: int | None = None
    ) -> Image.Image:
        """선택 영역 내부를 해상도 비례 블록 모자이크 처리하고 모서리 경계를 깔끔하게 마감합니다."""
        x1, y1, x2, y2 = self._clamp_region_box(image, region)
        w = max(2, x2 - x1)
        h = max(2, y2 - y1)
        base_block = block_size or self.mosaic_block_size
        effective_block = max(base_block, min(w, h) // 10)

        crop = image.crop((x1, y1, x2, y2))
        small_w = max(2, min(12, w // effective_block))
        small_h = max(2, min(12, h // effective_block))
        pixelated = crop.resize((small_w, small_h), resample=Image.Resampling.BILINEAR)
        pixelated = pixelated.resize((w, h), resample=Image.Resampling.NEAREST)
        pixelated = pixelated.filter(ImageFilter.GaussianBlur(radius=1.8))

        # 중심부는 100% 불투명하게 가리고 라운드 모서리 최외곽 1.5px만 부드럽게 안티앨리어싱 마감
        mask = Image.new("L", (w, h), 0)
        m_draw = ImageDraw.Draw(mask)
        corner_r = min(6, w // 5, h // 5)
        m_draw.rounded_rectangle([0, 0, w - 1, h - 1], radius=corner_r, fill=255)
        if w > 12 and h > 12:
            mask = mask.filter(ImageFilter.GaussianBlur(radius=0.7))

        result = image.copy()
        result.paste(pixelated, (x1, y1), mask=mask)
        return result

    def _call_ai_inpainting_hook(
        self, image: Image.Image, region: DetectedRegion
    ) -> Image.Image | None:
        """
        외부 생성형 AI 인페인팅 API(Gemini Imagen / OpenAI Images Edit / Stability) 연동 훅.
        """
        _ = (image, region)
        return None

    def _sample_edge_color(self, image: Image.Image, box: tuple[int, int, int, int]) -> tuple[int, int, int]:
        """지정된 영역의 평균 RGB 색상을 안전하게 추출합니다."""
        x1, y1, x2, y2 = box
        if x2 <= x1 or y2 <= y1:
            return (210, 215, 222)
        crop = image.crop((x1, y1, x2, y2))
        stat = ImageStat.Stat(crop)
        return tuple(int(c) for c in stat.mean[:3])  # type: ignore[return-value]

    def apply_ai_natural_replace(
        self, image: Image.Image, region: DetectedRegion
    ) -> tuple[Image.Image, bool]:
        """
        선택 영역을 주변 배경 색감·조명 방향·질감과 자연스럽게 어우러지도록 대체합니다.
        - 원본 민감 영역 `(x1, y1, x2, y2)` 내부는 100% 불투명하게 완전히 덮어 글자 비침을 차단하고,
          바깥쪽으로 확장한 경계 여백(`margin`) 구간에서만 소프트 페더링 블렌딩을 수행해 사각 경계선을 없앱니다.
        """
        hook_result = self._call_ai_inpainting_hook(image, region)
        if hook_result is not None:
            return hook_result, True

        x1, y1, x2, y2 = self._clamp_region_box(image, region)
        core_w = max(2, x2 - x1)
        core_h = max(2, y2 - y1)
        img_w, img_h = image.size

        # 바깥쪽 블렌딩 마진 (원본 텍스트 영역 바깥에서 자연스럽게 스며들도록 확장)
        margin = max(4, min(12, min(core_w, core_h) // 5))
        ex1 = max(0, x1 - margin)
        ey1 = max(0, y1 - margin)
        ex2 = min(img_w, x2 + margin)
        ey2 = min(img_h, y2 + margin)
        ew = max(2, ex2 - ex1)
        eh = max(2, ey2 - ey1)

        band = 12
        # 확장 영역 바깥쪽 상·하·좌·우 8분할 주변 색상 샘플링 (3x3 그리드로 정밀 조명 보간)
        mx = (ex1 + ex2) // 2
        my = (ey1 + ey2) // 2
        tl_c = self._sample_edge_color(image, (ex1, max(0, ey1 - band), mx, max(1, ey1)))
        tr_c = self._sample_edge_color(image, (mx, max(0, ey1 - band), ex2, max(1, ey1)))
        bl_c = self._sample_edge_color(image, (ex1, min(img_h - 1, ey2), mx, min(img_h, ey2 + band)))
        br_c = self._sample_edge_color(image, (mx, min(img_h - 1, ey2), ex2, min(img_h, ey2 + band)))
        lc = self._sample_edge_color(image, (max(0, ex1 - band), ey1, max(1, ex1), ey2))
        rc = self._sample_edge_color(image, (min(img_w - 1, ex2), ey1, min(img_w, ex2 + band), ey2))

        c00 = tuple((tl_c[i] + lc[i]) // 2 for i in range(3))
        c10 = tuple((tl_c[i] + tr_c[i]) // 2 for i in range(3))
        c20 = tuple((tr_c[i] + rc[i]) // 2 for i in range(3))
        c01 = lc
        c11 = tuple((c10[i] + bl_c[i] + br_c[i] + lc[i] + rc[i]) // 5 for i in range(3))
        c21 = rc
        c02 = tuple((bl_c[i] + lc[i]) // 2 for i in range(3))
        c12 = tuple((bl_c[i] + br_c[i]) // 2 for i in range(3))
        c22 = tuple((br_c[i] + rc[i]) // 2 for i in range(3))

        grid3 = Image.new("RGB", (3, 3))
        for gx, gy, col in (
            (0, 0, c00), (1, 0, c10), (2, 0, c20),
            (0, 1, c01), (1, 1, c11), (2, 1, c21),
            (0, 2, c02), (1, 2, c12), (2, 2, c22),
        ):
            grid3.putpixel((gx, gy), col)
        grad_patch = grid3.resize((ew, eh), resample=Image.Resampling.BICUBIC)

        # 미세한 유기적 배경 질감(Grain) 결합
        noise_l = Image.effect_noise((ew, eh), sigma=4.5)
        noise_rgb = Image.merge("RGB", (noise_l, noise_l, noise_l))
        synth_patch = Image.blend(grad_patch, noise_rgb, alpha=0.05).filter(
            ImageFilter.GaussianBlur(radius=1.2)
        )

        # 페더링 마스크: 확장 패치 전체에 둥근 사각형을 그린 뒤 가우시안 블러 후 중심 코어는 255로 고정
        mask = Image.new("L", (ew, eh), 0)
        m_draw = ImageDraw.Draw(mask)
        inset = max(1, margin // 2)
        m_draw.rounded_rectangle(
            [inset, inset, max(inset + 1, ew - 1 - inset), max(inset + 1, eh - 1 - inset)],
            radius=max(4, margin),
            fill=255,
        )
        mask = mask.filter(ImageFilter.GaussianBlur(radius=max(1.5, margin * 0.45)))

        # 원본 민감 영역(core) 내부는 글자가 절대 비치지 않도록 불투명도 255 보장
        cx1 = x1 - ex1
        cy1 = y1 - ey1
        cx2 = cx1 + core_w
        cy2 = cy1 + core_h
        core_draw = ImageDraw.Draw(mask)
        core_draw.rounded_rectangle(
            [cx1, cy1, max(cx1 + 1, cx2 - 1), max(cy1 + 1, cy2 - 1)],
            radius=min(6, core_w // 5, core_h // 5),
            fill=255,
        )

        result = image.copy()
        result.paste(synth_patch, (ex1, ey1), mask=mask)
        return result, False

    def sanitize_pil_image(
        self,
        image: Image.Image,
        regions: list[DetectedRegion],
        mode_by_region: dict[str, str | SanitizeMode],
    ) -> tuple[Image.Image, dict[str, str], int, int, int, bool]:
        """
        메모리 상의 `PIL.Image`(예: PDF 페이지 이미지)를 보정해 새 `PIL.Image`와 통계를 반환합니다.
        """
        working_img = image.convert("RGB").copy()
        applied_modes: dict[str, str] = {}
        mosaic_count = 0
        ai_count = 0
        kept_count = 0
        used_external_api = False

        for region in regions:
            selected = self._normalize_mode(
                mode_by_region.get(region.region_id, region.recommended_action)
            )
            applied_modes[region.region_id] = selected.value

            if selected == SanitizeMode.KEEP:
                kept_count += 1
            elif selected == SanitizeMode.MOSAIC:
                working_img = self.apply_mosaic(working_img, region)
                mosaic_count += 1
            elif selected == SanitizeMode.AI_REPLACE:
                working_img, used_api = self.apply_ai_natural_replace(working_img, region)
                used_external_api = used_external_api or used_api
                ai_count += 1

        return working_img, applied_modes, mosaic_count, ai_count, kept_count, used_external_api

    def sanitize(
        self,
        image_path: str | Path,
        regions: list[DetectedRegion],
        mode_by_region: dict[str, str | SanitizeMode],
    ) -> SanitizeResult:
        """
        단일 이미지 파일을 보정하고 `outputs/masked/` 또는 `outputs/ai_replaced/`에 저장합니다.
        """
        ensure_isolated_dirs()
        src_path = Path(image_path)
        clean_img, used_placeholder = self.load_clean_image(src_path, regions)

        (
            working_img,
            applied_modes,
            mosaic_count,
            ai_count,
            kept_count,
            used_external_api,
        ) = self.sanitize_pil_image(clean_img, regions, mode_by_region)

        target_dir = AI_REPLACED_OUTPUT_DIR if ai_count > 0 else MASKED_OUTPUT_DIR
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = "ai_replaced" if ai_count > 0 else "masked"
        out_path = target_dir / f"{src_path.stem}_{suffix}_{timestamp}.png"

        working_img.save(out_path, format="PNG")

        notes: list[str] = []
        if used_placeholder:
            notes.append("빈 플레이스홀더 샘플 대신 합성 미리보기 이미지를 생성해 보정했습니다.")
        if ai_count > 0 and not used_external_api:
            notes.append("AI 자연 대체는 주변 색감·조명 그라데이션 기반 로컬 인페인팅으로 처리되었습니다.")

        return SanitizeResult(
            original_path=src_path,
            output_path=out_path,
            applied_modes=applied_modes,
            mosaic_count=mosaic_count,
            ai_replaced_count=ai_count,
            kept_count=kept_count,
            exif_stripped=True,
            used_external_ai_api=used_external_api,
            notes=notes,
        )
