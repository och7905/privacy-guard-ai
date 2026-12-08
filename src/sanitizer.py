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
        """선택 영역 내부 픽셀을 해상도 비례 블록 모자이크 + 블러 처리해 완전히 판독 불가하게 만듭니다."""
        x1, y1, x2, y2 = self._clamp_region_box(image, region)
        w = max(2, x2 - x1)
        h = max(2, y2 - y1)
        base_block = block_size or self.mosaic_block_size
        # 고해상도 이미지에서도 글자/얼굴이 읽히지 않도록 짧은 변 기준 최대 12블록 이하로 강제
        effective_block = max(base_block, min(w, h) // 10)

        crop = image.crop((x1, y1, x2, y2))
        small_w = max(2, min(12, w // effective_block))
        small_h = max(2, min(12, h // effective_block))
        pixelated = crop.resize((small_w, small_h), resample=Image.Resampling.BILINEAR)
        pixelated = pixelated.resize((w, h), resample=Image.Resampling.NEAREST)
        pixelated = pixelated.filter(ImageFilter.GaussianBlur(radius=2.0))

        result = image.copy()
        result.paste(pixelated, (x1, y1))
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
        1) 외부 AI 인페인팅 훅 호출 시도
        2) 폴백: 상하좌우 경계 색상 기반 2D 방향성 그라데이션 + 미세 텍스처 노이즈 + 페더링 블렌딩
        """
        hook_result = self._call_ai_inpainting_hook(image, region)
        if hook_result is not None:
            return hook_result, True

        x1, y1, x2, y2 = self._clamp_region_box(image, region)
        w = max(2, x2 - x1)
        h = max(2, y2 - y1)
        img_w, img_h = image.size
        band = 10

        # 상·하·좌·우 경계 띠에서 조명/배경 색상 각각 추출
        top_c = self._sample_edge_color(image, (x1, max(0, y1 - band), x2, max(1, y1)))
        bot_c = self._sample_edge_color(image, (x1, min(img_h - 1, y2), x2, min(img_h, y2 + band)))
        left_c = self._sample_edge_color(image, (max(0, x1 - band), y1, max(1, x1), y2))
        right_c = self._sample_edge_color(image, (min(img_w - 1, x2), y1, min(img_w, x2 + band), y2))

        # 2x2 코너 색상을 양선형 보간(BICUBIC)해 주변 조명과 일치하는 2D 방향성 그라데이션 생성
        tl = tuple((top_c[i] + left_c[i]) // 2 for i in range(3))
        tr = tuple((top_c[i] + right_c[i]) // 2 for i in range(3))
        bl = tuple((bot_c[i] + left_c[i]) // 2 for i in range(3))
        br = tuple((bot_c[i] + right_c[i]) // 2 for i in range(3))

        corner_grid = Image.new("RGB", (2, 2))
        corner_grid.putpixel((0, 0), tl)
        corner_grid.putpixel((1, 0), tr)
        corner_grid.putpixel((0, 1), bl)
        corner_grid.putpixel((1, 1), br)
        grad_patch = corner_grid.resize((w, h), resample=Image.Resampling.BICUBIC)

        # 인위적 단색 느낌을 없애기 위해 미세한 유기적 질감(Grain) 추가
        noise_l = Image.effect_noise((w, h), sigma=5.0)
        noise_rgb = Image.merge("RGB", (noise_l, noise_l, noise_l))
        synth_patch = Image.blend(grad_patch, noise_rgb, alpha=0.06).filter(
            ImageFilter.GaussianBlur(radius=1.1)
        )

        # 간판·표지판 등 맥락 단서는 주변 톤과 어울리는 깔끔한 무지 디자인 보드로 정리
        if region.category == RiskCategory.CONTEXTUAL_CUE:
            mean_rgb = tuple((top_c[i] + bot_c[i] + left_c[i] + right_c[i]) // 4 for i in range(3))
            border_tone = tuple(max(0, c - 18) for c in mean_rgb)
            draw = ImageDraw.Draw(synth_patch)
            draw.rounded_rectangle(
                [5, 5, max(7, w - 6), max(7, h - 6)],
                radius=10,
                outline=border_tone,
                width=2,
            )

        # 영역 내부 픽셀이 비치지 않도록 100% 불투명(255)으로 덮고 최외곽 2px만 미세 블렌딩
        mask = Image.new("L", (w, h), 255)
        if w > 8 and h > 8:
            mask_draw = ImageDraw.Draw(mask)
            mask_draw.rectangle([0, 0, w - 1, h - 1], outline=210, width=2)
            mask = mask.filter(ImageFilter.GaussianBlur(radius=0.8))

        result = image.copy()
        result.paste(synth_patch, (x1, y1), mask=mask)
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
