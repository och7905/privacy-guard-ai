"""
sanitizer.py - 선택적 모자이크(픽셀화/블러) 및 생성형 AI 자연 대체 모듈

역할:
    탐지된 위험 영역(`DetectedRegion`)별로 사용자가 선택한 처리 방식
    (`원본 유지`, `모자이크`, `AI 자연 대체`)을 적용해 결과 이미지를 생성합니다.
    - `모자이크`: 선택 영역 픽셀화 + 소프트 블러 처리 후 `outputs/masked/`에 저장
    - `AI 자연 대체`: 외부 이미지 생성/인페인팅 API 연동 훅 및 주변 색감·질감 기반
      자연스러운 블렌딩 대체 처리 후 `outputs/ai_replaced/`에 저장
    - 모든 저장 결과물에서 EXIF GPS/기기 메타데이터를 자동 제거합니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFilter, ImageStat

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

    # 배경 격자/카드 프레임
    draw.rectangle([24, 24, w - 24, h - 24], outline=(180, 190, 205), width=2)
    draw.text((40, 36), f"[Synthetic Sample Preview] {title}", fill=(55, 65, 81))

    # 탐지 영역별 가상의 텍스트/오브젝트 블록 렌더링 (모자이크/AI 대체 효과를 눈으로 확인 가능)
    for region in regions:
        x1, y1, x2, y2 = region.bbox.as_tuple()
        if region.category == RiskCategory.DIRECT_PII:
            fill_col = (254, 226, 226)
            border_col = (220, 38, 38)
        else:
            fill_col = (254, 243, 199)
            border_col = (217, 119, 6)

        draw.rectangle([x1, y1, x2, y2], fill=fill_col, outline=border_col, width=2)
        # 내부에 패턴 줄무늬 추가 (픽셀화/대체 전후 시각 비교용)
        step = 14
        for py in range(y1 + 8, y2 - 6, step):
            draw.line([(x1 + 10, py), (max(x1 + 12, x2 - 10), py)], fill=border_col, width=2)
        draw.text((x1 + 10, y1 + 8), f"{region.label}", fill=(31, 41, 55))

    return img


class ImageSanitizer:
    """선택적 모자이크 및 AI 자연 대체 이미지 보정기."""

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
                with Image.open(path) as src:
                    # EXIF 제거를 위해 픽셀 데이터만 새 RGB 이미지로 복사
                    rgb = Image.new("RGB", src.size)
                    rgb.paste(src.convert("RGB"))
                    return rgb, False
            except Exception:
                pass

        placeholder = create_placeholder_preview_image(path, regions or [])
        return placeholder, True

    def apply_mosaic(
        self, image: Image.Image, region: DetectedRegion, block_size: int | None = None
    ) -> Image.Image:
        """선택 영역에 픽셀화 모자이크 + 가벼운 블러 처리를 적용합니다."""
        x1, y1, x2, y2 = region.bbox.as_tuple()
        w = max(1, x2 - x1)
        h = max(1, y2 - y1)
        b_size = block_size or self.mosaic_block_size

        crop = image.crop((x1, y1, x2, y2))
        small_w = max(2, w // b_size)
        small_h = max(2, h // b_size)
        pixelated = crop.resize((small_w, small_h), resample=Image.Resampling.BILINEAR)
        pixelated = pixelated.resize((w, h), resample=Image.Resampling.NEAREST)
        pixelated = pixelated.filter(ImageFilter.GaussianBlur(radius=1.0))

        result = image.copy()
        result.paste(pixelated, (x1, y1))
        return result

    def _call_ai_inpainting_hook(
        self, image: Image.Image, region: DetectedRegion
    ) -> Image.Image | None:
        """
        외부 생성형 AI 인페인팅 API(Gemini / OpenAI / Stability) 연동 훅.
        1단계 프로토타입에서는 API 키 유무와 훅 인터페이스를 제공하고,
        실제 이미지 생성 API 호출이 비활성화/실패한 경우 None을 반환해 로컬 자연 대체로 폴백합니다.
        """
        # 향후 2단계에서 Gemini Imagen / OpenAI Images Edit API 호출로 확장
        _ = (image, region)
        return None

    def apply_ai_natural_replace(
        self, image: Image.Image, region: DetectedRegion
    ) -> tuple[Image.Image, bool]:
        """
        선택 영역을 주변 색감·질감과 어울리는 자연스러운 이미지로 대체합니다.
        1) 외부 AI 인페인팅 훅 호출 시도
        2) 폴백: 주변 경계 픽셀 평균색 + 부드러운 텍스처 블렌딩 + 페더링 마스크 적용
        """
        hook_result = self._call_ai_inpainting_hook(image, region)
        if hook_result is not None:
            return hook_result, True

        x1, y1, x2, y2 = region.bbox.as_tuple()
        w = max(1, x2 - x1)
        h = max(1, y2 - y1)
        img_w, img_h = image.size

        # 영역 바깥 테두리 12px 샘플링으로 주변 색감 추출
        pad = 12
        sx1, sy1 = max(0, x1 - pad), max(0, y1 - pad)
        sx2, sy2 = min(img_w, x2 + pad), min(img_h, y2 + pad)
        ambient_crop = image.crop((sx1, sy1, sx2, sy2))
        stat = ImageStat.Stat(ambient_crop)
        avg_color = tuple(int(c) for c in stat.mean[:3])

        # 주변 색감 기반의 부드러운 대체 패치 생성 + 강한 가우시안 블러
        patch = ambient_crop.resize((w, h), resample=Image.Resampling.BICUBIC)
        patch = patch.filter(ImageFilter.GaussianBlur(radius=max(6, min(w, h) // 8)))

        # 평균 톤을 35% 섞어 원래 텍스트/간판 글자 흔적을 완전히 중화
        tint = Image.new("RGB", (w, h), avg_color)
        blended_patch = Image.blend(patch, tint, alpha=0.35)

        # 간판/표지판 계열이면 감성적인 무지/패턴 보드로 자연스럽게 정리
        if region.category == RiskCategory.CONTEXTUAL_CUE:
            draw = ImageDraw.Draw(blended_patch)
            subtle_border = tuple(max(0, c - 22) for c in avg_color)
            draw.rounded_rectangle(
                [4, 4, max(6, w - 5), max(6, h - 5)],
                radius=8,
                outline=subtle_border,
                width=2,
            )

        # 경계선이 어색하지 않도록 페더링 알파 마스크 생성
        mask = Image.new("L", (w, h), 255)
        mask_draw = ImageDraw.Draw(mask)
        feather = min(8, w // 6, h // 6)
        if feather > 1:
            mask_draw.rectangle([0, 0, w - 1, h - 1], outline=140, width=feather)
            mask = mask.filter(ImageFilter.GaussianBlur(radius=feather / 2))

        result = image.copy()
        result.paste(blended_patch, (x1, y1), mask=mask)
        return result, False

    def sanitize(
        self,
        image_path: str | Path,
        regions: list[DetectedRegion],
        mode_by_region: dict[str, str | SanitizeMode],
    ) -> SanitizeResult:
        """
        탐지된 영역별 사용자 선택에 따라 보정을 수행하고 격리 출력 폴더에 저장합니다.
        """
        ensure_isolated_dirs()
        src_path = Path(image_path)
        working_img, used_placeholder = self.load_clean_image(src_path, regions)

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

        target_dir = AI_REPLACED_OUTPUT_DIR if ai_count > 0 else MASKED_OUTPUT_DIR
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = "ai_replaced" if ai_count > 0 else "masked"
        out_name = f"{src_path.stem}_{suffix}_{timestamp}.png"
        out_path = target_dir / out_name

        # EXIF 없이 깔끔한 PNG로 저장
        working_img.save(out_path, format="PNG")

        notes: list[str] = []
        if used_placeholder:
            notes.append("빈 플레이스홀더 샘플 대신 합성 미리보기 이미지를 생성해 보정했습니다.")
        if ai_count > 0 and not used_external_api:
            notes.append("AI 자연 대체는 주변 색감·질감 기반 로컬 인페인팅 폴백으로 처리되었습니다.")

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
