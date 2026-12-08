"""
sanitizer.py - 선택적 마스킹(모자이크/블러) 및 생성형 AI 자연 대체 모듈

역할:
    탐지된 개인정보 위험 영역(`DetectedRegion`) 중 사용자가 선택한 항목에 대해
    1. 전통적 비식별화: 모자이크(Mosaic), 가우시안 블러(Blur), 단색 가림막 처리
    2. 생성형 AI 대체(Inpainting): 사진 분위기를 해치지 않도록 가상 간판, 자연스러운 배경,
       가상 인물 얼굴 또는 더미 텍스트 패턴으로 감쪽같이 대체
    3. 메타데이터 정화: EXIF 내 GPS 위치 및 기기 식별 정보 일괄 제거
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from src.detector import DetectedRegion


class SanitizeMode(str, Enum):
    """개인정보 보호 처리 방식."""

    MOSAIC = "mosaic"          # 픽셀화 모자이크 처리
    BLUR = "blur"              # 가우시안 블러 처리
    SOLID_MASK = "solid_mask"  # 문서용 단색 블록 마스킹
    AI_REPLACE = "ai_replace"  # 생성형 AI 인페인팅 기반 자연스러운 대체


@dataclass
class SanitizeConfig:
    """비식별화 처리 세부 옵션 설정."""

    default_mode: SanitizeMode = SanitizeMode.MOSAIC
    region_mode_overrides: dict[str, SanitizeMode] = field(default_factory=dict)
    mosaic_block_size: int = 16
    blur_kernel_size: int = 31
    strip_exif: bool = True
    ai_prompt_style: str = "natural_ realistic_background"


@dataclass
class SanitizeResult:
    """비식별화 처리 완료 결과 정보."""

    original_path: Path
    output_path: Path
    applied_mode: SanitizeMode
    processed_region_ids: list[str]
    exif_stripped: bool
    credits_used: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


def strip_exif_metadata(image_path: str | Path, output_path: str | Path) -> Path:
    """
    원본 이미지에서 GPS 위치 좌표, 카메라 시리얼 등 민감 EXIF 메타데이터를 제거합니다.

    Args:
        image_path: 원본 이미지 파일 경로.
        output_path: 메타데이터가 제거된 이미지를 저장할 경로.

    Returns:
        저장된 결과 이미지의 Path 객체.
    """
    raise NotImplementedError("TODO: EXIF 메타데이터 제거 로직 구현")


def apply_mosaic_or_blur(
    image_path: str | Path,
    regions: list[DetectedRegion],
    output_path: str | Path,
    mode: SanitizeMode = SanitizeMode.MOSAIC,
    intensity: int = 16,
) -> Path:
    """
    선택된 영역들에 모자이크, 가우시안 블러 또는 단색 마스킹을 적용합니다.
    (문서/신분증 비식별화 및 무료 플랜 기본 기능에 활용)

    Args:
        image_path: 원본 이미지 경로.
        regions: 마스킹을 적용할 탐지 영역 리스트.
        output_path: 결과 이미지 저장 경로 (`outputs/masked/` 등).
        mode: MOSAIC, BLUR, SOLID_MASK 중 선택.
        intensity: 모자이크 블록 크기 또는 블러 커널 강도.

    Returns:
        마스킹이 적용된 결과 이미지 Path.
    """
    raise NotImplementedError("TODO: OpenCV/Pillow 기반 선택 영역 모자이크·블러 처리 구현")


def build_inpainting_prompt(region: DetectedRegion, style_hint: str = "") -> str:
    """
    탐지 영역의 카테고리(간판, 배경 행인, 문서 텍스트 등)에 맞춰 자연스러운 AI 대체 프롬프트를 생성합니다.

    Args:
        region: AI로 대체할 단일 탐지 영역.
        style_hint: 원본 사진 분위기나 사용자 지정 스타일 힌트.

    Returns:
        생성형 AI 인페인팅 모델에 전달할 프롬프트 문자열.
    """
    raise NotImplementedError("TODO: 카테고리별 맞춤형 인페인팅 프롬프트 생성기 구현")


def apply_ai_inpainting(
    image_path: str | Path,
    regions: list[DetectedRegion],
    output_path: str | Path,
    prompt_hint: str | None = None,
) -> Path:
    """
    선택된 민감 영역(예: 셀카 속 상호 간판, 배경 행인 얼굴 등)을 생성형 AI 인페인팅으로 자연스럽게 대체합니다.
    (SNS 감성을 유지하는 프리미엄/크레딧 과금 핵심 기능)

    Args:
        image_path: 원본 이미지 경로.
        regions: AI 대체를 수행할 영역 리스트.
        output_path: 결과 이미지 저장 경로 (`outputs/ai_replaced/` 등).
        prompt_hint: 대체 이미지 생성 시 참고할 추가 프롬프트 힌트.

    Returns:
        AI 대체가 완료된 결과 이미지 Path.
    """
    raise NotImplementedError("TODO: 이미지 인페인팅 API(OpenAI/Gemini/Stability 등) 연동 구현")


def sanitize_image(
    image_path: str | Path,
    selected_regions: list[DetectedRegion],
    output_dir: str | Path,
    config: SanitizeConfig | None = None,
) -> SanitizeResult:
    """
    사용자 선택 영역 및 설정(`SanitizeConfig`)에 따라 모자이크/AI 대체 및 EXIF 제거를 일괄 수행합니다.

    Args:
        image_path: 원본 이미지 경로.
        selected_regions: 사용자가 비식별화에 동의·선택한 영역 리스트.
        output_dir: 결과물을 저장할 디렉터리 경로.
        config: 처리 모드 및 세부 강도 설정.

    Returns:
        저장 경로와 차감 크레딧 정보를 포함한 SanitizeResult 객체.
    """
    raise NotImplementedError("TODO: 마스킹/AI 대체 분기 및 EXIF 정화 통합 파이프라인 구현")
