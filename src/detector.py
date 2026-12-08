"""
detector.py - 개인정보 및 맥락적 위치·소속 단서 자동 탐지 모듈

역할:
    SNS 업로드 전 이미지에서 다음 위험 요소를 탐지합니다.
    1. 직접 개인정보 (얼굴, 성명, 주민등록번호, 운전면허번호, 계좌번호, 학번 등)
    2. 맥락적 위치/학교 단서 (학교 로고/직인, 개설 지점명, 상호 간판, 전화번호, 바코드/QR, EXIF GPS)

    - `.env`에 유효한 `GEMINI_API_KEY`가 설정되고 실제 이미지가 제공되면 Gemini 비전 모델을 호출해
      영역 및 사유를 분석합니다.
    - API 키가 없거나 테스트 플레이스홀더(0 byte) 또는 오프라인 환경에서는 5대 시나리오 및 일반
      이미지에 맞춘 안전한 폴백(모의) 탐지 결과를 반환합니다.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from PIL import Image

from src.security_manager import load_api_keys, mask_sensitive_text, to_safe_display_path


class RiskCategory(str, Enum):
    """탐지된 위험 요소의 큰 구분 (직접 개인정보 vs 맥락적 위치/학교 단서)."""

    DIRECT_PII = "직접 개인정보"
    CONTEXTUAL_CUE = "맥락적 위치/학교 단서"


class RiskLevel(str, Enum):
    """노출 시 프라이버시 침해 위험도 등급."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class BoundingBox:
    """이미지 내 사각형 영역 좌표 (좌상단 기준 픽셀 좌표)."""

    x1: int
    y1: int
    x2: int
    y2: int

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.x1, self.y1, self.x2, self.y2)


@dataclass
class DetectedRegion:
    """단일 탐지 영역 정보 및 추천 보정 방식."""

    region_id: str
    label: str                   # 항목명 (예: "주민등록번호", "배경 상가 간판")
    category: RiskCategory       # 구분: 직접 개인정보 vs 맥락적 위치/학교 단서
    risk_level: RiskLevel
    bbox: BoundingBox
    reason: str                  # 위험 사유
    confidence: float = 0.9
    recommended_action: str = "모자이크"  # "원본 유지" | "모자이크" | "AI 자연 대체"


@dataclass
class DetectionResult:
    """단일 이미지에 대한 통합 프라이버시 탐지 결과."""

    image_path: Path
    image_width: int
    image_height: int
    overall_risk_level: RiskLevel
    detection_mode: str          # "gemini_vision" | "mock_fallback"
    has_exif_gps: bool = False
    is_placeholder: bool = False
    regions: list[DetectedRegion] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def direct_pii_count(self) -> int:
        return sum(1 for r in self.regions if r.category == RiskCategory.DIRECT_PII)

    @property
    def contextual_cue_count(self) -> int:
        return sum(1 for r in self.regions if r.category == RiskCategory.CONTEXTUAL_CUE)


def _is_valid_nonempty_image(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def _get_image_info(path: Path) -> tuple[int, int, bool, bool]:
    """이미지 해상도, EXIF GPS 유무, 플레이스홀더 여부를 반환합니다."""
    if not _is_valid_nonempty_image(path):
        return (800, 600, False, True)

    try:
        with Image.open(path) as img:
            width, height = img.size
            exif = img.getexif()
            # 34853 == GPSInfo IFD tag
            has_gps = bool(exif and (34853 in exif))
            return (width, height, has_gps, False)
    except Exception:
        return (800, 600, False, True)


def _scale_box(w: int, h: int, rx1: float, ry1: float, rx2: float, ry2: float) -> BoundingBox:
    """0.0~1.0 비율 좌표를 실제 픽셀 좌표(x1, y1, x2, y2)로 변환합니다."""
    x1 = max(0, min(w - 1, int(w * rx1)))
    y1 = max(0, min(h - 1, int(h * ry1)))
    x2 = max(x1 + 10, min(w, int(w * rx2)))
    y2 = max(y1 + 10, min(h, int(h * ry2)))
    return BoundingBox(x1=x1, y1=y1, x2=x2, y2=y2)


class PrivacyDetector:
    """Gemini Vision API 및 5대 시나리오 안전 폴백을 지원하는 프라이버시 탐지기."""

    def __init__(self, model_name: str | None = None) -> None:
        keys = load_api_keys()
        self.gemini_api_key: str | None = keys.get("gemini_api_key")
        self.model_name: str = model_name or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    def analyze_image(self, image_path: str | Path) -> DetectionResult:
        """
        이미지를 분석해 위험 요소 목록(항목명, 구분, 위험 사유, 좌표)을 반환합니다.
        """
        path = Path(image_path)
        width, height, has_gps, is_placeholder = _get_image_info(path)

        if self.gemini_api_key and not is_placeholder:
            try:
                regions = self._analyze_with_gemini(path, width, height)
                if regions:
                    overall = self._compute_overall_risk(regions)
                    return DetectionResult(
                        image_path=path,
                        image_width=width,
                        image_height=height,
                        overall_risk_level=overall,
                        detection_mode="gemini_vision",
                        has_exif_gps=has_gps,
                        is_placeholder=False,
                        regions=regions,
                        notes=["Gemini Vision 모델 분석이 정상 완료되었습니다."],
                    )
            except Exception as exc:
                safe_err = mask_sensitive_text(str(exc))
                fallback = self._build_fallback_result(
                    path, width, height, has_gps, is_placeholder,
                    extra_note=f"Gemini API 호출 실패로 폴백 탐지를 사용했습니다: {safe_err}",
                )
                return fallback

        reason_note = (
            f"샘플 파일({to_safe_display_path(path)})이 빈 플레이스홀더(0 byte)여서 시나리오 모의 탐지를 실행했습니다."
            if is_placeholder
            else "GEMINI_API_KEY가 설정되지 않아 시나리오 폴백 탐지를 실행했습니다."
        )
        return self._build_fallback_result(
            path, width, height, has_gps, is_placeholder, extra_note=reason_note
        )

    def _analyze_with_gemini(
        self, path: Path, width: int, height: int
    ) -> list[DetectedRegion]:
        """Gemini Vision API를 호출해 민감 영역과 바운딩 박스(0~1000 정규화)를 추출합니다."""
        from google import genai  # type: ignore[import-not-found]

        client = genai.Client(api_key=self.gemini_api_key)
        prompt = (
            "당신은 SNS 업로드 전 사진 속 개인정보 노출 위험을 점검하는 보안 분석가입니다.\n"
            "이미지에서 아래 두 가지 구분에 해당하는 위험 영역을 모두 찾아 JSON 배열만 출력하세요.\n"
            "1. '직접 개인정보': 얼굴(본인/행인), 성명, 주민등록번호, 운전면허번호, 학번, 계좌번호, 상세 주소\n"
            "2. '맥락적 위치/학교 단서': 상가 간판/지점명, 전화번호 지역번호, 학교 로고/직인, 증명서 바코드/QR, 도로명 표지판\n\n"
            "반드시 아래 JSON 스키마 배열만 반환하세요 (코드블록 없이 순수 JSON):\n"
            '[{"label": "항목명", "category": "직접 개인정보" 또는 "맥락적 위치/학교 단서", '
            '"risk_level": "critical"|"high"|"medium"|"low", '
            '"reason": "위험 사유 한 줄 설명", '
            '"recommended_action": "모자이크" 또는 "AI 자연 대체", '
            '"box_2d": [ymin, xmin, ymax, xmax]}]\n'
            "box_2d 좌표는 0~1000 정규화 정수로 작성하세요."
        )

        with Image.open(path) as img:
            response = client.models.generate_content(
                model=self.model_name,
                contents=[prompt, img],
            )

        raw_text = (response.text or "").strip()
        match = re.search(r"\[.*\]", raw_text, re.DOTALL)
        if not match:
            return []

        parsed = json.loads(match.group(0))
        regions: list[DetectedRegion] = []
        for idx, item in enumerate(parsed, start=1):
            box_2d = item.get("box_2d", [100, 100, 300, 300])
            if len(box_2d) != 4:
                continue
            ymin, xmin, ymax, xmax = [float(v) / 1000.0 for v in box_2d]
            bbox = _scale_box(width, height, xmin, ymin, xmax, ymax)

            cat_str = str(item.get("category", ""))
            category = (
                RiskCategory.CONTEXTUAL_CUE
                if "맥락" in cat_str or "위치" in cat_str or "학교" in cat_str
                else RiskCategory.DIRECT_PII
            )
            level_str = str(item.get("risk_level", "high")).lower()
            try:
                risk_level = RiskLevel(level_str)
            except ValueError:
                risk_level = RiskLevel.HIGH

            rec_action = str(item.get("recommended_action", "모자이크"))
            if rec_action not in ("원본 유지", "모자이크", "AI 자연 대체"):
                rec_action = "AI 자연 대체" if category == RiskCategory.CONTEXTUAL_CUE else "모자이크"

            regions.append(
                DetectedRegion(
                    region_id=f"reg_{idx:02d}",
                    label=str(item.get("label", f"위험 영역 {idx}")),
                    category=category,
                    risk_level=risk_level,
                    bbox=bbox,
                    reason=str(item.get("reason", "개인정보 노출 위험이 감지되었습니다.")),
                    confidence=0.92,
                    recommended_action=rec_action,
                )
            )
        return regions

    def _build_fallback_result(
        self,
        path: Path,
        width: int,
        height: int,
        has_gps: bool,
        is_placeholder: bool,
        extra_note: str = "",
    ) -> DetectionResult:
        """5대 시나리오 파일명 및 일반 이미지에 대응하는 결정론적 폴백 탐지 결과를 생성합니다."""
        name = path.name.lower()

        if "01_university" in name or "university" in name or "재학" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="성명 · 생년월일 · 학번",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.22, 0.26, 0.78, 0.44),
                    reason="재학 증명서 내 성명·학번·생년월일로 개인 신원이 직접 특정됩니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="대학교 로고 · 학부/학과명 · 총장 직인",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.20, 0.10, 0.80, 0.23),
                    reason="소속 대학교 및 학과 정보 노출로 생활 반경과 소속이 추론됩니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_03",
                    label="문서 진위확인 2D 바코드 / QR",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.16, 0.75, 0.84, 0.90),
                    reason="텍스트를 가려도 바코드 스캔을 통해 원본 문서 정보가 복원될 수 있습니다.",
                    recommended_action="모자이크",
                ),
            ]
        elif "02_bankbook" in name or "bankbook" in name or "통장" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="예금주 성명 · 계좌번호",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.18, 0.30, 0.82, 0.48),
                    reason="금융 계좌번호 및 예금주 실명 노출로 보이스피싱·금융 사기에 악용될 수 있습니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="개설 지점명 · 지점 연락처",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.MEDIUM,
                    bbox=_scale_box(width, height, 0.18, 0.54, 0.62, 0.68),
                    reason="통장 개설 지점명을 통해 주요 거주지 또는 직장·학교 생활권이 노출됩니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_03",
                    label="거래 인감 도장 / 서명",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.64, 0.54, 0.84, 0.74),
                    reason="고해상도 인감·서명 이미지 복제 및 위조 위험이 있습니다.",
                    recommended_action="모자이크",
                ),
            ]
        elif "03_id_card" in name or "id_card" in name or "주민" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="주민등록번호 (13자리)",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.12, 0.34, 0.58, 0.46),
                    reason="주민등록번호 노출은 명의도용 및 금융·본인인증 침해로 직결됩니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="증명사진 얼굴",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.62, 0.20, 0.88, 0.58),
                    reason="고해상도 신분증 얼굴 사진은 딥페이크 및 비대면 인증 악용 위험이 있습니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_03",
                    label="주민등록 상세 주소",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.12, 0.50, 0.60, 0.68),
                    reason="실제 거주지 도로명·동호수가 직접 노출됩니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_04",
                    label="발급일자 · 관할 지자체장 직인",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.25, 0.74, 0.78, 0.88),
                    reason="발급일자는 신분증 진위확인 API 도용에 사용되며, 직인으로 거주 권역이 노출됩니다.",
                    recommended_action="모자이크",
                ),
            ]
        elif "04_driver" in name or "driver" in name or "운전" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="운전면허번호 · 주민등록번호",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.34, 0.24, 0.86, 0.46),
                    reason="면허번호와 주민등록번호 조합 노출 시 렌터카·모빌리티 계정 도용이 가능합니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="우측 암호일련번호 · 증명사진",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_box(width, height, 0.10, 0.24, 0.32, 0.66),
                    reason="암호일련번호는 운전면허 진위확인 핵심 코드로 반드시 가려야 합니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_03",
                    label="상세 주소 · 발급 지방경찰청",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.34, 0.52, 0.86, 0.82),
                    reason="실거주지 및 면허 취득 지역(지방경찰청) 단서가 노출됩니다.",
                    recommended_action="모자이크",
                ),
            ]
        elif "05_selfie" in name or "selfie" in name or "signboard" in name or "간판" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="배경 상가 간판 (상호명 · 지역번호)",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.08, 0.08, 0.48, 0.30),
                    reason="가게 상호명과 지역 전화번호 검색으로 촬영 위치·거주 동선이 즉시 특정됩니다.",
                    recommended_action="AI 자연 대체",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="전봇대 도로명 주소 표지판",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.72, 0.18, 0.92, 0.44),
                    reason="도로명·건물번호 노출로 정확한 지번 위치가 드러납니다.",
                    recommended_action="AI 자연 대체",
                ),
                DetectedRegion(
                    region_id="reg_03",
                    label="배경 행인 얼굴 (제3자 초상권)",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.MEDIUM,
                    bbox=_scale_box(width, height, 0.68, 0.50, 0.84, 0.72),
                    reason="동의 없는 제3자 얼굴 노출로 초상권 침해 위험이 있습니다.",
                    recommended_action="AI 자연 대체",
                ),
                DetectedRegion(
                    region_id="reg_04",
                    label="본인 얼굴 (셀카 주 인물)",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.LOW,
                    bbox=_scale_box(width, height, 0.34, 0.28, 0.64, 0.68),
                    reason="본인 얼굴입니다. SNS 게시 목적에 따라 '원본 유지' 또는 보호를 선택할 수 있습니다.",
                    recommended_action="원본 유지",
                ),
            ]
        else:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="인물 얼굴 영역",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.MEDIUM,
                    bbox=_scale_box(width, height, 0.32, 0.22, 0.62, 0.60),
                    reason="이미지 내 인물 얼굴이 감지되었습니다. 필요 시 비식별화를 권장합니다.",
                    recommended_action="모자이크",
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="배경 간판 / 위치 텍스트 단서",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_box(width, height, 0.08, 0.08, 0.46, 0.28),
                    reason="배경 내 상호·표지판 텍스트로 촬영 장소가 유추될 수 있습니다.",
                    recommended_action="AI 자연 대체",
                ),
            ]

        notes = [extra_note] if extra_note else []
        if has_gps:
            notes.append("EXIF GPS 위치 메타데이터가 감지되었습니다. 저장 시 자동 제거됩니다.")

        return DetectionResult(
            image_path=path,
            image_width=width,
            image_height=height,
            overall_risk_level=self._compute_overall_risk(regions),
            detection_mode="mock_fallback",
            has_exif_gps=has_gps,
            is_placeholder=is_placeholder,
            regions=regions,
            notes=notes,
        )

    @staticmethod
    def _compute_overall_risk(regions: list[DetectedRegion]) -> RiskLevel:
        if any(r.risk_level == RiskLevel.CRITICAL for r in regions):
            return RiskLevel.CRITICAL
        if any(r.risk_level == RiskLevel.HIGH for r in regions):
            return RiskLevel.HIGH
        if any(r.risk_level == RiskLevel.MEDIUM for r in regions):
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
