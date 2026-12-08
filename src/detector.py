"""
detector.py - 개인정보 및 프라이버시 위험 요소 자동 탐지 모듈

역할:
    SNS 업로드 예정 이미지에서 다음과 같은 개인정보 노출 위험 요소를 탐지합니다.
    1. 얼굴 영역 (본인 및 제3자/행인 얼굴)
    2. 직접 식별 문서/텍스트 정보 (주민등록번호, 운전면허번호, 계좌번호, 학번, 성명, 주소 등)
    3. 맥락적 위치·소속 단서 (상가 간판, 학교 로고/교명, 도로명 표지판, 건물 외관, QR/바코드 등)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class RiskCategory(str, Enum):
    """탐지된 개인정보/프라이버시 위험 요소 카테고리."""

    FACE = "face"                        # 본인 또는 주변 인물 얼굴
    DIRECT_PII = "direct_pii"            # 성명, 생년월일, 전화번호, 상세 주소 등
    DOCUMENT_ID = "document_id"          # 주민등록번호, 운전면허번호, 여권번호, 학번, 문서 발급번호
    FINANCIAL_INFO = "financial_info"    # 은행명, 계좌번호, 카드번호, 인감/서명
    INSTITUTION_CUE = "institution_cue"  # 학교명, 직장 로고, 소속 기관 직인/마크
    LOCATION_CUE = "location_cue"        # 간판 상호명, 지점명, 도로명/지번, 전화번호 지역번호
    BARCODE_QR = "barcode_qr"            # 증명서 진위확인 바코드, QR 코드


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


@dataclass
class DetectedRegion:
    """단일 탐지 영역 정보 및 추천 비식별화 가이드."""

    region_id: str
    category: RiskCategory
    risk_level: RiskLevel
    bbox: BoundingBox
    confidence: float
    label: str
    extracted_text: str | None = None
    reason: str = ""
    recommended_action: str = "mosaic"  # "mosaic" | "blur" | "ai_replace" | "keep"


@dataclass
class DetectionResult:
    """단일 이미지에 대한 통합 프라이버시 탐지 결과."""

    image_path: Path
    overall_risk_score: float
    overall_risk_level: RiskLevel
    has_exif_gps: bool = False
    regions: list[DetectedRegion] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class PrivacyDetector:
    """얼굴·OCR·맥락 단서 탐지를 통합 수행하는 프라이버시 탐지기 뼈대 클래스."""

    def __init__(
        self,
        confidence_threshold: float = 0.55,
        ocr_engine: str = "easyocr",
        face_backend: str = "retinaface",
    ) -> None:
        """탐지 모델 백엔드 및 신뢰도 임계값을 초기화합니다."""
        self.confidence_threshold = confidence_threshold
        self.ocr_engine = ocr_engine
        self.face_backend = face_backend

    def detect_faces(self, image_path: str | Path) -> list[DetectedRegion]:
        """
        이미지 내 모든 얼굴(주요 인물 및 배경 행인)을 탐지합니다.

        Args:
            image_path: 분석할 원본 이미지 경로.

        Returns:
            얼굴 바운딩 박스와 위험도 정보를 담은 DetectedRegion 리스트.
        """
        raise NotImplementedError("TODO: 얼굴 탐지 모델(RetinaFace/YOLO 등) 연동 구현")

    def detect_sensitive_text(self, image_path: str | Path) -> list[DetectedRegion]:
        """
        OCR 및 정규식/개체명 인식(NER)을 통해 신분증·증명서·통장사본 등의 민감 텍스트를 탐지합니다.

        탐지 대상 예시:
            - 주민등록번호, 운전면허번호, 학번, 발급번호
            - 계좌번호, 예금주명, 주소, 생년월일, 전화번호

        Args:
            image_path: 분석할 원본 이미지 경로.

        Returns:
            직접 식별 텍스트 영역에 대한 DetectedRegion 리스트.
        """
        raise NotImplementedError("TODO: OCR 텍스트 추출 및 민감정보 패턴 매칭 구현")

    def detect_contextual_cues(self, image_path: str | Path) -> list[DetectedRegion]:
        """
        배경 간판, 학교 로고/직인, 도로명 표지판, QR/바코드 등 맥락적 위치·소속 단서를 탐지합니다.

        Args:
            image_path: 분석할 원본 이미지 경로.

        Returns:
            맥락적 노출 단서 영역에 대한 DetectedRegion 리스트.
        """
        raise NotImplementedError("TODO: VLM/객체 탐지 기반 간판·로고·위치 단서 분석 구현")

    def check_exif_privacy(self, image_path: str | Path) -> dict[str, Any]:
        """
        이미지 파일의 EXIF 메타데이터(GPS 위경도, 촬영 기기, 촬영 시각 등) 존재 여부를 점검합니다.

        Args:
            image_path: 점검할 이미지 경로.

        Returns:
            GPS 포함 여부 및 민감 메타데이터 요약 딕셔너리.
        """
        raise NotImplementedError("TODO: Pillow/exifread 기반 EXIF GPS 메타데이터 점검 구현")

    def analyze_image(self, image_path: str | Path) -> DetectionResult:
        """
        얼굴, 민감 문서 텍스트, 맥락적 위치 단서, EXIF 정보를 종합 분석하여 최종 위험도를 산출합니다.

        Args:
            image_path: 분석할 이미지 경로.

        Returns:
            탐지 영역 목록과 종합 위험 점수가 담긴 DetectionResult 객체.
        """
        raise NotImplementedError("TODO: 통합 프라이버시 탐지 파이프라인 및 위험 점수 계산 구현")
