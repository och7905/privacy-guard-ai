"""
detector.py - 100% 온디바이스 로컬 사전학습 모델 기반 개인정보·맥락 단서 탐지 모듈

역할:
    외부 AI API 서버로 이미지를 일절 전송하지 않고, 사용자 PC 로컬에서 사전학습된
    비전·OCR 모델을 구동해 민감 요소를 탐지합니다.

구성 엔진 (모두 로컬 메모리 내에서 실행):
    1. 자동 회전 보정 (0°/90°/180°/270°):
       - 거꾸로(180°) 또는 옆으로(90°/270°) 촬영·스캔된 신분증/문서를 로컬 OCR 가독성 점수로
         자동 감지해 정방향에서 탐지한 뒤 원본 좌표계로 정확히 역변환합니다.
    2. 얼굴 탐지 엔진:
       - 1순위: OpenCV YuNet 사전학습 ONNX 모델 (`local_vault/models/face_detection_yunet_2023mar.onnx`)
       - 2순위(폴백): OpenCV 내장 사전학습 Haar Cascade (`haarcascade_frontalface_default/alt2`)
    3. 로컬 신경망 OCR & 한·영 개인정보/간판 정밀 분류 엔진:
       - 1순위: Windows 내장 사전학습 신경망 OCR (`winocr` / `Windows.Media.Ocr`)
       - 2순위(선택 설치 시): `rapidocr_onnxruntime`
       - 한글 및 영문 증명서·신분증·운전면허증·통장사본·PDF 서류·일상 셀카 간판을 세분화 탐지합니다.
    4. 문서 시각 패턴 엔진 (OpenCV):
       - QR 코드 및 증명서 하단 진위확인 바코드 영역 탐지
       - 문서 내 붉은색 기관 직인 / 거래 인감 도장 영역 탐지
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import re
from typing import Any

from PIL import Image, ImageOps

from src.security_manager import (
    LOCAL_MODELS_DIR,
    PROJECT_ROOT,
    mask_sensitive_text,
    to_safe_display_path,
)

try:
    import cv2  # type: ignore[import-not-found]
    import numpy as np
    _HAS_CV2 = True
except Exception:  # pragma: no cover
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]
    _HAS_CV2 = False

try:
    import winocr  # type: ignore[import-not-found]
    from winrt.windows.media.ocr import OcrEngine as _WinOcrEngine  # type: ignore[import-not-found]
    _HAS_WINOCR = True
except Exception:  # pragma: no cover
    winocr = None  # type: ignore[assignment]
    _WinOcrEngine = None  # type: ignore[assignment]
    _HAS_WINOCR = False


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

    @property
    def width(self) -> int:
        return max(1, self.x2 - self.x1)

    @property
    def height(self) -> int:
        return max(1, self.y2 - self.y1)

    @property
    def area(self) -> int:
        return self.width * self.height


@dataclass
class DetectedRegion:
    """단일 탐지 영역 정보 및 추천 보정 방식."""

    region_id: str
    label: str
    category: RiskCategory
    risk_level: RiskLevel
    bbox: BoundingBox
    reason: str
    confidence: float = 0.90
    recommended_action: str = "모자이크"
    fallback_safe: bool = False


@dataclass
class DetectionResult:
    """단일 이미지(또는 PDF/문서 페이지)에 대한 통합 로컬 프라이버시 탐지 결과."""

    image_path: Path
    image_width: int
    image_height: int
    overall_risk_level: RiskLevel
    detection_mode: str
    has_exif_gps: bool = False
    is_placeholder: bool = False
    page_index: int | None = None
    regions: list[DetectedRegion] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def direct_pii_count(self) -> int:
        return sum(1 for r in self.regions if r.category == RiskCategory.DIRECT_PII)

    @property
    def contextual_cue_count(self) -> int:
        return sum(1 for r in self.regions if r.category == RiskCategory.CONTEXTUAL_CUE)


@dataclass
class TextSpanMatch:
    """문서(.docx/.pptx/.txt/.md/.csv) 텍스트 내 로컬 탐지된 민감 문자열 구간."""

    start: int
    end: int
    matched_text: str
    label: str
    category: RiskCategory
    risk_level: RiskLevel
    reason: str
    recommended_action: str = "모자이크"


@dataclass
class _OCRBox:
    """내부 정규화된 로컬 OCR 텍스트 조각."""

    text: str
    x1: int
    y1: int
    x2: int
    y2: int

    @property
    def cy(self) -> float:
        return (self.y1 + self.y2) / 2.0

    @property
    def height(self) -> int:
        return max(1, self.y2 - self.y1)


# --- 정규식 패턴 사전 (한글 + 영문 문서·신분증·금융·간판 특화) ---
_RE_SSN = re.compile(r"\d{6}\s*[-~•]\s*[1-8*]\d{1,6}\*{0,6}")
_RE_DRIVER_NO = re.compile(
    r"(?:\d{2}|[가-힣]{2})\s*[-~•』.|]\s*\d{2}\s*[-~•』.|]\s*\d{5,6}\s*[-~•』.|]\s*\d{1,2}"
)
_RE_ACCOUNT_HYPHEN = re.compile(r"\b\d{2,6}\s*[-]\s*\d{2,6}\s*[-]\s*\d{2,8}(?:\s*[-]\s*\d{1,4})?\b")
_RE_LONG_DIGITS = re.compile(r"\b\d{10,14}\b")
_RE_STUDENT_DIGITS = re.compile(r"\b(?:19|20)\d{5,8}\b")
_RE_DOC_NO_EN = re.compile(r"(?i)^no[\s.•:]+[0-9!|Il]{4,}")
_RE_AUTH_CODE = re.compile(r"(?i)(?:authent|thenticat|[A-Z0-9]{4}[-_][A-Z0-9]{4}[-_][A-Z0-9]{4})")
_RE_EN_ROMAN_NAME = re.compile(r"^[A-Z][a-z]+,\s*[A-Z][a-z]+(?:-[A-Z][a-z]+)?$")
_RE_MOBILE = re.compile(r"\b01[016789]\s*[-.]?\s*\d{3,4}\s*[-.]?\s*\d{4}\b")
_RE_REGIONAL_TEL = re.compile(
    r"\b(?:02|0[3-6][1-5]|070|15\d{2}|16\d{2}|18\d{2})\s*[-.)]\s*\d{3,4}\s*[-.]?\s*\d{4}\b"
)
_RE_DATE_RANGE = re.compile(
    r"(?:19|20)\d{2}\s*[.년/-]\s*\d{1,2}\s*[.월/-]\s*\d{1,2}\s*일?\s*[~~\-]\s*(?:19|20)?\d{2}\s*[.년/-]\s*\d{1,2}\s*[.월/-]\s*\d{1,2}"
)
_RE_SINGLE_DATE = re.compile(r"(?:19|20)\d{2}\s*[.년/-]\s*\d{1,2}\s*[.월/-]\s*\d{1,2}\s*[.일]?")
_RE_EN_MONTH_DATE = re.compile(
    r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z.]*\s*\d{0,2}\s*[,.\s]+\s*(?:19|20)\d{2}\b"
)
_RE_ENCRYPT_SERIAL = re.compile(r"^[A-Z0-9]{5,8}$")
_RE_MONEY = re.compile(r"\b\d{1,3}(?:,\d{3})+(?:\s*원)?\b")
_RE_HANJA_NAME = re.compile(r"[가-힣]{2,4}\s*[\(\[（][^\)\]）]{1,8}[\)\]）]")
_RE_PURE_HANGUL_NAME = re.compile(r"^[가-힣]{2,4}$")
_RE_CJK_GARBLE = re.compile(r"[\u4e00-\u9fffß]")

_ADDRESS_PROVINCES = (
    "서울", "부산", "대구", "인천", "광주", "대전", "울산", "세종",
    "경기", "강원", "충북", "충남", "전북", "전남", "경북", "경남", "제주",
    "충청", "전라", "경상", "특별시", "광역시", "특별자치",
)
_RE_ROAD_OR_LOT = re.compile(r"[가-힣0-9]{2,}(?:대로|번길|로|길|읍|면|동|리|가)(?:\s*\d+|\b)")
_RE_ADDR_DETAIL_CONT = re.compile(r"(?:아파트|빌라|하우징|오피스텔|타워|맨션|\d+\s*동\s*\d+\s*호|\([가-힣0-9]+동)")
_RE_EN_ADDRESS = re.compile(r"(?i)\b(?:\d+\s+[A-Za-z\-]+-ro|[A-Za-z\-]+-gu|residential\s+address)\b")

_DOC_STRONG_KEYWORDS = (
    "주민등록증", "운전면허", "면허증", "재학증명", "증명서", "통장", "계좌번호",
    "예금주", "적성검사", "학번", "발급번호", "문서번호",
    "certificate", "authentication", "university", "driver", "license", "account", "agreement",
)
_DOC_GENERAL_KEYWORDS = (
    "성명", "생년월일", "주소", "발급", "은행", "지점", "대학교", "학과",
    "총장", "청장", "시장", "구청장", "군수", "귀하", "인감",
    "nameinfull", "dateofbirth", "dateofadmission", "nationality", "president", "signature", "barcode",
)

# 한·영 표 형식 문서의 [항목 헤더 셀] -> 우측 [값 셀] 매핑
_HEADER_ONLY_MAP: dict[str, tuple[str, RiskCategory, RiskLevel, str]] = {
    "성명": ("성명", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "문서 내 개인 실명이 직접 노출됩니다."),
    "이름": ("성명", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "문서 내 개인 실명이 직접 노출됩니다."),
    "nameinfull": ("성명 (영문)", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "영문 증명서 내 개인 실명이 노출됩니다."),
    "name": ("성명", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "문서 내 개인 실명이 노출됩니다."),
    "예금주": ("예금주 성명", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "금융 계좌 예금주 실명이 노출됩니다."),
    "예금주명": ("예금주 성명", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "금융 계좌 예금주 실명이 노출됩니다."),
    "주민등록번호": ("주민등록번호", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "고유식별번호 노출로 명의도용 위험이 있습니다."),
    "주민번호": ("주민등록번호", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "고유식별번호 노출로 명의도용 위험이 있습니다."),
    "학번": ("학번", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "학번 노출로 학사 조회 및 신원 특정이 가능합니다."),
    "studentid": ("학번", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "학번 노출로 신원 특정이 가능합니다."),
    "생년월일": ("생년월일", RiskCategory.DIRECT_PII, RiskLevel.HIGH, "생년월일 노출로 본인인증 정보 유추 위험이 있습니다."),
    "dateofbirth": ("생년월일", RiskCategory.DIRECT_PII, RiskLevel.HIGH, "영문 증명서 내 생년월일이 노출됩니다."),
    "date#admission": ("입학일 / 재학 기간", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "입학·재학 기간 정보가 노출됩니다."),
    "dateofadmission": ("입학일 / 재학 기간", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "입학·재학 기간 정보가 노출됩니다."),
    "주소": ("상세 주소", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "실거주지 주소가 직접 노출됩니다."),
    "현주소": ("상세 주소", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "실거주지 주소가 직접 노출됩니다."),
    "거주지": ("상세 주소", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "실거주지 주소가 직접 노출됩니다."),
    "address": ("상세 주소", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "문서 내 주소 정보가 노출됩니다."),
    "계좌번호": ("계좌번호", RiskCategory.DIRECT_PII, RiskLevel.CRITICAL, "계좌번호 노출로 금융 사기 악용 위험이 있습니다."),
    "연락처": ("연락처 / 전화번호", RiskCategory.DIRECT_PII, RiskLevel.HIGH, "개인 연락처가 직접 노출됩니다."),
    "전화번호": ("연락처 / 전화번호", RiskCategory.DIRECT_PII, RiskLevel.HIGH, "전화번호가 노출됩니다."),
    "학부": ("학부 / 학과", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "소속 학부·전공 단서가 노출됩니다."),
    "학과": ("학부 / 학과", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "소속 학과·전공 단서가 노출됩니다."),
    "전공": ("학부 / 학과", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "소속 전공 단서가 노출됩니다."),
    "major": ("학부 / 전공 (영문)", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "영문 증명서 내 소속 전공 단서가 노출됩니다."),
    "department": ("학부 / 학과 (영문)", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "영문 증명서 내 소속 학과 단서가 노출됩니다."),
    "대학": ("소속 대학", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "소속 학교 단서가 노출됩니다."),
    "소속": ("소속 기관 / 학과", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "소속 기관·학교 단서가 노출됩니다."),
    "지점": ("은행 개설 지점", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "개설 지점명으로 주 생활권이 유추됩니다."),
    "지점명": ("은행 개설 지점", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "개설 지점명으로 주 생활권이 유추됩니다."),
    "개설일": ("계좌 개설일 / 기간", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "계좌 개설일자 정보가 노출됩니다."),
    "발급일": ("발급일자", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "발급일자는 문서/신분증 진위확인 도용에 악용될 수 있습니다."),
    "발급일자": ("발급일자", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "발급일자는 문서/신분증 진위확인 도용에 악용될 수 있습니다."),
    "date": ("발급일자 (Date)", RiskCategory.CONTEXTUAL_CUE, RiskLevel.HIGH, "증명서 발급일자 정보가 노출됩니다."),
    "유효기간": ("유효기간 / 적성검사 기간", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "문서 유효기간 정보가 노출됩니다."),
    "재학기간": ("재학 / 증명 기간", RiskCategory.CONTEXTUAL_CUE, RiskLevel.MEDIUM, "재학·재직 기간 단서가 노출됩니다."),
}

_BOILERPLATE_IGNORE = {
    "주민등록증", "운전면허증", "자동차운전면허증", "재학증명서", "증명서",
    "통장사본", "계좌개설확인서", "보통예금", "종합통장", "위사실을증명함",
    "위의사실을증명합니다", "위와같이재학하고있음을증명합니다",
    "1종보통", "2종보통", "1종대형", "조건", "간",
    "certificate", "sex", "male", "female", "nationality", "president",
    "republicofkorea",
}

_BANK_COMMON_NON_NAMES = {
    "입금", "출금", "이체", "급여", "결제", "카드", "이자", "합계", "잔액",
    "예금", "신규", "정상", "지점", "안내", "확인", "발급", "고객", "번호",
    "계좌", "은행", "과목", "종류", "통장", "거래", "내역", "원화", "별단",
}


def _pad_and_clamp_box(
    w: int,
    h: int,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    pad_x_ratio: float = 0.04,
    pad_y_ratio: float = 0.08,
) -> BoundingBox:
    """바운딩 박스에 상하좌우 안전 여백을 추가하고 이미지 경계 안으로 클램핑합니다."""
    if x2 < x1:
        x1, x2 = x2, x1
    if y2 < y1:
        y1, y2 = y2, y1

    bw = max(1.0, x2 - x1)
    bh = max(1.0, y2 - y1)
    px = max(4, int(round(w * 0.004)), int(round(bw * pad_x_ratio)))
    py = max(4, int(round(h * 0.004)), int(round(bh * pad_y_ratio)))

    min_w = min(w, max(10, int(w * 0.012)))
    min_h = min(h, max(10, int(h * 0.012)))

    cx1 = max(0, min(max(0, w - min_w), int(round(x1)) - px))
    cy1 = max(0, min(max(0, h - min_h), int(round(y1)) - py))
    cx2 = max(cx1 + min_w, min(w, int(round(x2)) + px))
    cy2 = max(cy1 + min_h, min(h, int(round(y2)) + py))
    return BoundingBox(x1=cx1, y1=cy1, x2=cx2, y2=cy2)


def _unrotate_box_coords(
    rx1: float,
    ry1: float,
    rx2: float,
    ry2: float,
    deg_ccw: int,
    orig_w: int,
    orig_h: int,
) -> tuple[float, float, float, float]:
    """`img.rotate(deg_ccw, expand=True)` 정방향 이미지 좌표를 원본(0°) 이미지 좌표로 역변환합니다."""
    if deg_ccw == 180:
        return (orig_w - rx2, orig_h - ry2, orig_w - rx1, orig_h - ry1)
    if deg_ccw == 90:
        return (orig_w - ry2, rx1, orig_w - ry1, rx2)
    if deg_ccw == 270:
        return (ry1, orig_h - rx2, ry2, orig_h - rx1)
    return (rx1, ry1, rx2, ry2)


def _scale_ratio_box(w: int, h: int, rx1: float, ry1: float, rx2: float, ry2: float) -> BoundingBox:
    return _pad_and_clamp_box(w, h, w * rx1, h * ry1, w * rx2, h * ry2, pad_x_ratio=0.0, pad_y_ratio=0.0)


def _box_iou(a: BoundingBox, b: BoundingBox) -> float:
    ix1 = max(a.x1, b.x1)
    iy1 = max(a.y1, b.y1)
    ix2 = min(a.x2, b.x2)
    iy2 = min(a.y2, b.y2)
    if ix2 <= ix1 or iy2 <= iy1:
        return 0.0
    inter = (ix2 - ix1) * (iy2 - iy1)
    union = a.area + b.area - inter
    return inter / max(1, union)


def _box_overlap_ratio(inner: BoundingBox, outer: BoundingBox) -> float:
    ix1 = max(inner.x1, outer.x1)
    iy1 = max(inner.y1, outer.y1)
    ix2 = min(inner.x2, outer.x2)
    iy2 = min(inner.y2, outer.y2)
    if ix2 <= ix1 or iy2 <= iy1:
        return 0.0
    inter = (ix2 - ix1) * (iy2 - iy1)
    return inter / max(1, min(inner.area, outer.area))


class PrivacyDetector:
    """외부 API 전송 없이 로컬 사전학습 모델(OpenCV YuNet/Haar + WinOCR/로컬OCR)로 동작하는 탐지기."""

    def __init__(self) -> None:
        self._yunet_bytes: bytes | None = self._load_yunet_bytes()
        self._haar_cascades: list[Any] = self._load_haar_cascades()
        self._winocr_langs: list[str] = self._detect_winocr_langs()
        self._rapidocr_engine: Any = self._try_load_rapidocr()

    @staticmethod
    def _load_yunet_bytes() -> bytes | None:
        if not _HAS_CV2 or not hasattr(cv2, "FaceDetectorYN"):
            return None
        candidates = (
            LOCAL_MODELS_DIR / "face_detection_yunet_2023mar.onnx",
            PROJECT_ROOT / "models" / "face_detection_yunet_2023mar.onnx",
        )
        for path in candidates:
            if path.is_file() and path.stat().st_size > 10_000:
                try:
                    return path.read_bytes()
                except Exception:
                    continue
        return None

    @staticmethod
    def _load_haar_cascades() -> list[Any]:
        if not _HAS_CV2:
            return []
        cascades: list[Any] = []
        base = getattr(cv2.data, "haarcascades", "")
        for xml_name in ("haarcascade_frontalface_default.xml", "haarcascade_frontalface_alt2.xml"):
            xml_path = Path(base) / xml_name
            if xml_path.is_file():
                try:
                    clf = cv2.CascadeClassifier(str(xml_path))
                    if not clf.empty():
                        cascades.append(clf)
                except Exception:
                    pass
        return cascades

    @staticmethod
    def _detect_winocr_langs() -> list[str]:
        if not _HAS_WINOCR or _WinOcrEngine is None:
            return []
        try:
            avail = [lang.language_tag for lang in _WinOcrEngine.available_recognizer_languages]
            ordered: list[str] = []
            for preferred in ("ko", "ko-KR", "en-US", "en"):
                if preferred in avail and preferred not in ordered:
                    ordered.append(preferred)
            for tag in avail:
                if tag not in ordered:
                    ordered.append(tag)
            return ordered
        except Exception:
            return ["ko"]

    @staticmethod
    def _try_load_rapidocr() -> Any:
        try:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-not-found]
            return RapidOCR()
        except Exception:
            return None

    def get_engine_status_summary(self) -> str:
        """현재 활성화된 로컬 모델 백엔드 요약 문자열을 반환합니다."""
        face_str = (
            "OpenCV YuNet(ONNX)"
            if self._yunet_bytes
            else ("OpenCV Haar" if self._haar_cascades else "미설치")
        )
        if self._winocr_langs:
            ocr_str = f"WinOCR({','.join(self._winocr_langs[:2])})"
        elif self._rapidocr_engine is not None:
            ocr_str = "RapidOCR(ONNX)"
        else:
            ocr_str = "미설치"
        pattern_str = "QR·바코드·직인" if _HAS_CV2 else "비활성"
        return f"얼굴: {face_str} | 텍스트: {ocr_str} | 패턴: {pattern_str}"

    def analyze_image(self, image_path: str | Path) -> DetectionResult:
        """로컬 이미지 파일을 읽어 외부 전송 없이 민감 영역을 탐지합니다."""
        path = Path(image_path)
        if not path.is_file() or path.stat().st_size == 0:
            return self._build_placeholder_or_error_result(
                path,
                is_placeholder=True,
                note=f"샘플 파일({to_safe_display_path(path)})이 비어 있어(0 byte) 시나리오 기본 레이아웃을 표시합니다.",
            )

        try:
            with Image.open(path) as raw_img:
                exif = raw_img.getexif()
                has_gps = bool(exif and (34853 in exif))
                rgb_img = ImageOps.exif_transpose(raw_img).convert("RGB")
        except Exception as exc:
            safe_err = mask_sensitive_text(str(exc))
            return self._build_placeholder_or_error_result(
                path,
                is_placeholder=True,
                note=f"이미지 디코딩 실패(손상 또는 비이미지 파일): {safe_err}",
            )

        return self._run_local_pipeline(rgb_img, path, has_gps=has_gps, page_index=None)

    def analyze_pil_image(
        self,
        image: Image.Image,
        source_path: str | Path,
        page_index: int | None = None,
    ) -> DetectionResult:
        """렌더링된 `PIL.Image`(PDF 페이지 등)를 로컬 모델로 직접 분석합니다."""
        path = Path(source_path)
        try:
            rgb_img = image.convert("RGB")
        except Exception as exc:
            safe_err = mask_sensitive_text(str(exc))
            return self._build_placeholder_or_error_result(
                path,
                is_placeholder=True,
                page_index=page_index,
                note=f"페이지 이미지 변환 실패: {safe_err}",
            )
        return self._run_local_pipeline(rgb_img, path, has_gps=False, page_index=page_index)

    # ==========================================================================
    # 핵심 온디바이스 로컬 파이프라인 (자동 회전 복원 포함)
    # ==========================================================================
    def _run_local_pipeline(
        self,
        rgb_img: Image.Image,
        source_path: Path,
        has_gps: bool,
        page_index: int | None,
    ) -> DetectionResult:
        orig_w, orig_h = rgb_img.size
        notes: list[str] = []
        active_tags: list[str] = []

        if not _HAS_CV2 and not self._winocr_langs and self._rapidocr_engine is None:
            return self._build_placeholder_or_error_result(
                source_path,
                width=orig_w,
                height=orig_h,
                is_placeholder=False,
                page_index=page_index,
                note="로컬 모델 패키지(opencv-python, winocr)가 설치되지 않아 안전 폴백 모드로 동작합니다.",
            )

        # 1) 로컬 신경망 OCR + 거꾸로/옆으로 찍힌 문서 자동 회전 감지(0°/180°/90°/270°)
        upright_img, rot_deg, ocr_segments, full_text, ocr_tag = self._extract_ocr_with_autorotate(rgb_img)
        up_w, up_h = upright_img.size
        if ocr_tag:
            active_tags.append(ocr_tag)
        if rot_deg != 0:
            notes.append(f"회전된 문서/이미지를 자동 감지({rot_deg}° 보정)하여 정방향 탐지 후 원본 좌표로 매핑했습니다.")

        # 2) 문서/신분증 vs 일상 사진/셀카 장면 판별
        is_document = self._is_document_scene(upright_img, ocr_segments, full_text, page_index)

        # 3) 로컬 얼굴 탐지 (정방향 이미지 기준)
        face_boxes, face_tag = self._detect_faces_local(upright_img)
        if face_tag:
            active_tags.append(face_tag)

        up_regions: list[DetectedRegion] = []
        up_regions.extend(self._classify_face_regions(face_boxes, up_w, up_h, is_document))

        # 4) OCR 텍스트 기반 세부 개인정보 / 맥락 단서 분류 (정방향 이미지 기준)
        ocr_regions = self._classify_ocr_regions(ocr_segments, full_text, up_w, up_h, is_document)
        up_regions.extend(ocr_regions)

        # 5) 문서 시각 패턴 탐지 (QR/바코드 + 붉은 직인/인감)
        if _HAS_CV2:
            qr_bar_regions = self._detect_qr_and_barcodes_local(upright_img, up_w, up_h, is_document)
            for cand in qr_bar_regions:
                if not any(_box_overlap_ratio(cand.bbox, ex.bbox) > 0.65 for ex in up_regions):
                    up_regions.append(cand)

            if is_document:
                seal_regions = self._detect_red_seals_local(upright_img, up_w, up_h)
                for cand in seal_regions:
                    if not any(_box_overlap_ratio(cand.bbox, ex.bbox) > 0.55 for ex in up_regions):
                        up_regions.append(cand)

        # 회전 보정이 있었다면 모든 바운딩박스를 원본(0°) 좌표계로 역변환
        if rot_deg != 0:
            for reg in up_regions:
                ox1, oy1, ox2, oy2 = _unrotate_box_coords(
                    reg.bbox.x1, reg.bbox.y1, reg.bbox.x2, reg.bbox.y2,
                    deg_ccw=rot_deg, orig_w=orig_w, orig_h=orig_h,
                )
                reg.bbox = _pad_and_clamp_box(orig_w, orig_h, ox1, oy1, ox2, oy2, pad_x_ratio=0.0, pad_y_ratio=0.0)

        regions = self._deduplicate_regions(up_regions)

        scene_kor = "문서/신분증 모드" if is_document else "일상/셀카 사진 모드"
        engine_label = "+".join(active_tags) if active_tags else "local_cv"
        page_prefix = f"PDF {page_index + 1}p " if page_index is not None else ""
        notes.insert(
            0,
            f"{page_prefix}온디바이스 로컬 탐지 완료 [{scene_kor} | {engine_label}] "
            f"(외부 서버 전송 0건, 해상도 {orig_w}x{orig_h}px)",
        )
        if has_gps:
            notes.append("EXIF GPS 위치 메타데이터가 감지되었습니다. 보정 저장 시 자동 제거됩니다.")
        if not regions:
            notes.append("자동 탐지된 민감 항목이 없습니다. 필요 시 '+ 수동 추가'로 영역을 지정할 수 있습니다.")

        return DetectionResult(
            image_path=source_path,
            image_width=orig_w,
            image_height=orig_h,
            overall_risk_level=self._compute_overall_risk(regions),
            detection_mode=f"local_ondevice:{engine_label}",
            has_exif_gps=has_gps,
            is_placeholder=False,
            page_index=page_index,
            regions=regions,
            notes=notes,
        )

    # ==========================================================================
    # 1. 로컬 얼굴 탐지 (OpenCV YuNet ONNX / Haar Cascade)
    # ==========================================================================
    def _detect_faces_local(
        self, rgb_img: Image.Image
    ) -> tuple[list[tuple[int, int, int, int, float]], str]:
        if not _HAS_CV2:
            return [], ""

        orig_w, orig_h = rgb_img.size
        max_dim = 1280
        scale = min(1.0, max_dim / max(orig_w, orig_h))
        if scale < 1.0:
            proc_w, proc_h = max(32, int(orig_w * scale)), max(32, int(orig_h * scale))
            proc_img = rgb_img.resize((proc_w, proc_h), resample=Image.Resampling.BILINEAR)
        else:
            proc_w, proc_h = orig_w, orig_h
            proc_img = rgb_img

        bgr = np.asarray(proc_img, dtype=np.uint8)[:, :, ::-1].copy()
        detected: list[tuple[int, int, int, int, float]] = []

        if self._yunet_bytes is not None:
            try:
                model_buf = np.frombuffer(self._yunet_bytes, dtype=np.uint8)
                empty_cfg = np.empty(0, dtype=np.uint8)
                detector = cv2.FaceDetectorYN.create(
                    "onnx", model_buf, empty_cfg, (proc_w, proc_h), 0.55, 0.3, 5000
                )
                _, faces = detector.detect(bgr)
                if faces is not None:
                    for row in faces:
                        fx, fy, fw, fh = float(row[0]), float(row[1]), float(row[2]), float(row[3])
                        score = float(row[-1])
                        if fw < 14 or fh < 14:
                            continue
                        detected.append(
                            (
                                int(round(fx / scale)),
                                int(round(fy / scale)),
                                int(round((fx + fw) / scale)),
                                int(round((fy + fh) / scale)),
                                score,
                            )
                        )
                return detected, "yunet"
            except Exception:
                pass

        if self._haar_cascades:
            gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
            gray = cv2.equalizeHist(gray)
            min_side = max(24, int(min(proc_w, proc_h) * 0.05))
            for clf in self._haar_cascades:
                rects = clf.detectMultiScale(
                    gray, scaleFactor=1.12, minNeighbors=5, minSize=(min_side, min_side)
                )
                for rx, ry, rw, rh in rects:
                    detected.append(
                        (
                            int(round(rx / scale)),
                            int(round(ry / scale)),
                            int(round((rx + rw) / scale)),
                            int(round((ry + rh) / scale)),
                            0.80,
                        )
                    )
                if detected:
                    break
            return detected, "haar"

        return [], ""

    def _classify_face_regions(
        self,
        face_boxes: list[tuple[int, int, int, int, float]],
        width: int,
        height: int,
        is_document: bool,
    ) -> list[DetectedRegion]:
        if not face_boxes:
            return []

        sorted_faces = sorted(
            face_boxes,
            key=lambda b: max(1, (b[2] - b[0]) * (b[3] - b[1])),
            reverse=True,
        )
        largest_area = max(
            1, (sorted_faces[0][2] - sorted_faces[0][0]) * (sorted_faces[0][3] - sorted_faces[0][1])
        )
        regions: list[DetectedRegion] = []

        for idx, (x1, y1, x2, y2, score) in enumerate(sorted_faces):
            bbox = _pad_and_clamp_box(width, height, x1, y1, x2, y2, pad_x_ratio=0.06, pad_y_ratio=0.08)
            area = (x2 - x1) * (y2 - y1)

            if is_document:
                face_lbl = "신분증 / 문서 증명사진 얼굴" if idx == 0 else "신분증 보조(홀로그램) 얼굴"
                regions.append(
                    DetectedRegion(
                        region_id=f"face_{idx + 1}",
                        label=face_lbl,
                        category=RiskCategory.DIRECT_PII,
                        risk_level=RiskLevel.CRITICAL,
                        bbox=bbox,
                        reason="[로컬 얼굴모델] 문서·신분증 내 증명사진 얼굴 노출로 명의도용 및 딥페이크 악용 위험이 있습니다.",
                        confidence=round(score, 2),
                        recommended_action="모자이크",
                    )
                )
            else:
                if idx == 0 and (len(sorted_faces) == 1 or area >= width * height * 0.0025):
                    regions.append(
                        DetectedRegion(
                            region_id=f"face_{idx + 1}",
                            label="본인 얼굴 (셀카 / 주 인물)",
                            category=RiskCategory.DIRECT_PII,
                            risk_level=RiskLevel.MEDIUM,
                            bbox=bbox,
                            reason="[로컬 얼굴모델] 사진의 주 인물 얼굴입니다. SNS 게시 목적에 따라 '원본 유지' 또는 보호를 선택하세요.",
                            confidence=round(score, 2),
                            recommended_action="원본 유지",
                        )
                    )
                else:
                    action = "AI 자연 대체" if area < largest_area * 0.65 else "모자이크"
                    regions.append(
                        DetectedRegion(
                            region_id=f"face_{idx + 1}",
                            label="제3자 / 배경 행인 얼굴",
                            category=RiskCategory.DIRECT_PII,
                            risk_level=RiskLevel.HIGH,
                            bbox=bbox,
                            reason="[로컬 얼굴모델] 동의 없는 제3자(행인) 얼굴 노출로 초상권 침해 위험이 있습니다.",
                            confidence=round(score, 2),
                            recommended_action=action,
                        )
                    )
        return regions

    # ==========================================================================
    # 2. 로컬 신경망 OCR + 자동 회전 감지 (0° / 180° / 90° / 270°)
    # ==========================================================================
    @staticmethod
    def _ocr_readability_score(full_text: str) -> float:
        """회전된 이미지에서 발생하는 깨진 한자/기호 대비 정상 한글·영문·숫자 비율 점수를 계산합니다."""
        if not full_text:
            return 0.0
        low = full_text.lower()
        compact = re.sub(r"\s+", "", low)
        if not compact:
            return 0.0

        kw_bonus = sum(12.0 for kw in _DOC_STRONG_KEYWORDS if kw in compact)
        kw_bonus += sum(6.0 for kw in _DOC_GENERAL_KEYWORDS if kw in compact)
        hangul_cnt = len(re.findall(r"[가-힣]", compact))
        latin_word_cnt = len(re.findall(r"[a-z]{3,}", low)) * 3
        garble_cnt = len(_RE_CJK_GARBLE.findall(compact)) * 8
        return float(kw_bonus + hangul_cnt + latin_word_cnt - garble_cnt)

    def _extract_ocr_with_autorotate(
        self, rgb_img: Image.Image
    ) -> tuple[Image.Image, int, list[_OCRBox], str, str]:
        segs_0, txt_0, tag = self._extract_local_ocr_single(rgb_img)
        if not tag:
            return rgb_img, 0, segs_0, txt_0, tag

        score_0 = self._ocr_readability_score(txt_0)
        garble_0 = len(_RE_CJK_GARBLE.findall(txt_0))

        # 이미 정방향 가독성이 충분히 높고 깨진 한자 비율이 낮으면 즉시 반환 (고속 처리)
        if score_0 >= 25.0 and garble_0 <= 1:
            return rgb_img, 0, segs_0, txt_0, tag

        # 텍스트가 있으나 한자/특수문자로 깨졌거나(거꾸로/옆으로 찍힌 신분증·문서) 가독성이 낮을 때 회전 탐색
        if len(segs_0) >= 3 and (garble_0 >= 2 or score_0 < 14.0):
            best_img = rgb_img
            best_deg = 0
            best_segs = segs_0
            best_txt = txt_0
            best_score = score_0

            for deg in (180, 90, 270):
                rot_img = rgb_img.rotate(deg, expand=True)
                r_segs, r_txt, _ = self._extract_local_ocr_single(rot_img)
                r_score = self._ocr_readability_score(r_txt)
                if r_score > best_score + 10.0:
                    best_score = r_score
                    best_img = rot_img
                    best_deg = deg
                    best_segs = r_segs
                    best_txt = r_txt

            return best_img, best_deg, best_segs, best_txt, tag

        return rgb_img, 0, segs_0, txt_0, tag

    def _extract_local_ocr_single(
        self, rgb_img: Image.Image
    ) -> tuple[list[_OCRBox], str, str]:
        orig_w, orig_h = rgb_img.size

        if self._winocr_langs:
            lang = self._winocr_langs[0]
            try:
                # 1x 기본 해상도 OCR (간판/큰 텍스트 인식에 유리)
                segs_1x, lines_1x = self._run_winocr_at_scale(rgb_img, lang, scale=1.0)

                # 저해상도 이미지(<1100px)는 2x 업스케일 보조 패스를 병합해 작은 문서 글자도 포착
                if max(orig_w, orig_h) < 1100:
                    segs_2x, lines_2x = self._run_winocr_at_scale(rgb_img, lang, scale=2.0)
                    for s2 in segs_2x:
                        b2 = BoundingBox(s2.x1, s2.y1, s2.x2, s2.y2)
                        if not any(
                            _box_overlap_ratio(b2, BoundingBox(s1.x1, s1.y1, s1.x2, s1.y2)) > 0.55
                            for s1 in segs_1x
                        ):
                            segs_1x.append(s2)
                    all_lines = lines_1x + [ln for ln in lines_2x if ln not in lines_1x]
                else:
                    all_lines = lines_1x

                return segs_1x, "\n".join(all_lines), f"winocr({lang})"
            except Exception:
                pass

        if self._rapidocr_engine is not None and _HAS_CV2:
            try:
                arr = np.asarray(rgb_img, dtype=np.uint8)[:, :, ::-1]
                ocr_out, _ = self._rapidocr_engine(arr)
                segments: list[_OCRBox] = []
                full_lines: list[str] = []
                for item in ocr_out or []:
                    pts, txt, _ = item
                    txt = str(txt).strip()
                    if not txt:
                        continue
                    full_lines.append(txt)
                    xs = [float(p[0]) for p in pts]
                    ys = [float(p[1]) for p in pts]
                    segments.append(
                        _OCRBox(text=txt, x1=int(min(xs)), y1=int(min(ys)), x2=int(max(xs)), y2=int(max(ys)))
                    )
                return segments, "\n".join(full_lines), "rapidocr"
            except Exception:
                pass

        return [], "", ""

    @staticmethod
    def _run_winocr_at_scale(
        rgb_img: Image.Image, lang: str, scale: float
    ) -> tuple[list[_OCRBox], list[str]]:
        if scale != 1.0:
            w, h = rgb_img.size
            proc_img = rgb_img.resize((int(w * scale), int(h * scale)), resample=Image.Resampling.BICUBIC)
        else:
            proc_img = rgb_img

        res = winocr.recognize_pil_sync(proc_img, lang)
        segments: list[_OCRBox] = []
        full_lines: list[str] = []

        for line in res.get("lines", []):
            line_txt = str(line.get("text", "")).strip()
            if line_txt:
                full_lines.append(line_txt)
            words = line.get("words", [])
            if not words:
                continue

            clusters: list[list[dict[str, Any]]] = [[words[0]]]
            for w_item in words[1:]:
                prev_r = clusters[-1][-1]["bounding_rect"]
                curr_r = w_item["bounding_rect"]
                prev_end = float(prev_r["x"]) + float(prev_r["width"])
                gap = float(curr_r["x"]) - prev_end
                avg_h = max(8.0, (float(prev_r["height"]) + float(curr_r["height"])) * 0.5)
                if gap > max(26.0 * scale, avg_h * 1.65):
                    clusters.append([w_item])
                else:
                    clusters[-1].append(w_item)

            for cl in clusters:
                txt = " ".join(str(x.get("text", "")).strip() for x in cl).strip()
                if not txt:
                    continue
                x1 = min(float(x["bounding_rect"]["x"]) for x in cl) / scale
                y1 = min(float(x["bounding_rect"]["y"]) for x in cl) / scale
                x2 = max(float(x["bounding_rect"]["x"]) + float(x["bounding_rect"]["width"]) for x in cl) / scale
                y2 = max(float(x["bounding_rect"]["y"]) + float(x["bounding_rect"]["height"]) for x in cl) / scale
                segments.append(
                    _OCRBox(
                        text=txt,
                        x1=int(round(x1)),
                        y1=int(round(y1)),
                        x2=int(round(x2)),
                        y2=int(round(y2)),
                    )
                )
        return segments, full_lines

    def _is_document_scene(
        self,
        rgb_img: Image.Image,
        segments: list[_OCRBox],
        full_text: str,
        page_index: int | None,
    ) -> bool:
        """문서/신분증/통장 이미지인지, 일상/셀카 사진인지 로컬 특징으로 판별합니다."""
        if page_index is not None:
            return True

        compact = re.sub(r"\s+", "", full_text).lower()
        if any(kw in compact for kw in _DOC_STRONG_KEYWORDS):
            return True

        doc_kw_hits = sum(1 for kw in _DOC_GENERAL_KEYWORDS if kw in compact)
        if doc_kw_hits >= 2:
            return True

        if _HAS_CV2:
            small = rgb_img.resize((160, 160), resample=Image.Resampling.BILINEAR)
            arr = np.asarray(small, dtype=np.uint8)
            hsv = cv2.cvtColor(arr, cv2.COLOR_RGB2HSV)
            light_low_sat = np.mean((hsv[:, :, 1] < 42) & (hsv[:, :, 2] > 175))
            if light_low_sat > 0.50 and len(segments) >= 4:
                return True

        return False

    def _classify_ocr_regions(
        self,
        segments: list[_OCRBox],
        full_text: str,
        width: int,
        height: int,
        is_document: bool,
    ) -> list[DetectedRegion]:
        if not segments:
            return []

        compact_doc = re.sub(r"\s+", "", full_text).lower()
        is_bank_doc = any(k in compact_doc for k in ("통장", "예금", "계좌", "은행", "뱅크", "금고", "account"))
        is_id_or_driver = any(k in compact_doc for k in ("주민등록증", "운전면허", "면허증", "적성검사", "license"))

        regions: list[DetectedRegion] = []
        consumed_indices: set[int] = set()

        # Pass A: 한·영 표 형식 문서에서 [항목 헤더 셀] -> 우측 [값 셀] 자동 매칭
        if is_document:
            for i, seg in enumerate(segments):
                norm = re.sub(r"[\s:：·\-\[\]()「」]", "", seg.text).lower()
                if norm in _HEADER_ONLY_MAP:
                    consumed_indices.add(i)
                    label_name, cat, r_level, reason = _HEADER_ONLY_MAP[norm]
                    best_j: int | None = None
                    best_dx = width
                    for j, cand in enumerate(segments):
                        if j == i or j in consumed_indices:
                            continue
                        cand_norm = re.sub(r"[\s:：·\-]", "", cand.text).lower()
                        if cand_norm in _HEADER_ONLY_MAP or cand_norm in _BOILERPLATE_IGNORE:
                            continue
                        dy = abs(cand.cy - seg.cy)
                        dx = cand.x1 - seg.x2
                        max_tol_y = max(seg.height, cand.height) * 1.15
                        if dy <= max_tol_y and -14 <= dx <= width * 0.55:
                            if dx < best_dx:
                                best_dx = dx
                                best_j = j
                    if best_j is not None:
                        val_seg = segments[best_j]
                        consumed_indices.add(best_j)
                        regions.append(
                            DetectedRegion(
                                region_id=f"ocr_tbl_{best_j}",
                                label=label_name,
                                category=cat,
                                risk_level=r_level,
                                bbox=_pad_and_clamp_box(width, height, val_seg.x1, val_seg.y1, val_seg.x2, val_seg.y2),
                                reason=f"[로컬 OCR] {reason}",
                                confidence=0.92,
                                recommended_action="모자이크",
                            )
                        )

        # Pass B: 각 세그먼트 텍스트 패턴 기반 정밀 분류
        ssn_or_driver_boxes: list[_OCRBox] = []
        address_boxes: list[_OCRBox] = []

        for i, seg in enumerate(segments):
            if i in consumed_indices:
                continue

            raw = seg.text.strip()
            compact = re.sub(r"\s+", "", raw)
            compact_low = compact.lower()
            if len(compact) < 2 or compact_low in _BOILERPLATE_IGNORE:
                continue

            matched = self._match_single_text_segment(
                raw=raw,
                compact=compact,
                compact_low=compact_low,
                seg=seg,
                width=width,
                height=height,
                is_document=is_document,
                is_bank_doc=is_bank_doc,
                is_id_or_driver=is_id_or_driver,
            )
            if matched is not None:
                consumed_indices.add(i)
                regions.append(matched)
                if "주민등록번호" in matched.label or "운전면허번호" in matched.label:
                    ssn_or_driver_boxes.append(seg)
                if "주소" in matched.label:
                    address_boxes.append(seg)

        # Pass C: 신분증/운전면허증의 단독 한글 성명 및 2줄째 상세 주소(동·호수·건물명) 보완 탐지
        if is_document:
            for i, seg in enumerate(segments):
                if i in consumed_indices:
                    continue
                compact_clean = re.sub(r"[\s:：·.,]", "", seg.text)
                if compact_clean.lower() in _BOILERPLATE_IGNORE or compact_clean.lower() in _HEADER_ONLY_MAP:
                    continue

                # (c-1) 주소 바로 아래 줄에 이어지는 동·호수/건물명 상세 주소
                if address_boxes and (
                    _RE_ADDR_DETAIL_CONT.search(seg.text)
                    or any(
                        0 <= seg.y1 - ab.y2 <= max(20, ab.height * 1.4)
                        and abs(seg.x1 - ab.x1) <= width * 0.12
                        and any(c.isdigit() for c in seg.text)
                        for ab in address_boxes
                    )
                ):
                    regions.append(
                        DetectedRegion(
                            region_id=f"ocr_addr2_{i}",
                            label="상세 주소 (동·호수/건물명)",
                            category=RiskCategory.DIRECT_PII,
                            risk_level=RiskLevel.CRITICAL,
                            bbox=_pad_and_clamp_box(width, height, seg.x1, seg.y1, seg.x2, seg.y2),
                            reason="[로컬 OCR] 상세 주소(동·호수·건물명)가 노출됩니다.",
                            confidence=0.88,
                            recommended_action="모자이크",
                        )
                    )
                    consumed_indices.add(i)
                    continue

                # (c-2) 신분증/면허증 단독 한글 성명 (2~4자, 금융 통장 일반 용어 제외)
                if (
                    not is_bank_doc
                    and (is_id_or_driver or ssn_or_driver_boxes)
                    and _RE_PURE_HANGUL_NAME.match(compact_clean)
                    and compact_clean not in _BANK_COMMON_NON_NAMES
                ):
                    if not any(
                        compact_clean.endswith(suf)
                        for suf in ("증명", "면허", "보통", "대형", "소형", "특수", "학번", "주소", "은행", "검사", "기간")
                    ):
                        regions.append(
                            DetectedRegion(
                                region_id=f"ocr_name_{i}",
                                label="성명",
                                category=RiskCategory.DIRECT_PII,
                                risk_level=RiskLevel.CRITICAL,
                                bbox=_pad_and_clamp_box(width, height, seg.x1, seg.y1, seg.x2, seg.y2),
                                reason="[로컬 OCR] 신분증/면허증 내 개인 성명이 직접 노출됩니다.",
                                confidence=0.88,
                                recommended_action="모자이크",
                            )
                        )
                        consumed_indices.add(i)

        return regions

    def _match_single_text_segment(
        self,
        raw: str,
        compact: str,
        compact_low: str,
        seg: _OCRBox,
        width: int,
        height: int,
        is_document: bool,
        is_bank_doc: bool,
        is_id_or_driver: bool,
    ) -> DetectedRegion | None:
        bbox = _pad_and_clamp_box(width, height, seg.x1, seg.y1, seg.x2, seg.y2)

        # 1) 운전면허번호
        if _RE_DRIVER_NO.search(raw) or ("면허번호" in compact and any(c.isdigit() for c in compact)):
            return DetectedRegion(
                region_id="tmp",
                label="운전면허번호",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 운전면허번호 노출 시 렌터카·모빌리티 계정 도용 위험이 있습니다.",
                recommended_action="모자이크",
            )

        # 2) 주민등록번호 (한글/영문 SSN 포함)
        if (
            _RE_SSN.search(raw)
            or ("주민등록번호" in compact and any(c.isdigit() for c in compact))
            or ("ssn" in compact_low and any(c.isdigit() for c in compact))
        ):
            return DetectedRegion(
                region_id="tmp",
                label="주민등록번호",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 주민등록번호 노출로 명의도용 및 본인인증 침해 위험이 치명적입니다.",
                recommended_action="모자이크",
            )

        # 3) 운전면허 암호일련번호 (영문+숫자 혼합 5~8자)
        alnum_up = re.sub(r"[^A-Za-z0-9]", "", compact).upper()
        if (
            is_id_or_driver
            and _RE_ENCRYPT_SERIAL.match(alnum_up)
            and any(c.isalpha() for c in alnum_up)
            and any(c.isdigit() for c in alnum_up)
        ):
            return DetectedRegion(
                region_id="tmp",
                label="암호일련번호",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 운전면허 진위확인용 암호일련번호가 노출됩니다.",
                recommended_action="모자이크",
            )

        # 4) 휴대전화번호 & 지역 전화번호
        if _RE_MOBILE.search(raw):
            return DetectedRegion(
                region_id="tmp",
                label="휴대전화 / 연락처",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 개인 휴대전화번호 노출로 스팸·보이스피싱 표적이 될 수 있습니다.",
                recommended_action="모자이크",
            )
        if _RE_REGIONAL_TEL.search(raw):
            act = "모자이크" if is_document else "AI 자연 대체"
            return DetectedRegion(
                region_id="tmp",
                label="지역 전화번호 (위치 단서)",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 지역번호·매장/지점 전화번호 검색으로 정확한 위치가 역추적됩니다.",
                recommended_action=act,
            )

        # 5) 영문/국문 문서 발급·진위확인 번호 (AUTHENTICATION NO 등)
        if (
            any(k in compact_low for k in ("문서번호", "발급번호", "증명번호"))
            or _RE_AUTH_CODE.search(raw)
            or re.search(r"제\s*\d+.*호", raw)
        ):
            return DetectedRegion(
                region_id="tmp",
                label="문서 발급 / 진위확인 번호",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 증명서 진위확인 번호 노출로 원본 문서 조회·검증 악용 위험이 있습니다.",
                recommended_action="모자이크",
            )

        # 5-b) 관할 발급기관장 명의 (예: 울산광역시경찰청장, OO구청장 등 - '광역시' 주소 규칙보다 먼저 판별)
        if any(
            k in compact_low
            for k in ("경찰청", "경표청장", "광역시경", "구청장", "시장", "군수", "총장", "세무서장")
        ):
            return DetectedRegion(
                region_id="tmp",
                label="발급기관 / 직인 명의",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 발급기관 및 관할 지자체·경찰청 노출로 거주·취득 권역이 유추됩니다.",
                recommended_action="모자이크",
            )

        # 6) 계좌번호 / 금융식별번호
        if not _RE_SINGLE_DATE.search(raw) and (
            _RE_ACCOUNT_HYPHEN.search(raw)
            or (is_bank_doc and _RE_LONG_DIGITS.search(compact))
            or (any(k in compact_low for k in ("계좌", "고객번호", "accountholder")) and any(c.isdigit() for c in compact))
        ):
            return DetectedRegion(
                region_id="tmp",
                label="계좌번호 / 금융식별번호",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 금융 계좌번호 노출로 금융 사기 및 대포통장 도용 위험이 있습니다.",
                recommended_action="모자이크",
            )

        # 7) 기간 / 발급일자 / 유효기간 / 적성검사 기간 / 영문 날짜
        if (
            _RE_DATE_RANGE.search(raw)
            or _RE_EN_MONTH_DATE.search(raw)
            or any(k in compact for k in ("적성검사", "유효기간", "재학기간", "조회기간", "개설일", "기준일", "발급일"))
            or (is_document and _RE_SINGLE_DATE.search(raw))
        ):
            if "생년월일" in compact or "출생" in compact or "birth" in compact_low:
                return DetectedRegion(
                    region_id="tmp",
                    label="생년월일",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.HIGH,
                    bbox=bbox,
                    reason="[로컬 OCR] 생년월일 정보가 직접 노출됩니다.",
                    recommended_action="모자이크",
                )
            return DetectedRegion(
                region_id="tmp",
                label="발급일 / 유효·조회 기간",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 발급일·적성검사/유효기간은 진위확인 및 개인 이력 추론에 악용될 수 있습니다.",
                recommended_action="모자이크",
            )

        # 8) 주소 (국문 도로명/지번 및 영문 주소)
        if (
            any(prov in compact for prov in _ADDRESS_PROVINCES)
            or _RE_ROAD_OR_LOT.search(raw)
            or _RE_EN_ADDRESS.search(raw)
            or (any(k in compact_low for k in ("주소", "거주지", "아파트", "번지", "residentialaddress")) and len(compact) >= 5)
        ):
            if is_document:
                return DetectedRegion(
                    region_id="tmp",
                    label="상세 주소",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=bbox,
                    reason="[로컬 OCR] 문서/신분증 내 주소 정보가 직접 노출됩니다.",
                    recommended_action="모자이크",
                )
            return DetectedRegion(
                region_id="tmp",
                label="도로명 표지판 / 주소 단서",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 도로명·지번 표지판 텍스트로 촬영 위치가 즉시 특정됩니다.",
                recommended_action="AI 자연 대체",
            )

        # 9) 성명 / 예금주 (라벨+값 일체형, 한글+한자 표기, 영문 성명 표기)
        if (
            (is_document and _RE_HANJA_NAME.search(raw))
            or (is_document and _RE_EN_ROMAN_NAME.match(raw))
            or (any(k in compact_low for k in ("성명", "예금주", "신청인", "name:", "honggil-dong")) and len(compact) > 3)
        ):
            return DetectedRegion(
                region_id="tmp",
                label="성명 / 예금주",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 성명(실명) 정보가 노출됩니다.",
                recommended_action="모자이크",
            )

        # 10) 학번 / 등록번호 (국문 학번 및 영문 No. / Student ID)
        if (
            ("학번" in compact and any(c.isdigit() for c in compact))
            or ("studentid" in compact_low and any(c.isdigit() for c in compact))
            or (is_document and not is_bank_doc and _RE_STUDENT_DIGITS.search(compact))
            or (is_document and _RE_DOC_NO_EN.search(raw))
        ):
            return DetectedRegion(
                region_id="tmp",
                label="학번 / 증명서 등록번호",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.CRITICAL,
                bbox=bbox,
                reason="[로컬 OCR] 학번 또는 개인 증명서 번호가 노출됩니다.",
                recommended_action="모자이크",
            )

        # 11) 통장 거래내역 / 금액 / 잔액
        if is_bank_doc and (_RE_MONEY.search(raw) or any(k in compact for k in ("잔액", "입금", "출금"))):
            return DetectedRegion(
                region_id="tmp",
                label="거래내역 / 잔액",
                category=RiskCategory.DIRECT_PII,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 금융 거래 금액 및 잔액 정보가 노출됩니다.",
                recommended_action="모자이크",
            )

        # 12) 학교·학과 / 은행·지점 / 발급기관·직인·바코드 (국·영문)
        if any(
            k in compact_low
            for k in (
                "대학교", "대학원", "학과", "학부", "전공", "고등학교", "중학교",
                "university", "univ", "college", "dept.", "department", "engineering",
            )
        ):
            return DetectedRegion(
                region_id="tmp",
                label="학교 / 학과 / 소속 기관",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 소속 학교·학과 노출로 활동 반경 및 소속이 유추됩니다.",
                recommended_action="모자이크" if is_document else "AI 자연 대체",
            )
        if any(
            k in compact_low
            for k in (
                "은행", "뱅크", "금고", "신협", "지점", "주민센터", "세무서",
                "branch", "stamp", "signature", "barcode", "seal",
            )
        ):
            return DetectedRegion(
                region_id="tmp",
                label="은행·지점명 / 발급기관·직인",
                category=RiskCategory.CONTEXTUAL_CUE,
                risk_level=RiskLevel.HIGH,
                bbox=bbox,
                reason="[로컬 OCR] 개설 지점·직인·바코드 노출로 생활권 유추 및 위조 위험이 있습니다.",
                recommended_action="모자이크",
            )

        # 13) 일상/셀카 사진(비문서) 배경의 상호 간판·건물명 텍스트 (간판 전체가 가려지도록 넉넉한 여백 부여)
        if not is_document:
            has_meaningful_chars = bool(re.search(r"[가-힣A-Za-z]{2,}", compact))
            if has_meaningful_chars and seg.height >= max(9, int(height * 0.012)):
                return DetectedRegion(
                    region_id="tmp",
                    label="상호 간판 / 배경 위치 텍스트",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_pad_and_clamp_box(
                        width, height, seg.x1, seg.y1, seg.x2, seg.y2, pad_x_ratio=0.08, pad_y_ratio=0.18
                    ),
                    reason="[로컬 OCR] 배경 간판·상호·표지판 텍스트 검색으로 촬영 장소가 역추적될 수 있습니다.",
                    recommended_action="AI 자연 대체",
                )

        return None

    # ==========================================================================
    # 3. 문서 내 QR / 진위확인 바코드 및 붉은 직인(인감) 로컬 비전 탐지
    # ==========================================================================
    def _detect_qr_and_barcodes_local(
        self,
        rgb_img: Image.Image,
        width: int,
        height: int,
        is_document: bool,
    ) -> list[DetectedRegion]:
        if not _HAS_CV2:
            return []

        bgr = np.asarray(rgb_img, dtype=np.uint8)[:, :, ::-1].copy()
        found: list[DetectedRegion] = []

        try:
            qr = cv2.QRCodeDetector()
            ok, _, points, _ = qr.detectAndDecodeMulti(bgr)
            if ok and points is not None:
                for idx, pts in enumerate(points):
                    xs = [float(p[0]) for p in pts]
                    ys = [float(p[1]) for p in pts]
                    if max(xs) - min(xs) >= 16 and max(ys) - min(ys) >= 16:
                        found.append(
                            DetectedRegion(
                                region_id=f"qr_{idx + 1}",
                                label="QR 코드",
                                category=RiskCategory.CONTEXTUAL_CUE,
                                risk_level=RiskLevel.HIGH,
                                bbox=_pad_and_clamp_box(width, height, min(xs), min(ys), max(xs), max(ys)),
                                reason="[로컬 비전] QR 코드 스캔으로 URL 또는 원본 인증 정보가 노출될 수 있습니다.",
                                recommended_action="모자이크",
                            )
                        )
        except Exception:
            pass

        if is_document:
            try:
                gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
                grad_x = cv2.Sobel(gray, ddepth=cv2.CV_32F, dx=1, dy=0, ksize=-1)
                grad_y = cv2.Sobel(gray, ddepth=cv2.CV_32F, dx=0, dy=1, ksize=-1)
                grad = cv2.convertScaleAbs(cv2.subtract(np.abs(grad_x), np.abs(grad_y)))
                blurred = cv2.blur(grad, (9, 9))
                _, thresh = cv2.threshold(blurred, 150, 255, cv2.THRESH_BINARY)

                kw = max(15, int(width * 0.035))
                kh = max(5, int(height * 0.01))
                kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (kw, kh))
                closed = cv2.morphologyEx(thresh, cv2.MORPH_CLOSE, kernel)
                closed = cv2.erode(closed, None, iterations=2)
                closed = cv2.dilate(closed, None, iterations=2)

                contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
                for cnt in contours:
                    bx, by, bw, bh = cv2.boundingRect(cnt)
                    aspect = bw / max(1, bh)
                    if (
                        aspect >= 2.8
                        and bw >= width * 0.14
                        and bh >= height * 0.018
                        and bh <= height * 0.14
                        and by >= height * 0.55
                    ):
                        found.append(
                            DetectedRegion(
                                region_id="barcode_doc",
                                label="문서 진위확인 바코드",
                                category=RiskCategory.CONTEXTUAL_CUE,
                                risk_level=RiskLevel.HIGH,
                                bbox=_pad_and_clamp_box(width, height, bx, by, bx + bw, by + bh),
                                reason="[로컬 비전] 증명서 진위확인 바코드 스캔으로 원문 정보가 복원될 수 있습니다.",
                                recommended_action="모자이크",
                            )
                        )
            except Exception:
                pass

        return found

    def _detect_red_seals_local(
        self,
        rgb_img: Image.Image,
        width: int,
        height: int,
    ) -> list[DetectedRegion]:
        """문서 내 붉은색 직인(총장·기관장 직인) 및 통장 거래 인감을 HSV 색상·윤곽선으로 탐지합니다."""
        if not _HAS_CV2:
            return []

        try:
            arr = np.asarray(rgb_img, dtype=np.uint8)
            hsv = cv2.cvtColor(arr, cv2.COLOR_RGB2HSV)
            mask1 = cv2.inRange(hsv, np.array([0, 75, 70]), np.array([12, 255, 255]))
            mask2 = cv2.inRange(hsv, np.array([166, 75, 70]), np.array([180, 255, 255]))
            red_mask = cv2.bitwise_or(mask1, mask2)

            k = max(5, int(min(width, height) * 0.012))
            kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k, k))
            closed = cv2.morphologyEx(red_mask, cv2.MORPH_CLOSE, kernel)

            contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            seals: list[DetectedRegion] = []
            min_side = max(20, int(min(width, height) * 0.032))
            max_side = int(min(width, height) * 0.24)

            for idx, cnt in enumerate(contours):
                sx, sy, sw, sh = cv2.boundingRect(cnt)
                aspect = sw / max(1, sh)
                if min_side <= sw <= max_side and min_side <= sh <= max_side and 0.55 <= aspect <= 1.8:
                    roi = red_mask[sy : sy + sh, sx : sx + sw]
                    red_density = float(np.count_nonzero(roi)) / max(1, sw * sh)
                    if red_density >= 0.08:
                        seals.append(
                            DetectedRegion(
                                region_id=f"seal_{idx + 1}",
                                label="기관 직인 / 거래 인감 도장",
                                category=RiskCategory.CONTEXTUAL_CUE,
                                risk_level=RiskLevel.HIGH,
                                bbox=_pad_and_clamp_box(width, height, sx, sy, sx + sw, sy + sh),
                                reason="[로컬 비전] 인감·직인 이미지 도용 및 발급 기관(지역/소속) 노출 위험이 있습니다.",
                                recommended_action="모자이크",
                            )
                        )
            return seals
        except Exception:
            return []

    # ==========================================================================
    # 중복 제거 및 빈 파일/오류 안전 폴백
    # ==========================================================================
    @staticmethod
    def _deduplicate_regions(regions: list[DetectedRegion]) -> list[DetectedRegion]:
        if not regions:
            return []

        level_rank = {
            RiskLevel.CRITICAL: 4,
            RiskLevel.HIGH: 3,
            RiskLevel.MEDIUM: 2,
            RiskLevel.LOW: 1,
        }
        ordered = sorted(
            regions,
            key=lambda r: (level_rank.get(r.risk_level, 1), r.bbox.area),
            reverse=True,
        )
        kept: list[DetectedRegion] = []
        for cand in ordered:
            if any(_box_iou(cand.bbox, ex.bbox) > 0.60 for ex in kept):
                continue
            kept.append(cand)

        kept.sort(key=lambda r: (r.bbox.y1 // 24, r.bbox.x1))
        for idx, reg in enumerate(kept, start=1):
            reg.region_id = f"reg_{idx:02d}"
        return kept

    def _build_placeholder_or_error_result(
        self,
        path: Path,
        width: int = 800,
        height: int = 600,
        is_placeholder: bool = True,
        page_index: int | None = None,
        note: str = "",
    ) -> DetectionResult:
        """0-byte 플레이스홀더 또는 모델 미설치 시 앱이 중단되지 않도록 안전한 기본 레이아웃을 반환합니다."""
        name = path.name.lower()
        if "05_selfie" in name or "signboard" in name:
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="상호 간판 / 위치 단서",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_ratio_box(width, height, 0.08, 0.08, 0.48, 0.30),
                    reason="[안전 폴백] 배경 간판 노출 위험 예시 영역입니다.",
                    recommended_action="AI 자연 대체" if is_placeholder else "원본 유지",
                    fallback_safe=True,
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="본인 얼굴",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.LOW,
                    bbox=_scale_ratio_box(width, height, 0.34, 0.28, 0.64, 0.68),
                    reason="[안전 폴백] 셀카 주 인물 예시 영역입니다.",
                    recommended_action="원본 유지",
                    fallback_safe=True,
                ),
            ]
        else:
            default_act = "모자이크" if is_placeholder else "원본 유지"
            regions = [
                DetectedRegion(
                    region_id="reg_01",
                    label="주요 개인식별 정보 영역",
                    category=RiskCategory.DIRECT_PII,
                    risk_level=RiskLevel.CRITICAL,
                    bbox=_scale_ratio_box(width, height, 0.18, 0.26, 0.82, 0.46),
                    reason="[안전 폴백] 실제 이미지 파일을 넣으면 로컬 OCR·얼굴 모델이 정확한 위치를 탐지합니다.",
                    recommended_action=default_act,
                    fallback_safe=True,
                ),
                DetectedRegion(
                    region_id="reg_02",
                    label="기관명 · 직인 / 바코드 영역",
                    category=RiskCategory.CONTEXTUAL_CUE,
                    risk_level=RiskLevel.HIGH,
                    bbox=_scale_ratio_box(width, height, 0.18, 0.72, 0.82, 0.88),
                    reason="[안전 폴백] 소속·발급기관 및 바코드 예시 영역입니다.",
                    recommended_action=default_act,
                    fallback_safe=True,
                ),
            ]

        return DetectionResult(
            image_path=path,
            image_width=width,
            image_height=height,
            overall_risk_level=self._compute_overall_risk(regions),
            detection_mode="local_fallback",
            has_exif_gps=False,
            is_placeholder=is_placeholder,
            page_index=page_index,
            regions=regions,
            notes=[note] if note else [],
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

    # ==========================================================================
    # 4. 다중 문서 포맷(.docx, .pptx, .txt, .md, .csv) 로컬 텍스트 스캐너
    # ==========================================================================
    def analyze_text_content(
        self,
        text: str,
        field_hint: str | None = None,
    ) -> list[TextSpanMatch]:
        """
        외부 전송 없이 로컬 정규식·문맥 규칙으로 텍스트 내 직접 개인정보 및
        위치·학교·기관·기간 단서 구간(start, end)을 정밀 추출합니다.
        """
        if not text or not text.strip():
            return []

        candidates: list[TextSpanMatch] = []

        # (pattern, group_idx, label, category, risk_level, reason, recommended_action)
        rules: tuple[tuple[re.Pattern[str], int, str, RiskCategory, RiskLevel, str, str], ...] = (
            (
                re.compile(r"\b\d{6}\s*[-~]\s*[1-8*][0-9*]{6}\b"),
                0,
                "주민등록번호",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 주민등록번호 노출로 명의도용 위험이 치명적입니다.",
                "모자이크",
            ),
            (
                re.compile(r"(?:\d{2}|[가-힣]{2})\s*[-]\s*\d{2}\s*[-]\s*\d{5,6}\s*[-]\s*\d{1,2}"),
                0,
                "운전면허번호",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 운전면허번호가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(r"\b01[016789][-\s.]?\d{3,4}[-\s.]?\d{4}\b"),
                0,
                "휴대전화 / 연락처",
                RiskCategory.DIRECT_PII,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 개인 휴대전화번호가 직접 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
                0,
                "이메일 주소",
                RiskCategory.DIRECT_PII,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 개인 이메일 주소가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"\b(?:02|0[3-6][1-5]|070|15\d{2}|16\d{2}|18\d{2})\s*[-.)]\s*\d{3,4}\s*[-.]?\s*\d{4}\b"
                ),
                0,
                "지역·기관 전화번호 (위치 단서)",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 지역/지점 유선번호를 통해 위치·소속이 역추적될 수 있습니다.",
                "AI 자연 대체",
            ),
            (
                re.compile(
                    r"(?:(?:계좌|카드)(?:번호)?\s*[:：=]?\s*)(\d{2,6}-\d{2,6}-\d{2,8}(?:-\d{1,4})?|\d{10,14})"
                ),
                1,
                "계좌번호 / 금융번호",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 금융 계좌/카드 번호가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(r"\b\d{3,6}-\d{2,6}-\d{4,8}(?:-\d{1,3})?\b"),
                0,
                "계좌번호 / 금융번호",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 하이픈 형식 금융 계좌번호가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:성\s*명|이\s*름|예금주(?:명)?|신청인|작성자|수신인|대표자|고객명|학생명|name(?:\s+in\s+full)?)\s*[:：=]\s*)([가-힣]{2,5}|[A-Z][a-z]+(?:[\s\-][A-Z][a-z]+)+)"
                ),
                1,
                "성명 / 예금주",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 개인 실명이 직접 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:생년월일|출생일|date\s+of\s+birth|dob)\s*[:：=]\s*)((?:19|20)\d{2}\s*[.년/\-]\s*\d{1,2}\s*[.월/\-]\s*\d{1,2}\s*일?)"
                ),
                1,
                "생년월일",
                RiskCategory.DIRECT_PII,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 생년월일 정보가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:학\s*번|사\s*번|교\s*번|고객번호|student\s*id)\s*[:：=]\s*)([A-Za-z0-9\-]{5,15})"
                ),
                1,
                "학번 / 사번 / 식별번호",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 학번·사번 등 개인 고유번호가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:문서번호|발급번호|증명번호|접수번호|authentication\s*no\.?)\s*[:：=]\s*)([A-Za-z0-9\-_]{5,28})"
                ),
                1,
                "문서 / 발급번호",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 문서 발급·진위확인 번호가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:주\s*소|현주소|거주지|배송지|실거주지|address)\s*[:：=]\s*)([^\n\r|,\t]{5,70})"
                ),
                1,
                "상세 주소",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 상세 주소가 직접 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주)(?:특별시|광역시|특별자치시|특별자치도|도)?\s+[가-힣0-9]+(?:시|군|구)(?:\s+[가-힣0-9\-(),.]+){1,6}"
                ),
                0,
                "상세 주소 (도로명/지번)",
                RiskCategory.DIRECT_PII,
                RiskLevel.CRITICAL,
                "[로컬 텍스트탐지] 행정구역 및 도로명·지번 주소가 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"(?:19|20)\d{2}\s*[.년/\-]\s*\d{1,2}\s*[.월/\-]\s*\d{1,2}\s*일?\s*[~~\-]\s*(?:(?:19|20)\d{2}\s*[.년/\-]\s*)?\d{1,2}\s*[.월/\-]\s*\d{1,2}\s*일?"
                ),
                0,
                "유효 / 재학 / 계약 기간",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 기간(시작~종료일) 정보로 이력 및 시점이 유추됩니다.",
                "AI 자연 대체",
            ),
            (
                re.compile(
                    r"(?i)(?:(?:발급일(?:자)?|유효기간|적성검사(?:기간)?|재학기간|재직기간|계약기간|조회기간|개설일(?:자)?|기준일|입학일|졸업일|issue\s*date|period)\s*[:：=]\s*)([^\n\r|,\t]{6,40})"
                ),
                1,
                "발급일 / 기간 정보",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 발급일·기간 단서가 노출됩니다.",
                "AI 자연 대체",
            ),
            (
                re.compile(
                    r"(?:(?:잔\s*액|급\s*여|연\s*봉|입금액?|출금액?|결제금액|거래금액)\s*[:：=]?\s*)(\d{1,3}(?:,\d{3})+\s*원?)"
                ),
                1,
                "금융 거래금액 / 잔액",
                RiskCategory.DIRECT_PII,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 잔액·급여 등 민감 금융 금액이 노출됩니다.",
                "모자이크",
            ),
            (
                re.compile(
                    r"[가-힣A-Za-z0-9]{2,16}(?:대학교|대학원|고등학교|중학교|초등학교|학부|학과)|\b[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+){0,2}\s+(?:University|College)\b"
                ),
                0,
                "학교 / 학과 단서",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 소속 학교·학과 단서로 생활권과 소속이 특정됩니다.",
                "AI 자연 대체",
            ),
            (
                re.compile(
                    r"[가-힣A-Za-z0-9]{2,12}(?:은행|뱅크|금고|신협)(?:\s+[가-힣0-9]{1,10}지점)?|[가-힣]{2,12}(?:지방경찰청장?|경찰청장?|구청장|시장|군수|주민센터|세무서장?)"
                ),
                0,
                "은행·지점 / 발급기관 단서",
                RiskCategory.CONTEXTUAL_CUE,
                RiskLevel.HIGH,
                "[로컬 텍스트탐지] 거래 은행 지점 또는 관할 기관 단서가 노출됩니다.",
                "AI 자연 대체",
            ),
        )

        for pattern, grp, lbl, cat, r_lvl, rsn, act in rules:
            for m in pattern.finditer(text):
                s_idx, e_idx = m.span(grp)
                val = text[s_idx:e_idx].strip()
                if len(val) < 2:
                    continue
                # 앞뒤 공백 보정
                lead_ws = len(text[s_idx:e_idx]) - len(text[s_idx:e_idx].lstrip())
                trail_ws = len(text[s_idx:e_idx]) - len(text[s_idx:e_idx].rstrip())
                s_clean = s_idx + lead_ws
                e_clean = e_idx - trail_ws

                # 일반 날짜(YYYY-MM-DD)나 휴대폰 번호가 하이픈 계좌번호로 중복 매칭되는 것 방지
                if lbl == "계좌번호 / 금융번호" and grp == 0:
                    if re.match(r"^(?:19|20)\d{2}-\d{1,2}-\d{1,2}$", val) or re.match(r"^01[016789]-", val) or re.match(r"^0\d{1,2}-\d{3,4}-\d{4}$", val):
                        continue

                candidates.append(
                    TextSpanMatch(
                        start=s_clean,
                        end=e_clean,
                        matched_text=text[s_clean:e_clean],
                        label=lbl,
                        category=cat,
                        risk_level=r_lvl,
                        reason=rsn,
                        recommended_action=act,
                    )
                )

        # 표/CSV 컬럼 헤더 힌트(field_hint)가 있고 셀 값 자체가 아직 매칭되지 않은 경우 보완
        if not candidates and field_hint:
            hint_norm = re.sub(r"[\s:：·\-_()]", "", field_hint).lower()
            clean_val = text.strip()
            if clean_val and clean_val.lower() not in _HEADER_ONLY_MAP and clean_val.lower() not in _BOILERPLATE_IGNORE:
                if hint_norm in _HEADER_ONLY_MAP:
                    lbl, cat, r_lvl, rsn = _HEADER_ONLY_MAP[hint_norm]
                    s_idx = text.find(clean_val)
                    candidates.append(
                        TextSpanMatch(
                            start=s_idx,
                            end=s_idx + len(clean_val),
                            matched_text=clean_val,
                            label=lbl,
                            category=cat,
                            risk_level=r_lvl,
                            reason=f"[로컬 표/CSV 탐지] {rsn}",
                            recommended_action="AI 자연 대체" if cat == RiskCategory.CONTEXTUAL_CUE else "모자이크",
                        )
                    )

        # 겹치는 스팬 정리 (위험도 높은 순 -> 길이 긴 순 우선)
        level_rank = {RiskLevel.CRITICAL: 4, RiskLevel.HIGH: 3, RiskLevel.MEDIUM: 2, RiskLevel.LOW: 1}
        candidates.sort(
            key=lambda c: (level_rank.get(c.risk_level, 1), c.end - c.start),
            reverse=True,
        )
        accepted: list[TextSpanMatch] = []
        for cand in candidates:
            if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted):
                continue
            accepted.append(cand)

        accepted.sort(key=lambda c: c.start)
        return accepted
