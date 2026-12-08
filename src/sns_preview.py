"""
sns_preview.py - SNS 업로드 흐름 시연 및 비즈니스 모델(BM) 체험 UI 모듈

역할:
    실제 사용자가 SNS(인스타그램, 스레드, 대학생 커뮤니티 등)에 사진을 올리기 직전의
    프라이버시 보안 점검 흐름을 시연합니다.
    1. 업로드 전 프라이버시 위험 경고 배지 및 탐지 영역 시각화
    2. 영역별 선택적 보호 방식 지정 (유지 / 모자이크 / AI 감성 대체)
    3. Before & After 슬라이더/비교 뷰
    4. 실제 SNS 피드 화면 목업(프로필, 피드 이미지, 해시태그, 안전 인증 배지) 렌더링
    5. 무료 모자이크 vs 유료 AI 크레딧/구독 플랜 전환 UX 시연
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.detector import DetectedRegion, DetectionResult
from src.sanitizer import SanitizeResult


@dataclass
class SNSFeedPost:
    """SNS 피드 시연 화면에 렌더링할 게시물 데이터 구조."""

    username: str
    profile_badge: str
    image_path: Path
    caption: str
    hashtags: list[str] = field(default_factory=list)
    location_tag: str = "위치 정보 보호됨"
    privacy_verified: bool = True
    masked_count: int = 0
    ai_replaced_count: int = 0


def build_risk_badge_summary(detection_result: DetectionResult) -> dict[str, Any]:
    """
    탐지 결과를 바탕으로 SNS 업로드 전 사용자에게 보여줄 경고 요약 카드 데이터를 생성합니다.

    Args:
        detection_result: `PrivacyDetector.analyze_image`의 반환 결과.

    Returns:
        위험 등급 색상, 카테고리별 건수, 권장 조치 메시지가 담긴 요약 딕셔너리.
    """
    raise NotImplementedError("TODO: 위험도 배지 및 경고 문구 요약 데이터 생성 구현")


def render_interactive_region_selector(
    image_path: str | Path,
    regions: list[DetectedRegion],
) -> list[dict[str, Any]]:
    """
    탐지된 바운딩 박스를 화면에 표시하고, 사용자가 영역별로 처리 여부와 방식(모자이크/AI 대체)을
    선택할 수 있는 인터랙티브 체크리스트 UI를 렌더링합니다.

    Args:
        image_path: 원본 이미지 경로.
        regions: 탐지된 위험 영역 리스트.

    Returns:
        사용자가 선택한 영역 ID 및 지정 모드 목록.
    """
    raise NotImplementedError("TODO: Streamlit 기반 선택적 비식별화 영역 컨트롤러 구현")


def render_before_after_comparison(
    original_path: str | Path,
    sanitize_result: SanitizeResult,
) -> None:
    """
    원본 이미지와 보호 처리(모자이크 또는 AI 대체)된 이미지를 나란히 비교하여 시연합니다.

    Args:
        original_path: 원본 이미지 경로.
        sanitize_result: 비식별화 처리 결과 객체.
    """
    raise NotImplementedError("TODO: Before/After 시각 비교 컴포넌트 렌더링 구현")


def render_sns_feed_mockup(post: SNSFeedPost) -> None:
    """
    보호 처리가 완료된 사진이 실제 모바일 SNS 피드에 게시된 모습을 목업 UI로 렌더링합니다.

    Args:
        post: 게시자 정보, 보호된 이미지, 캡션, 프라이버시 인증 배지 정보를 담은 객체.
    """
    raise NotImplementedError("TODO: 실제 SNS 피드 스타일 카드 UI 렌더링 구현")


def render_bm_credit_widget(remaining_credits: int, plan_tier: str = "Free") -> None:
    """
    현재 구독 플랜(Free / Pro / Enterprise)과 AI 대체 잔여 크레딧, 업그레이드 CTA를 시연 화면에 표시합니다.

    Args:
        remaining_credits: 사용자의 잔여 AI 인페인팅 크레딧 수.
        plan_tier: 현재 요금제 등급 문자열.
    """
    raise NotImplementedError("TODO: 수익 모델(BM) 크레딧 차감 및 구독 안내 위젯 구현")


def launch_preview_app() -> None:
    """
    SNS 프라이버시 가드 전체 사용자 여정(업로드 -> 탐지 -> 선택 보호 -> 피드 미리보기) 웹 데모를 실행합니다.
    """
    raise NotImplementedError("TODO: Streamlit 메인 시연 페이지 레이아웃 및 상태 흐름 구현")
