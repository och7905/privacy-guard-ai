"""
run_scenarios.py - 5대 프라이버시 시나리오 일괄 점검 및 결과 요약 테스트 스크립트

역할:
    `test_samples/` 내 5종 샘플 이미지(대학 재학 증명서, 통장사본, 주민등록증,
    운전면허증, 간판이 나온 셀카)에 대해
    1. `.gitignore` 보안 예외 항목 점검
    2. `PrivacyDetector` 위험 요소 탐지 (직접 개인정보 vs 맥락적 위치/학교 단서)
    3. `ImageSanitizer` 권장 보호 모드 적용 및 `outputs/masked/`, `outputs/ai_replaced/` 저장 검증
    결과를 마스킹된 안전 로그와 요약 표로 출력합니다.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# `python tests/run_scenarios.py` 직접 실행 시 루트 임포트 경로 보장
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.detector import PrivacyDetector
from src.sanitizer import ImageSanitizer
from src.security_manager import (
    TEST_SAMPLES_DIR,
    ensure_isolated_dirs,
    safe_log,
    to_safe_display_path,
    verify_gitignore_security,
)


SCENARIO_FILES: tuple[tuple[str, str, str], ...] = (
    ("01", "01_university_certificate.jpg", "대학 재학 증명서"),
    ("02", "02_bankbook_copy.jpg", "통장사본"),
    ("03", "03_id_card.jpg", "주민등록증"),
    ("04", "04_driver_license.jpg", "운전면허증"),
    ("05", "05_selfie_with_signboard.jpg", "간판이 나온 셀카사진"),
)


def run_all_scenarios() -> list[dict[str, Any]]:
    """5종 시나리오에 대해 탐지 및 보정 파이프라인을 순차 실행하고 요약을 반환합니다."""
    ensure_isolated_dirs()
    missing_ignores = verify_gitignore_security()
    if missing_ignores:
        print(safe_log(f".gitignore 누락 항목 발견: {', '.join(missing_ignores)}", level="WARN"))
    else:
        print(safe_log(".gitignore 필수 보안 예외 항목 검증 통과"))

    detector = PrivacyDetector()
    sanitizer = ImageSanitizer()
    summaries: list[dict[str, Any]] = []

    print("\n=== Privacy Guard AI: 5대 시나리오 일괄 점검 시작 ===")
    for sid, filename, title in SCENARIO_FILES:
        sample_path = TEST_SAMPLES_DIR / filename
        detection = detector.analyze_image(sample_path)

        mode_map = {r.region_id: r.recommended_action for r in detection.regions}
        san_result = sanitizer.sanitize(sample_path, detection.regions, mode_map)

        summary = {
            "id": sid,
            "title": title,
            "mode": detection.detection_mode,
            "is_placeholder": detection.is_placeholder,
            "total_regions": len(detection.regions),
            "direct_pii": detection.direct_pii_count,
            "contextual_cues": detection.contextual_cue_count,
            "mosaic": san_result.mosaic_count,
            "ai_replaced": san_result.ai_replaced_count,
            "output_rel": to_safe_display_path(san_result.output_path),
        }
        summaries.append(summary)

        print(
            safe_log(
                f"[{sid}] {title} | 탐지 {summary['total_regions']}건 "
                f"(직접 {summary['direct_pii']}, 맥락 {summary['contextual_cues']}) | "
                f"모자이크 {summary['mosaic']} / AI대체 {summary['ai_replaced']} -> {summary['output_rel']}"
            )
        )

    print("=== 5대 시나리오 일괄 점검 완료 ===")
    return summaries


if __name__ == "__main__":
    run_all_scenarios()
