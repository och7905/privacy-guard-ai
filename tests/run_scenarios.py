"""
run_scenarios.py - 5대 이미지 시나리오 및 PDF 문서 파이프라인 일괄 검증 스크립트 (2단계)

역할:
    1. `.gitignore` 보안 예외 항목 검증
    2. `test_samples/` 5종 이미지 시나리오 탐지(직접 개인정보 vs 맥락 단서) 및 보정 저장 검증
    3. 합성 2페이지 PDF 생성 -> `DocumentProcessor` 페이지 렌더링 -> 페이지별 탐지/보정 ->
       보안 PDF 재병합(`outputs/masked/*.pdf`) 및 메타데이터 제거 검증
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.detector import PrivacyDetector
from src.doc_processor import DocumentProcessor, create_synthetic_test_pdf
from src.sanitizer import ImageSanitizer
from src.security_manager import (
    LOCAL_VAULT_DIR,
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


def run_image_scenarios(
    detector: PrivacyDetector, sanitizer: ImageSanitizer
) -> list[dict[str, Any]]:
    """5종 이미지 시나리오를 순차 검증합니다."""
    summaries: list[dict[str, Any]] = []
    print("\n=== [1/2] 5대 이미지 시나리오 일괄 점검 ===")
    for sid, filename, title in SCENARIO_FILES:
        sample_path = TEST_SAMPLES_DIR / filename
        detection = detector.analyze_image(sample_path)
        mode_map = {r.region_id: r.recommended_action for r in detection.regions}
        san_result = sanitizer.sanitize(sample_path, detection.regions, mode_map)

        summary = {
            "id": sid,
            "title": title,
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
    return summaries


def run_pdf_pipeline_test(
    detector: PrivacyDetector, sanitizer: ImageSanitizer
) -> dict[str, Any]:
    """합성 2페이지 PDF로 렌더링 -> 탐지/보정 -> 보안 PDF 병합 저장 전체 흐름을 검증합니다."""
    print("\n=== [2/2] PDF 문서 렌더링 및 보안 병합 점검 ===")
    processor = DocumentProcessor(dpi=150)
    sample_pdf = LOCAL_VAULT_DIR / "sample_test_document.pdf"
    create_synthetic_test_pdf(sample_pdf)

    pages = processor.render_pdf_pages(sample_pdf)
    assert len(pages) == 2, f"예상 2페이지, 실제 {len(pages)}페이지"

    sanitized_pages = []
    total_direct = 0
    total_ctx = 0
    total_mosaic = 0
    total_ai = 0

    for idx, page_img in enumerate(pages):
        det = detector.analyze_pil_image(page_img, sample_pdf, page_index=idx)
        mode_map = {r.region_id: r.recommended_action for r in det.regions}
        out_img, _, m_cnt, ai_cnt, _, _ = sanitizer.sanitize_pil_image(
            page_img, det.regions, mode_map
        )
        sanitized_pages.append(out_img)
        total_direct += det.direct_pii_count
        total_ctx += det.contextual_cue_count
        total_mosaic += m_cnt
        total_ai += ai_cnt

    out_pdf_path = processor.build_output_pdf_path(
        sample_pdf, has_ai_replaced=(total_ai > 0)
    )
    processor.save_images_as_pdf(sanitized_pages, out_pdf_path)

    reloaded_pages = processor.render_pdf_pages(out_pdf_path)
    assert len(reloaded_pages) == 2, "병합된 출력 PDF 페이지 수 검증 실패"

    safe_out = to_safe_display_path(out_pdf_path)
    print(
        safe_log(
            f"[PDF] {len(reloaded_pages)}페이지 처리 완료 | "
            f"직접 {total_direct}건, 맥락 {total_ctx}건 | "
            f"모자이크 {total_mosaic} / AI대체 {total_ai} -> {safe_out}"
        )
    )
    return {
        "pages": len(reloaded_pages),
        "direct_pii": total_direct,
        "contextual_cues": total_ctx,
        "output_rel": safe_out,
    }


def main() -> None:
    ensure_isolated_dirs()
    missing_ignores = verify_gitignore_security()
    if missing_ignores:
        print(safe_log(f".gitignore 누락 항목 발견: {', '.join(missing_ignores)}", level="WARN"))
    else:
        print(safe_log(".gitignore 필수 보안 예외 항목 검증 통과"))

    detector = PrivacyDetector()
    sanitizer = ImageSanitizer()

    run_image_scenarios(detector, sanitizer)
    run_pdf_pipeline_test(detector, sanitizer)
    print("\n=== 2단계 전체 검증 완료 ===")


if __name__ == "__main__":
    main()
