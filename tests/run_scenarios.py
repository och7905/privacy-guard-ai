"""
run_scenarios.py - 온디바이스 로컬 모델 기반 5대 시나리오 및 PDF 문서 일괄 검증 스크립트

역할:
    1. `.gitignore` 필수 보안 예외 항목 검증
    2. `test_samples/` 5종 시나리오(이미지 또는 `.pdf` 확장자 자동 매칭)에 대해
       외부 전송 없는 로컬 모델(`PrivacyDetector`) 탐지 및 보정 저장 검증
    3. 합성 2페이지 PDF 문서 렌더링 -> 로컬 탐지/보정 -> 보안 PDF 병합 저장 검증
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.detector import PrivacyDetector
from src.doc_processor import DocumentProcessor, create_synthetic_test_pdf, is_pdf_file
from src.sanitizer import ImageSanitizer
from src.security_manager import (
    LOCAL_VAULT_DIR,
    ensure_isolated_dirs,
    resolve_scenario_sample,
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


def run_scenarios(
    detector: PrivacyDetector, sanitizer: ImageSanitizer
) -> list[dict[str, Any]]:
    """5종 샘플(이미지 또는 PDF)을 로컬 모델로 순차 검증합니다."""
    processor = DocumentProcessor(dpi=180)
    summaries: list[dict[str, Any]] = []
    print("\n=== [1/2] 5대 시나리오 온디바이스 로컬 모델 점검 ===")

    for sid, filename, title in SCENARIO_FILES:
        sample_path = resolve_scenario_sample(filename)

        if is_pdf_file(sample_path) and sample_path.is_file() and sample_path.stat().st_size > 0:
            pages = processor.render_pdf_pages(sample_path)
            sanitized_pages = []
            direct_cnt = 0
            ctx_cnt = 0
            mosaic_cnt = 0
            ai_cnt = 0
            detected_labels: list[str] = []

            for idx, page_img in enumerate(pages):
                det = detector.analyze_pil_image(page_img, sample_path, page_index=idx)
                detected_labels.extend(r.label for r in det.regions)
                mode_map = {r.region_id: r.recommended_action for r in det.regions}
                out_img, _, m_c, a_c, _, _ = sanitizer.sanitize_pil_image(
                    page_img, det.regions, mode_map
                )
                sanitized_pages.append(out_img)
                direct_cnt += det.direct_pii_count
                ctx_cnt += det.contextual_cue_count
                mosaic_cnt += m_c
                ai_cnt += a_c

            out_pdf = processor.build_output_pdf_path(sample_path, has_ai_replaced=(ai_cnt > 0))
            processor.save_images_as_pdf(sanitized_pages, out_pdf)
            out_rel = to_safe_display_path(out_pdf)
            total_reg = direct_cnt + ctx_cnt
        else:
            detection = detector.analyze_image(sample_path)
            detected_labels = [r.label for r in detection.regions]
            mode_map = {r.region_id: r.recommended_action for r in detection.regions}
            san_result = sanitizer.sanitize(sample_path, detection.regions, mode_map)
            total_reg = len(detection.regions)
            direct_cnt = detection.direct_pii_count
            ctx_cnt = detection.contextual_cue_count
            mosaic_cnt = san_result.mosaic_count
            ai_cnt = san_result.ai_replaced_count
            out_rel = to_safe_display_path(san_result.output_path)

        summary = {
            "id": sid,
            "title": title,
            "total_regions": total_reg,
            "direct_pii": direct_cnt,
            "contextual_cues": ctx_cnt,
            "mosaic": mosaic_cnt,
            "ai_replaced": ai_cnt,
            "labels": detected_labels,
            "output_rel": out_rel,
        }
        summaries.append(summary)

        label_preview = ", ".join(dict.fromkeys(detected_labels)) or "없음"
        print(
            safe_log(
                f"[{sid}] {title} ({sample_path.suffix}) | 탐지 {total_reg}건 "
                f"(직접 {direct_cnt}, 맥락 {ctx_cnt}) | "
                f"모자이크 {mosaic_cnt} / AI대체 {ai_cnt} -> {out_rel}\n"
                f"      탐지 항목: {label_preview}"
            )
        )
    return summaries


def run_pdf_pipeline_test(
    detector: PrivacyDetector, sanitizer: ImageSanitizer
) -> dict[str, Any]:
    """합성 2페이지 PDF 문서로 로컬 탐지·보정·병합 흐름을 검증합니다."""
    print("\n=== [2/2] 다중 페이지 PDF 문서 로컬 탐지 및 병합 점검 ===")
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
    print(safe_log(f"활성 로컬 엔진: {detector.get_engine_status_summary()}"))
    sanitizer = ImageSanitizer()

    run_scenarios(detector, sanitizer)
    run_pdf_pipeline_test(detector, sanitizer)
    print("\n=== 온디바이스 로컬 탐지 전체 검증 완료 ===")


if __name__ == "__main__":
    main()
