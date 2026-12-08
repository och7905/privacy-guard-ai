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
from src.doc_processor import (
    SUPPORTED_ALL_EXTS,
    DocumentProcessError,
    DocumentProcessor,
    cleanup_stale_zip_staging,
    create_synthetic_test_pdf,
    is_pdf_file,
)
from src.sanitizer import ImageSanitizer
from src.security_manager import (
    LOCAL_VAULT_DIR,
    PROJECT_ROOT,
    ensure_isolated_dirs,
    safe_log,
    to_safe_display_path,
    verify_gitignore_security,
)

# 개발자 전용 스모크 테스트용 샘플 위치 (앱 본체에는 샘플 기능이 없음, Git 제외 폴더)
TEST_SAMPLES_DIR = PROJECT_ROOT / "test_samples"


def resolve_scenario_sample(stem_or_filename: str) -> Path:
    """`test_samples/`에서 시나리오 파일을 확장자 무관하게 찾아 반환합니다 (없으면 기본 후보 경로)."""
    candidate = TEST_SAMPLES_DIR / stem_or_filename
    if candidate.is_file() and candidate.stat().st_size > 0:
        return candidate
    stem = Path(stem_or_filename).stem
    for ext in sorted(SUPPORTED_ALL_EXTS):
        alt = TEST_SAMPLES_DIR / f"{stem}{ext}"
        if alt.is_file() and alt.stat().st_size > 0:
            return alt
    return candidate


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


def run_extended_formats_test(
    detector: PrivacyDetector, sanitizer: ImageSanitizer
) -> None:
    """`.docx`, `.pptx`, `.txt`, `.md`, `.csv`(cp949), `.zip` 및 손상/빈 파일 방어를 일괄 검증합니다."""
    import io
    import zipfile
    import docx  # type: ignore[import-not-found]
    from docx.shared import Inches  # type: ignore[import-not-found]
    import pptx  # type: ignore[import-not-found]
    from pptx.util import Inches as PptInches  # type: ignore[import-not-found]
    from PIL import Image, ImageDraw

    print("\n=== [3/3] 확장 문서 포맷(.docx, .pptx, .txt, .md, .csv, .zip) 로컬 점검 ===")
    processor = DocumentProcessor(dpi=150)
    work_dir = LOCAL_VAULT_DIR / "_ext_format_samples"
    work_dir.mkdir(parents=True, exist_ok=True)

    # 테스트용 내장 민감 이미지(붉은 직인 + 주민번호 텍스트) 생성
    emb_img_path = work_dir / "embedded_id_stamp.png"
    im = Image.new("RGB", (480, 220), (250, 250, 252))
    dr = ImageDraw.Draw(im)
    dr.text((24, 36), "성명: 홍길동  주민등록번호: 990101-1234567", fill=(20, 20, 20))
    dr.ellipse([350, 60, 430, 140], outline=(210, 30, 30), width=6)
    im.save(emb_img_path)

    # 1) TXT & MD
    txt_path = work_dir / "sample_note.txt"
    txt_path.write_text(
        "성명: 오창현\n주민등록번호: 000512-3456789\n주소: 대전광역시 동구 대학로 62\n재학기간: 2023.03.02 ~ 2026.12.31\n소속: 대전대학교 컴퓨터공학과\n",
        encoding="utf-8",
    )
    md_path = work_dir / "sample_profile.md"
    md_path.write_text(
        "# 지원자 요약\n- 이름: 김철수\n- 연락처: 010-9876-5432\n- 이메일: chulsoo@test.kr\n- 계좌번호: 110-456-789012 (신한은행 역삼지점)\n",
        encoding="utf-8",
    )

    # 2) CSV (CP949 인코딩 복원 및 컬럼 헤더 매칭 검증)
    csv_path = work_dir / "sample_members_cp949.csv"
    csv_content = "성명,학번,주소,발급일자\n이영희,20241122,서울특별시 강남구 테헤란로 152,2026.05.10\n"
    csv_path.write_bytes(csv_content.encode("cp949"))

    # 3) DOCX (문단 + 표 + 삽입 이미지)
    docx_path = work_dir / "sample_resume.docx"
    wdoc = docx.Document()
    wdoc.add_paragraph("입사지원서 - 성명: 박민수 / 연락처: 010-2222-3333")
    wtbl = wdoc.add_table(rows=2, cols=3)
    wtbl.rows[0].cells[0].text = "예금주"
    wtbl.rows[0].cells[1].text = "계좌번호"
    wtbl.rows[0].cells[2].text = "유효기간"
    wtbl.rows[1].cells[0].text = "박민수"
    wtbl.rows[1].cells[1].text = "3333-01-9876543"
    wtbl.rows[1].cells[2].text = "2024.01.01 ~ 2027.12.31"
    wdoc.add_picture(str(emb_img_path), width=Inches(3.2))
    wdoc.save(docx_path)

    # 4) PPTX (슬라이드 텍스트 + 표 + 삽입 그림)
    pptx_path = work_dir / "sample_pitch.pptx"
    prs = pptx.Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    tb = slide.shapes.add_textbox(PptInches(0.5), PptInches(0.4), PptInches(7.5), PptInches(1.2))
    tb.text_frame.text = "발표자 성명: 최지훈 | 소속: 한국대학교 소프트웨어학과 | 전화: 02-345-6789"
    ptbl_shape = slide.shapes.add_table(2, 2, PptInches(0.5), PptInches(1.8), PptInches(6.0), PptInches(1.2))
    ptbl = ptbl_shape.table
    ptbl.cell(0, 0).text = "주소"
    ptbl.cell(0, 1).text = "문서번호"
    ptbl.cell(1, 0).text = "부산광역시 해운대구 센텀중앙로 97"
    ptbl.cell(1, 1).text = "DOC-2026-9981"
    slide.shapes.add_picture(str(emb_img_path), PptInches(0.5), PptInches(3.3), width=PptInches(3.5))
    prs.save(pptx_path)

    # 5) ZIP (텍스트 + CP949 CSV + 이미지 복합 압축)
    zip_path = work_dir / "sample_bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(txt_path, arcname="docs/note.txt")
        zf.write(csv_path, arcname="data/members.csv")
        zf.write(emb_img_path, arcname="images/stamp.png")

    for target in (txt_path, md_path, csv_path, docx_path, pptx_path, zip_path):
        bundle = processor.load_document_bundle(target, detector, sanitizer)
        total_reg = sum(len(u.detection.regions) for u in bundle.pages)
        direct_c = sum(u.detection.direct_pii_count for u in bundle.pages)
        ctx_c = sum(u.detection.contextual_cue_count for u in bundle.pages)
        assert total_reg > 0, f"{target.name} 탐지 항목이 0건입니다."

        out_file, after_imgs, m_c, a_c, _ = processor.export_sanitized_bundle(
            bundle, page_modes={}, detector=detector, sanitizer=sanitizer
        )
        assert out_file.is_file() and out_file.stat().st_size > 0, f"{target.name} 출력 파일 생성 실패"
        assert len(after_imgs) == len(bundle.pages)
        print(
            safe_log(
                f"[{target.suffix.upper()}] {len(bundle.pages)}단위 | 탐지 {total_reg}건 "
                f"(직접 {direct_c}, 맥락 {ctx_c}) | 모자이크 {m_c} / AI대체 {a_c} -> {to_safe_display_path(out_file)}"
            )
        )

    # 6) 손상/빈 파일 안전 예외 처리 검증
    corrupt_docx = work_dir / "corrupt.docx"
    corrupt_docx.write_bytes(b"corrupted_zip_header_bytes")
    try:
        processor.load_document_bundle(corrupt_docx, detector, sanitizer)
        raise AssertionError("손상된 .docx에서 DocumentProcessError가 발생해야 합니다.")
    except DocumentProcessError as exc:
        print(safe_log(f"[예외방어 검증 OK] 손상 문서 안전 차단: {exc}"))

    # 7) ZIP 임시 추출 폴더 자동 정리 검증 (정상 / 내부 손상 파일 예외 / 잔여 폴더)
    def _staging_dirs() -> list[Path]:
        return [p for p in LOCAL_VAULT_DIR.glob("_zip_staging*") if p.is_dir()]

    cleanup_stale_zip_staging()
    assert not _staging_dirs(), "사전 정리 후에도 ZIP 임시 폴더가 남아 있습니다."

    bad_zip = work_dir / "zip_with_corrupt_child.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("docs/broken.docx", b"corrupted_zip_header_bytes")
    try:
        processor.load_document_bundle(bad_zip, detector, sanitizer)
        raise AssertionError("내부에 손상 문서가 있는 ZIP에서 예외가 발생해야 합니다.")
    except DocumentProcessError:
        pass
    assert not _staging_dirs(), "예외 발생 후 ZIP 임시 폴더가 정리되지 않았습니다."

    ok_bundle = processor.load_document_bundle(zip_path, detector, sanitizer)
    assert not _staging_dirs(), "ZIP 로드 완료 후 임시 폴더가 남아 있습니다."
    processor.export_sanitized_bundle(ok_bundle, page_modes={}, detector=detector, sanitizer=sanitizer)
    assert not _staging_dirs(), "ZIP 내보내기 완료 후 임시 폴더가 남아 있습니다."

    stale = LOCAL_VAULT_DIR / "_zip_staging_stale_test"
    stale.mkdir(exist_ok=True)
    (stale / "leftover.txt").write_text("stale", encoding="utf-8")
    removed_n, remain_n = cleanup_stale_zip_staging()
    assert removed_n >= 1 and remain_n == 0 and not _staging_dirs()
    print(safe_log("[ZIP 임시 폴더 정리 검증 OK] 정상·예외·잔여 폴더 모두 자동 정리됨"))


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
    run_extended_formats_test(detector, sanitizer)
    print("\n=== 온디바이스 로컬 탐지 (이미지 + 다중 문서 7종) 전체 검증 완료 ===")


if __name__ == "__main__":
    main()
