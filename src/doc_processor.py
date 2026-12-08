"""
doc_processor.py - PDF 및 문서 파일 렌더링·보안 병합 모듈 (PyMuPDF 기반)

역할:
    1. `.pdf` 문서(이력서, 증명서 스캔본, 계약서 등)의 각 페이지를 고해상도 RGB 이미지(`PIL.Image`)로 변환
    2. 페이지별 탐지(`PrivacyDetector`) 및 선택적 보정(`ImageSanitizer`) 파이프라인 연결
    3. 보정이 완료된 페이지 이미지들을 메타데이터가 제거된 새 PDF 파일로 병합하여
       `outputs/masked/` 또는 `outputs/ai_replaced/`에 저장
"""

from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path
from typing import Sequence

from PIL import Image, ImageDraw

try:
    import pymupdf as fitz  # PyMuPDF >= 1.24 권장 임포트
except ImportError:  # pragma: no cover
    import fitz  # type: ignore[no-redef]

from src.security_manager import (
    AI_REPLACED_OUTPUT_DIR,
    MASKED_OUTPUT_DIR,
    ensure_isolated_dirs,
)


def is_pdf_file(path: str | Path) -> bool:
    """파일 확장자가 `.pdf`인지 확인합니다."""
    return Path(path).suffix.lower() == ".pdf"


class DocumentProcessor:
    """PyMuPDF(`fitz`) 기반 PDF 페이지 렌더링 및 보안 PDF 재병합 처리기."""

    def __init__(self, dpi: int = 180) -> None:
        self.dpi = max(72, dpi)

    def render_pdf_pages(self, pdf_path: str | Path) -> list[Image.Image]:
        """
        PDF의 모든 페이지를 고해상도 `PIL.Image`(RGB) 리스트로 변환합니다.
        """
        path = Path(pdf_path)
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"유효한 PDF 파일이 아닙니다: {path.name}")

        zoom = self.dpi / 72.0
        matrix = fitz.Matrix(zoom, zoom)
        pages: list[Image.Image] = []

        with fitz.open(path) as doc:
            for page in doc:
                pix = page.get_pixmap(matrix=matrix, alpha=False)
                img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
                pages.append(img)

        return pages

    def save_images_as_pdf(
        self,
        images: Sequence[Image.Image],
        output_path: str | Path,
    ) -> Path:
        """
        보정된 페이지 이미지 시퀀스를 메타데이터가 제거된 단일 PDF 파일로 병합 저장합니다.
        """
        if not images:
            raise ValueError("PDF로 병합할 페이지 이미지가 비어 있습니다.")

        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        out_doc = fitz.open()
        try:
            for img in images:
                rgb_img = img.convert("RGB")
                w, h = rgb_img.size
                page = out_doc.new_page(width=float(w), height=float(h))

                buf = io.BytesIO()
                rgb_img.save(buf, format="PNG")
                page.insert_image(fitz.Rect(0, 0, float(w), float(h)), stream=buf.getvalue())

            # 작성자/생성기 등 PDF 메타데이터 초기화 (프라이버시 보호)
            out_doc.set_metadata({})
            out_doc.save(out_path, garbage=4, deflate=True)
        finally:
            out_doc.close()

        return out_path

    def build_output_pdf_path(
        self,
        source_pdf_path: str | Path,
        has_ai_replaced: bool,
    ) -> Path:
        """보정 유형에 따라 `outputs/masked/` 또는 `outputs/ai_replaced/` 출력 PDF 경로를 생성합니다."""
        ensure_isolated_dirs()
        src = Path(source_pdf_path)
        target_dir = AI_REPLACED_OUTPUT_DIR if has_ai_replaced else MASKED_OUTPUT_DIR
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = "ai_replaced" if has_ai_replaced else "masked"
        return target_dir / f"{src.stem}_{suffix}_{ts}.pdf"


def create_synthetic_test_pdf(output_path: str | Path) -> Path:
    """
    PDF 파이프라인 테스트 및 데모 시연을 위한 합성 2페이지 문서 PDF를 생성합니다.
    (1페이지: 재학/경력 증명서 양식, 2페이지: 계약서/서명 양식)
    """
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    page_specs = [
        (
            "Page 1: Enrollment / Career Certificate (PDF)",
            [
                ("Name / SSN: Hong Gil-dong / 990101-1******", (140, 180, 660, 265), (254, 226, 226), (220, 38, 38)),
                ("University / Student ID: Hankuk Univ / 20231234", (140, 285, 660, 365), (254, 243, 199), (217, 119, 6)),
                ("Verification Barcode / Seal", (160, 440, 640, 530), (254, 243, 199), (217, 119, 6)),
            ],
        ),
        (
            "Page 2: Agreement & Account Copy (PDF)",
            [
                ("Account Holder / No: 110-123-456789", (140, 175, 660, 260), (254, 226, 226), (220, 38, 38)),
                ("Residential Address & Phone", (140, 290, 660, 380), (254, 226, 226), (220, 38, 38)),
                ("Signature & Issuing Branch Stamp", (480, 420, 670, 520), (254, 243, 199), (217, 119, 6)),
            ],
        ),
    ]

    imgs: list[Image.Image] = []
    for title, blocks in page_specs:
        img = Image.new("RGB", (800, 600), (246, 248, 252))
        draw = ImageDraw.Draw(img)
        draw.rectangle([28, 28, 772, 572], outline=(160, 174, 192), width=2)
        draw.text((48, 48), f"[Synthetic PDF Document] {title}", fill=(30, 41, 59))
        for text, box, fill_c, border_c in blocks:
            draw.rectangle(box, fill=fill_c, outline=border_c, width=2)
            draw.text((box[0] + 12, box[1] + 16), text, fill=(31, 41, 55))
        imgs.append(img)

    processor = DocumentProcessor()
    return processor.save_images_as_pdf(imgs, out_path)
