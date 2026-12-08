"""
doc_processor.py - 다중 문서 포맷(.pdf, .docx, .pptx, .txt, .md, .csv, .zip) 로컬 분석·비식별화 모듈

역할:
    외부 서버 전송 없이 로컬에서만 아래 포맷을 파싱·탐지·미리보기 렌더링·비식별화 저장합니다.
    1. `.pdf`: PyMuPDF 기반 고해상도 페이지 렌더링 및 메타데이터 제거 보안 PDF 재병합
    2. `.docx`: 문단·표 셀 텍스트 민감정보 탐지 + 문서 내 삽입 이미지 로컬 비전(얼굴/OCR/직인) 연동 및 보안 `.docx` 저장
    3. `.pptx`: 슬라이드 텍스트·표 탐지 + 슬라이드 삽입 이미지 로컬 비전 연동 및 보안 `.pptx` 저장
    4. `.txt`, `.md`, `.csv`: 인코딩(`utf-8-sig` -> `utf-8` -> `cp949`) 자동 복원 및 라인/셀 단위 탐지·보안 저장
    5. `.zip`: 압축 내부의 모든 지원 이미지·문서 파일을 안전하게 순회 검사(암호화·손상·경로이탈 방어) 후 보안 `.zip` 재생성
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime
import io
from pathlib import Path
import shutil
import tempfile
from typing import Any, Sequence
import zipfile

from PIL import Image, ImageDraw, ImageFont

try:
    import pymupdf as fitz
except ImportError:  # pragma: no cover
    import fitz  # type: ignore[no-redef]

try:
    import docx  # type: ignore[import-not-found]
    _HAS_DOCX = True
except Exception:  # pragma: no cover
    docx = None  # type: ignore[assignment]
    _HAS_DOCX = False

try:
    import pptx  # type: ignore[import-not-found]
    _HAS_PPTX = True
except Exception:  # pragma: no cover
    pptx = None  # type: ignore[assignment]
    _HAS_PPTX = False

from src.detector import (
    BoundingBox,
    DetectedRegion,
    DetectionResult,
    PrivacyDetector,
    RiskCategory,
    RiskLevel,
    TextSpanMatch,
)
from src.sanitizer import ImageSanitizer, SanitizeMode, sanitize_text_span
from src.security_manager import (
    AI_REPLACED_OUTPUT_DIR,
    LOCAL_VAULT_DIR,
    MASKED_OUTPUT_DIR,
    ensure_isolated_dirs,
)

SUPPORTED_IMAGE_EXTS: frozenset[str] = frozenset({".jpg", ".jpeg", ".png", ".webp", ".bmp"})
SUPPORTED_DOC_EXTS: frozenset[str] = frozenset({".pdf", ".docx", ".pptx", ".txt", ".md", ".csv", ".zip"})
SUPPORTED_ALL_EXTS: frozenset[str] = SUPPORTED_IMAGE_EXTS | SUPPORTED_DOC_EXTS

_MAX_ZIP_ENTRIES = 40
_MAX_ZIP_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB
_ZIP_STAGING_PREFIX = "_zip_staging"


def cleanup_stale_zip_staging() -> tuple[int, int]:
    """
    이전 실행(비정상 종료 등)이나 구버전이 남긴 `local_vault/_zip_staging*` 임시 폴더를 정리합니다.
    삭제 실패(파일 잠금 등)가 있어도 예외를 내지 않고 `(삭제 성공 수, 남은 수)`를 반환합니다.
    """
    removed = 0
    remaining = 0
    try:
        if not LOCAL_VAULT_DIR.is_dir():
            return (0, 0)
        for entry in LOCAL_VAULT_DIR.iterdir():
            if not (entry.is_dir() and entry.name.startswith(_ZIP_STAGING_PREFIX)):
                continue
            shutil.rmtree(entry, ignore_errors=True)
            if entry.exists():
                remaining += 1
            else:
                removed += 1
    except Exception:
        pass
    return (removed, remaining)


class DocumentProcessError(Exception):
    """손상·암호화·빈 문서 처리 시 사용자 안내용 예외."""


def is_pdf_file(path: str | Path) -> bool:
    """파일 확장자가 `.pdf`인지 확인합니다."""
    return Path(path).suffix.lower() == ".pdf"


def is_multi_format_document(path: str | Path) -> bool:
    """파일이 다중 문서 파이프라인 대상(`.pdf/.docx/.pptx/.txt/.md/.csv/.zip`)인지 확인합니다."""
    return Path(path).suffix.lower() in SUPPORTED_DOC_EXTS


def _load_korean_font(size: int = 15, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ("C:/Windows/Fonts/malgunbd.ttf", "C:/Windows/Fonts/malgun.ttf")
        if bold
        else ("C:/Windows/Fonts/malgun.ttf", "C:/Windows/Fonts/gulim.ttc")
    )
    for fp in candidates:
        if Path(fp).is_file():
            try:
                return ImageFont.truetype(fp, size=size)
            except Exception:
                continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # pragma: no cover
        return ImageFont.load_default()


def decode_text_bytes_safely(raw_bytes: bytes) -> tuple[str, str]:
    """`utf-8-sig` -> `utf-8` -> `cp949` -> `euc-kr` 순으로 텍스트 인코딩을 안전 복원합니다."""
    if not raw_bytes:
        raise DocumentProcessError("파일이 비어 있습니다 (0 byte).")
    if b"\x00" in raw_bytes[:4096]:
        # UTF-16 BOM 체크
        for u16 in ("utf-16", "utf-16-le", "utf-16-be"):
            try:
                return raw_bytes.decode(u16), u16
            except Exception:
                pass
        raise DocumentProcessError("텍스트 파일이 아닌 바이너리 또는 손상된 파일입니다.")

    for enc in ("utf-8-sig", "utf-8", "cp949", "euc-kr"):
        try:
            return raw_bytes.decode(enc), enc
        except UnicodeDecodeError:
            continue

    return raw_bytes.decode("utf-8", errors="replace"), "utf-8(replace)"


@dataclass
class DocPageUnit:
    """GUI 및 일괄 처리에서 공유하는 문서의 단일 미리보기 페이지(또는 슬라이드/내부파일)."""

    page_index: int
    title: str
    before_image: Image.Image
    detection: DetectionResult
    unit_kind: str  # "pdf_page" | "text_card" | "embedded_image" | "zip_child_image"
    bindings: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class LoadedDocumentBundle:
    """다중 문서 포맷 로드 완료 세션 번들."""

    source_path: Path
    format_ext: str
    pages: list[DocPageUnit]
    raw_payload: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


class DocumentProcessor:
    """PyMuPDF 및 로컬 Office/Text/CSV/ZIP 파서를 통합한 다중 문서 보안 처리기."""

    def __init__(self, dpi: int = 180) -> None:
        self.dpi = max(72, dpi)

    # --------------------------------------------------------------------------
    # 기존 PDF 단일 유틸 호환 메서드
    # --------------------------------------------------------------------------
    def render_pdf_pages(self, pdf_path: str | Path) -> list[Image.Image]:
        path = Path(pdf_path)
        if not path.is_file() or path.stat().st_size == 0:
            raise DocumentProcessError(f"빈 파일이거나 존재하지 않는 PDF입니다: {path.name}")

        zoom = self.dpi / 72.0
        matrix = fitz.Matrix(zoom, zoom)
        pages: list[Image.Image] = []

        try:
            doc = fitz.open(path)
        except Exception as exc:
            raise DocumentProcessError(f"손상되었거나 열 수 없는 PDF 파일입니다 ({exc})") from exc

        try:
            if doc.needs_pass:
                raise DocumentProcessError("암호로 보호된 PDF 파일입니다. 암호 해제 후 불러오세요.")
            for page in doc:
                pix = page.get_pixmap(matrix=matrix, alpha=False)
                img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
                pages.append(img)
        finally:
            doc.close()

        if not pages:
            raise DocumentProcessError("페이지가 없는 빈 PDF 파일입니다.")
        return pages

    def save_images_as_pdf(
        self,
        images: Sequence[Image.Image],
        output_path: str | Path,
    ) -> Path:
        if not images:
            raise DocumentProcessError("PDF로 병합할 페이지 이미지가 없습니다.")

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
        return self.build_output_doc_path(source_pdf_path, has_ai_replaced, ext_override=".pdf")

    def build_output_doc_path(
        self,
        source_path: str | Path,
        has_ai_replaced: bool,
        ext_override: str | None = None,
    ) -> Path:
        ensure_isolated_dirs()
        src = Path(source_path)
        ext = ext_override or src.suffix.lower()
        target_dir = AI_REPLACED_OUTPUT_DIR if has_ai_replaced else MASKED_OUTPUT_DIR
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = "ai_replaced" if has_ai_replaced else "masked"
        return target_dir / f"{src.stem}_{suffix}_{ts}{ext}"

    # --------------------------------------------------------------------------
    # 통합 다중 문서 로드 & 로컬 탐지 진입점
    # --------------------------------------------------------------------------
    def load_document_bundle(
        self,
        file_path: str | Path,
        detector: PrivacyDetector,
        sanitizer: ImageSanitizer,
    ) -> LoadedDocumentBundle:
        path = Path(file_path)
        if not path.is_file():
            raise DocumentProcessError(f"파일을 찾을 수 없습니다: {path.name}")
        if path.stat().st_size == 0:
            raise DocumentProcessError(f"빈 파일(0 byte)입니다: {path.name}")

        ext = path.suffix.lower()
        if ext == ".pdf":
            return self._load_pdf_bundle(path, detector)
        if ext in (".txt", ".md"):
            return self._load_plain_text_bundle(path, detector)
        if ext == ".csv":
            return self._load_csv_bundle(path, detector)
        if ext == ".docx":
            return self._load_docx_bundle(path, detector)
        if ext == ".pptx":
            return self._load_pptx_bundle(path, detector)
        if ext == ".zip":
            return self._load_zip_bundle(path, detector, sanitizer)

        raise DocumentProcessError(f"지원하지 않는 문서 포맷입니다: {ext}")

    # --------------------------------------------------------------------------
    # 통합 다중 문서 비식별화 실행 & 로컬 outputs/ 저장
    # --------------------------------------------------------------------------
    def export_sanitized_bundle(
        self,
        bundle: LoadedDocumentBundle,
        page_modes: dict[int, dict[str, str]],
        detector: PrivacyDetector,
        sanitizer: ImageSanitizer,
        output_path_override: Path | None = None,
    ) -> tuple[Path, list[Image.Image], int, int, int]:
        """
        모든 페이지의 사용자 선택 모드를 반영해:
        1) 시각 미리보기 보정 이미지 리스트(`after_images`) 생성
        2) 원본 포맷 그대로 로컬 `outputs/masked/` 또는 `outputs/ai_replaced/`에 파일 저장
        반환: `(저장경로, 페이지별_보정이미지, 모자이크건수, AI대체건수, 원본유지건수)`
        """
        after_images: list[Image.Image] = []
        total_mosaic = 0
        total_ai = 0
        total_kept = 0

        # 페이지별 모드 확정 및 시각 보정 캔버스 생성
        resolved_modes: dict[int, dict[str, str]] = {}
        for p_unit in bundle.pages:
            idx = p_unit.page_index
            det = p_unit.detection
            modes = {
                r.region_id: page_modes.get(idx, {}).get(r.region_id, r.recommended_action)
                for r in det.regions
            }
            resolved_modes[idx] = modes

            if p_unit.unit_kind == "text_card":
                after_img, m_c, a_c, k_c = self._render_sanitized_text_card(p_unit, modes)
            else:
                after_img, _, m_c, a_c, k_c, _ = sanitizer.sanitize_pil_image(
                    p_unit.before_image, det.regions, modes
                )
            after_images.append(after_img)
            total_mosaic += m_c
            total_ai += a_c
            total_kept += k_c

        out_path = output_path_override or self.build_output_doc_path(
            bundle.source_path, has_ai_replaced=(total_ai > 0)
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)

        ext = bundle.format_ext
        if ext == ".pdf":
            self.save_images_as_pdf(after_images, out_path)
        elif ext in (".txt", ".md"):
            self._export_plain_text(bundle, resolved_modes, out_path)
        elif ext == ".csv":
            self._export_csv(bundle, resolved_modes, out_path)
        elif ext == ".docx":
            self._export_docx(bundle, resolved_modes, sanitizer, out_path)
        elif ext == ".pptx":
            self._export_pptx(bundle, resolved_modes, sanitizer, out_path)
        elif ext == ".zip":
            self._export_zip(bundle, resolved_modes, detector, sanitizer, out_path)
        else:
            raise DocumentProcessError(f"내보내기를 지원하지 않는 포맷입니다: {ext}")

        return out_path, after_images, total_mosaic, total_ai, total_kept

    # ==========================================================================
    # 포맷 1: PDF
    # ==========================================================================
    def _load_pdf_bundle(self, path: Path, detector: PrivacyDetector) -> LoadedDocumentBundle:
        imgs = self.render_pdf_pages(path)
        units: list[DocPageUnit] = []
        for idx, img in enumerate(imgs):
            det = detector.analyze_pil_image(img, path, page_index=idx)
            units.append(
                DocPageUnit(
                    page_index=idx,
                    title=f"PDF {idx + 1} / {len(imgs)} 페이지",
                    before_image=img,
                    detection=det,
                    unit_kind="pdf_page",
                )
            )
        return LoadedDocumentBundle(source_path=path, format_ext=".pdf", pages=units)

    # ==========================================================================
    # 포맷 2: TXT / MD
    # ==========================================================================
    def _load_plain_text_bundle(self, path: Path, detector: PrivacyDetector) -> LoadedDocumentBundle:
        raw_bytes = path.read_bytes()
        full_text, used_enc = decode_text_bytes_safely(raw_bytes)
        lines = full_text.splitlines() or [""]

        # 라인별로 스캔하여 전역 오프셋과 라인 정보를 함께 보관
        entries: list[dict[str, Any]] = []
        cursor = 0
        for line_no, line in enumerate(lines, start=1):
            # 실제 줄바꿈 길이 추정
            spans = detector.analyze_text_content(line)
            entries.append({"header": f"L{line_no:02d}", "text": line, "spans": spans, "line_idx": line_no - 1})
            cursor += len(line) + 1

        pages = self._build_visual_text_cards(
            source_path=path,
            doc_title=f"{path.suffix.upper()[1:]} 텍스트 문서 ({used_enc})",
            entries=entries,
        )
        return LoadedDocumentBundle(
            source_path=path,
            format_ext=path.suffix.lower(),
            pages=pages,
            raw_payload={"lines": lines, "encoding": used_enc},
        )

    def _export_plain_text(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        out_path: Path,
    ) -> None:
        lines: list[str] = list(bundle.raw_payload["lines"])
        # line_idx별 치환 목록 수집
        edits_by_line: dict[int, list[tuple[int, int, str]]] = {}
        for p_unit in bundle.pages:
            modes = resolved_modes.get(p_unit.page_index, {})
            for rid, bind in p_unit.bindings.items():
                mode = modes.get(rid, SanitizeMode.KEEP.value)
                line_idx = int(bind["line_idx"])
                span: TextSpanMatch = bind["span"]
                repl = sanitize_text_span(span.matched_text, span.label, mode)
                edits_by_line.setdefault(line_idx, []).append((span.start, span.end, repl))

        for l_idx, sp_list in edits_by_line.items():
            src_line = lines[l_idx]
            for s, e, repl in sorted(sp_list, key=lambda x: x[0], reverse=True):
                src_line = src_line[:s] + repl + src_line[e:]
            lines[l_idx] = src_line

        out_path.write_text("\n".join(lines), encoding="utf-8")

    # ==========================================================================
    # 포맷 3: CSV
    # ==========================================================================
    def _load_csv_bundle(self, path: Path, detector: PrivacyDetector) -> LoadedDocumentBundle:
        text, used_enc = decode_text_bytes_safely(path.read_bytes())
        reader = csv.reader(io.StringIO(text))
        rows = [list(r) for r in reader]
        if not rows:
            raise DocumentProcessError("데이터 행이 없는 빈 CSV 파일입니다.")

        headers = rows[0] if rows else []
        entries: list[dict[str, Any]] = []

        for r_idx, row in enumerate(rows):
            display_parts: list[str] = []
            row_spans: list[tuple[int, TextSpanMatch]] = []
            joined_cursor = 0

            for c_idx, cell in enumerate(row):
                col_hint = headers[c_idx] if (r_idx > 0 and c_idx < len(headers)) else None
                cell_spans = (
                    detector.analyze_text_content(cell, field_hint=col_hint)
                    if r_idx > 0 or not headers
                    else detector.analyze_text_content(cell)
                )
                prefix = " | " if c_idx > 0 else ""
                joined_cursor += len(prefix)
                for sp in cell_spans:
                    shifted = TextSpanMatch(
                        start=joined_cursor + sp.start,
                        end=joined_cursor + sp.end,
                        matched_text=sp.matched_text,
                        label=sp.label,
                        category=sp.category,
                        risk_level=sp.risk_level,
                        reason=sp.reason,
                        recommended_action=sp.recommended_action,
                    )
                    row_spans.append((c_idx, shifted))
                display_parts.append(cell)
                joined_cursor += len(cell)

            entries.append(
                {
                    "header": "HDR" if r_idx == 0 else f"R{r_idx:02d}",
                    "text": " | ".join(display_parts),
                    "spans": [sp for _, sp in row_spans],
                    "csv_meta": [(r_idx, c_idx, sp) for c_idx, sp in row_spans],
                }
            )

        pages = self._build_visual_text_cards(
            source_path=path,
            doc_title=f"CSV 표 문서 ({len(rows)}행 · {used_enc})",
            entries=entries,
        )
        return LoadedDocumentBundle(
            source_path=path,
            format_ext=".csv",
            pages=pages,
            raw_payload={"rows": rows},
        )

    def _export_csv(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        out_path: Path,
    ) -> None:
        rows: list[list[str]] = [list(r) for r in bundle.raw_payload["rows"]]
        cell_edits: dict[tuple[int, int], list[tuple[str, str]]] = {}

        for p_unit in bundle.pages:
            modes = resolved_modes.get(p_unit.page_index, {})
            for rid, bind in p_unit.bindings.items():
                mode = modes.get(rid, SanitizeMode.KEEP.value)
                r_idx, c_idx = bind["csv_cell"]
                span: TextSpanMatch = bind["span"]
                repl = sanitize_text_span(span.matched_text, span.label, mode)
                cell_edits.setdefault((r_idx, c_idx), []).append((span.matched_text, repl))

        for (r_idx, c_idx), pairs in cell_edits.items():
            val = rows[r_idx][c_idx]
            for orig_sub, repl in pairs:
                if orig_sub != repl:
                    val = val.replace(orig_sub, repl, 1)
            rows[r_idx][c_idx] = val

        with out_path.open("w", encoding="utf-8-sig", newline="") as fp:
            writer = csv.writer(fp)
            writer.writerows(rows)

    # ==========================================================================
    # 포맷 4: DOCX (문단 + 표 + 내장 이미지 로컬 비전 연동)
    # ==========================================================================
    def _load_docx_bundle(self, path: Path, detector: PrivacyDetector) -> LoadedDocumentBundle:
        if not _HAS_DOCX:
            raise DocumentProcessError("python-docx 패키지가 설치되어 있지 않습니다.")

        raw_bytes = path.read_bytes()
        if raw_bytes[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            raise DocumentProcessError("암호로 보호된 Office 문서이거나 구형 .doc 바이너리 형식입니다.")

        try:
            doc = docx.Document(io.BytesIO(raw_bytes))
        except Exception as exc:
            raise DocumentProcessError(f"손상되었거나 열 수 없는 Word(.docx) 문서입니다 ({exc})") from exc

        entries: list[dict[str, Any]] = []

        # 1) 일반 문단 스캔
        for p_idx, para in enumerate(doc.paragraphs):
            txt = para.text.strip()
            if not txt:
                continue
            spans = detector.analyze_text_content(txt)
            entries.append(
                {
                    "header": f"문단 {p_idx + 1}",
                    "text": txt,
                    "spans": spans,
                    "docx_target": ("para", p_idx),
                }
            )

        # 2) 표(Table) 스캔
        for t_idx, table in enumerate(doc.tables):
            hdr_cells = [c.text.strip() for c in table.rows[0].cells] if table.rows else []
            for r_idx, row in enumerate(table.rows):
                seen_tc: set[int] = set()
                for c_idx, cell in enumerate(row.cells):
                    tc_id = id(cell._tc)
                    if tc_id in seen_tc:
                        continue
                    seen_tc.add(tc_id)
                    c_txt = " ".join(cell.text.splitlines()).strip()
                    if not c_txt:
                        continue
                    hint = hdr_cells[c_idx] if (r_idx > 0 and c_idx < len(hdr_cells)) else None
                    spans = (
                        detector.analyze_text_content(c_txt, field_hint=hint)
                        if r_idx > 0
                        else detector.analyze_text_content(c_txt)
                    )
                    entries.append(
                        {
                            "header": f"표{t_idx + 1}({r_idx + 1},{c_idx + 1})",
                            "text": c_txt,
                            "spans": spans,
                            "docx_target": ("table", t_idx, r_idx, c_idx),
                        }
                    )

        pages = self._build_visual_text_cards(
            source_path=path,
            doc_title=f"Word(.docx) 본문 및 표 검사 — {path.name}",
            entries=entries or [{"header": "안내", "text": "(본문 텍스트가 없습니다)", "spans": []}],
        )

        # 3) 문서 내 삽입 이미지 로컬 비전(얼굴/OCR/직인/바코드) 연동
        seen_partnames: set[str] = set()
        for rel in doc.part.rels.values():
            if "image" not in rel.reltype:
                continue
            img_part = rel.target_part
            pname = str(img_part.partname)
            if pname in seen_partnames:
                continue
            seen_partnames.add(pname)
            try:
                with Image.open(io.BytesIO(img_part.blob)) as pil_im:
                    rgb_im = pil_im.convert("RGB")
                p_idx = len(pages)
                det = detector.analyze_pil_image(rgb_im, path, page_index=p_idx)
                pages.append(
                    DocPageUnit(
                        page_index=p_idx,
                        title=f"Word 첨부이미지 ({Path(pname).name})",
                        before_image=rgb_im,
                        detection=det,
                        unit_kind="embedded_image",
                        bindings={"partname": {"partname": pname}},
                    )
                )
            except Exception:
                continue

        return LoadedDocumentBundle(
            source_path=path,
            format_ext=".docx",
            pages=pages,
            raw_payload={"raw_bytes": raw_bytes},
        )

    def _export_docx(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        sanitizer: ImageSanitizer,
        out_path: Path,
    ) -> None:
        doc = docx.Document(io.BytesIO(bundle.raw_payload["raw_bytes"]))

        para_repls: dict[int, list[tuple[str, str]]] = {}
        table_repls: dict[tuple[int, int, int], list[tuple[str, str]]] = {}
        embedded_img_Lookup: dict[str, bytes] = {}

        for p_unit in bundle.pages:
            modes = resolved_modes.get(p_unit.page_index, {})
            if p_unit.unit_kind == "text_card":
                for rid, bind in p_unit.bindings.items():
                    mode = modes.get(rid, SanitizeMode.KEEP.value)
                    span: TextSpanMatch = bind["span"]
                    repl = sanitize_text_span(span.matched_text, span.label, mode)
                    if repl == span.matched_text:
                        continue
                    target = bind.get("docx_target")
                    if target and target[0] == "para":
                        para_repls.setdefault(target[1], []).append((span.matched_text, repl))
                    elif target and target[0] == "table":
                        table_repls.setdefault((target[1], target[2], target[3]), []).append(
                            (span.matched_text, repl)
                        )
            elif p_unit.unit_kind == "embedded_image":
                pname = p_unit.bindings["partname"]["partname"]
                san_img, _, m_c, a_c, _, _ = sanitizer.sanitize_pil_image(
                    p_unit.before_image, p_unit.detection.regions, modes
                )
                if (m_c + a_c) > 0:
                    buf = io.BytesIO()
                    san_img.save(buf, format="PNG")
                    embedded_img_Lookup[pname] = buf.getvalue()

        for p_idx, pairs in para_repls.items():
            if p_idx < len(doc.paragraphs):
                txt = doc.paragraphs[p_idx].text
                for orig_s, repl_s in pairs:
                    txt = txt.replace(orig_s, repl_s, 1)
                doc.paragraphs[p_idx].text = txt

        for (t_idx, r_idx, c_idx), pairs in table_repls.items():
            cell = doc.tables[t_idx].rows[r_idx].cells[c_idx]
            txt = cell.text
            for orig_s, repl_s in pairs:
                txt = txt.replace(orig_s, repl_s, 1)
            cell.text = txt

        if embedded_img_Lookup:
            for rel in doc.part.rels.values():
                if "image" in rel.reltype:
                    pname = str(rel.target_part.partname)
                    if pname in embedded_img_Lookup:
                        rel.target_part._blob = embedded_img_Lookup[pname]

        doc.save(out_path)

    # ==========================================================================
    # 포맷 5: PPTX (슬라이드 텍스트·표 + 삽입 그림 로컬 비전 연동)
    # ==========================================================================
    def _load_pptx_bundle(self, path: Path, detector: PrivacyDetector) -> LoadedDocumentBundle:
        if not _HAS_PPTX:
            raise DocumentProcessError("python-pptx 패키지가 설치되어 있지 않습니다.")

        raw_bytes = path.read_bytes()
        if raw_bytes[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            raise DocumentProcessError("암호로 보호된 PowerPoint 문서이거나 구형 .ppt 형식입니다.")

        try:
            prs = pptx.Presentation(io.BytesIO(raw_bytes))
        except Exception as exc:
            raise DocumentProcessError(f"손상되었거나 열 수 없는 PowerPoint(.pptx) 문서입니다 ({exc})") from exc

        pages: list[DocPageUnit] = []
        for s_idx, slide in enumerate(prs.slides):
            entries: list[dict[str, Any]] = []
            slide_pictures: list[tuple[int, str, Image.Image]] = []

            for sh_idx, shape in enumerate(slide.shapes):
                if getattr(shape, "has_text_frame", False):
                    txt = " ".join(shape.text_frame.text.splitlines()).strip()
                    if txt:
                        spans = detector.analyze_text_content(txt)
                        entries.append(
                            {
                                "header": f"도형{sh_idx + 1}",
                                "text": txt,
                                "spans": spans,
                                "pptx_target": ("shape_text", s_idx, sh_idx),
                            }
                        )
                if getattr(shape, "has_table", False):
                    tbl = shape.table
                    hdrs = [c.text.strip() for c in tbl.rows[0].cells] if tbl.rows else []
                    for r_i, row in enumerate(tbl.rows):
                        for c_i, cell in enumerate(row.cells):
                            ct = " ".join(cell.text.splitlines()).strip()
                            if not ct:
                                continue
                            hint = hdrs[c_i] if (r_i > 0 and c_i < len(hdrs)) else None
                            spans = (
                                detector.analyze_text_content(ct, field_hint=hint)
                                if r_i > 0
                                else detector.analyze_text_content(ct)
                            )
                            entries.append(
                                {
                                    "header": f"표({r_i + 1},{c_i + 1})",
                                    "text": ct,
                                    "spans": spans,
                                    "pptx_target": ("table", s_idx, sh_idx, r_i, c_i),
                                }
                            )
                if hasattr(shape, "image"):
                    try:
                        with Image.open(io.BytesIO(shape.image.blob)) as pim:
                            rgb_im = pim.convert("RGB")
                        r_id = shape._element.blip_rId
                        slide_pictures.append((sh_idx, str(r_id), rgb_im))
                    except Exception:
                        pass

            card_pages = self._build_visual_text_cards(
                source_path=path,
                doc_title=f"PPT 슬라이드 {s_idx + 1} 텍스트/표 — {path.name}",
                entries=entries or [{"header": "슬라이드", "text": "(텍스트 없음)", "spans": []}],
                start_page_index=len(pages),
            )
            pages.extend(card_pages)

            for sh_idx, r_id, rgb_im in slide_pictures:
                p_idx = len(pages)
                det = detector.analyze_pil_image(rgb_im, path, page_index=p_idx)
                pages.append(
                    DocPageUnit(
                        page_index=p_idx,
                        title=f"PPT 슬라이드 {s_idx + 1} 삽입이미지 (도형{sh_idx + 1})",
                        before_image=rgb_im,
                        detection=det,
                        unit_kind="embedded_image",
                        bindings={"pptx_img": {"slide_idx": s_idx, "r_id": r_id}},
                    )
                )

        if not pages:
            raise DocumentProcessError("슬라이드가 없는 빈 PowerPoint 파일입니다.")

        return LoadedDocumentBundle(
            source_path=path,
            format_ext=".pptx",
            pages=pages,
            raw_payload={"raw_bytes": raw_bytes},
        )

    def _export_pptx(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        sanitizer: ImageSanitizer,
        out_path: Path,
    ) -> None:
        prs = pptx.Presentation(io.BytesIO(bundle.raw_payload["raw_bytes"]))

        for p_unit in bundle.pages:
            modes = resolved_modes.get(p_unit.page_index, {})
            if p_unit.unit_kind == "text_card":
                for rid, bind in p_unit.bindings.items():
                    mode = modes.get(rid, SanitizeMode.KEEP.value)
                    span: TextSpanMatch = bind["span"]
                    repl = sanitize_text_span(span.matched_text, span.label, mode)
                    if repl == span.matched_text:
                        continue
                    target = bind.get("pptx_target")
                    if not target:
                        continue
                    if target[0] == "shape_text":
                        _, s_idx, sh_idx = target
                        tf = prs.slides[s_idx].shapes[sh_idx].text_frame
                        for para in tf.paragraphs:
                            if span.matched_text in para.text:
                                para.text = para.text.replace(span.matched_text, repl, 1)
                    elif target[0] == "table":
                        _, s_idx, sh_idx, r_i, c_i = target
                        cell = prs.slides[s_idx].shapes[sh_idx].table.rows[r_i].cells[c_i]
                        if span.matched_text in cell.text:
                            cell.text = cell.text.replace(span.matched_text, repl, 1)

            elif p_unit.unit_kind == "embedded_image":
                info = p_unit.bindings["pptx_img"]
                san_img, _, m_c, a_c, _, _ = sanitizer.sanitize_pil_image(
                    p_unit.before_image, p_unit.detection.regions, modes
                )
                if (m_c + a_c) > 0:
                    buf = io.BytesIO()
                    san_img.save(buf, format="PNG")
                    s_part = prs.slides[info["slide_idx"]].part
                    img_part = s_part.related_part(info["r_id"])
                    img_part._blob = buf.getvalue()

        prs.save(out_path)

    # ==========================================================================
    # 포맷 6: ZIP 아카이브 (지원 이미지 + 문서 전체 순회 로컬 검사)
    # ==========================================================================
    def _load_zip_bundle(
        self,
        path: Path,
        detector: PrivacyDetector,
        sanitizer: ImageSanitizer,
    ) -> LoadedDocumentBundle:
        try:
            zf = zipfile.ZipFile(path, "r")
        except Exception as exc:
            raise DocumentProcessError(f"손상되었거나 유효하지 않은 ZIP 압축파일입니다 ({exc})") from exc

        ensure_isolated_dirs()
        # 항목별 고유 임시 폴더: 로드가 끝나면(성공/예외 모두) finally에서 반드시 삭제.
        # 이후 내보내기는 메모리에 보관된 데이터만 사용하므로 추출본이 디스크에 남지 않음.
        try:
            staging_dir = Path(tempfile.mkdtemp(prefix=_ZIP_STAGING_PREFIX + "_", dir=LOCAL_VAULT_DIR))
        except Exception as exc:
            zf.close()
            raise DocumentProcessError(f"임시 작업 폴더를 만들 수 없습니다 ({exc})") from exc

        pages: list[DocPageUnit] = []
        child_records: list[dict[str, Any]] = []
        warnings: list[str] = []
        total_bytes = 0
        encrypted_count = 0

        try:
            infos = zf.infolist()
            for info in infos:
                if info.is_dir():
                    continue
                norm_name = info.filename.replace("\\", "/")
                if norm_name.startswith("__MACOSX/") or "/." in f"/{norm_name}" or ".." in norm_name.split("/"):
                    continue
                if info.flag_bits & 0x1:
                    encrypted_count += 1
                    warnings.append(f"암호화된 압축 항목 건너뜀: {Path(norm_name).name}")
                    continue

                ext = Path(norm_name).suffix.lower()
                if ext not in SUPPORTED_ALL_EXTS or ext == ".zip":
                    continue
                if len(child_records) >= _MAX_ZIP_ENTRIES:
                    warnings.append(f"최대 검사 파일 수({_MAX_ZIP_ENTRIES}개) 초과 항목은 생략되었습니다.")
                    break
                if total_bytes + info.file_size > _MAX_ZIP_TOTAL_BYTES:
                    warnings.append("압축 해제 용량 한도(100MB) 초과 항목은 생략되었습니다.")
                    break

                total_bytes += info.file_size
                data = zf.read(info)
                if not data:
                    continue

                safe_name = f"{len(child_records):02d}_{Path(norm_name).name}"
                staged_path = staging_dir / safe_name
                staged_path.write_bytes(data)

                start_p = len(pages)
                if ext in SUPPORTED_IMAGE_EXTS:
                    det = detector.analyze_image(staged_path)
                    clean_im, _ = sanitizer.load_clean_image(staged_path, det.regions)
                    det.page_index = start_p
                    pages.append(
                        DocPageUnit(
                            page_index=start_p,
                            title=f"[ZIP] {norm_name}",
                            before_image=clean_im,
                            detection=det,
                            unit_kind="zip_child_image",
                        )
                    )
                    child_records.append(
                        {
                            "arcname": norm_name,
                            "kind": "image",
                            "page_range": (start_p, start_p + 1),
                        }
                    )
                else:
                    sub_bundle = self.load_document_bundle(staged_path, detector, sanitizer)
                    for sub_u in sub_bundle.pages:
                        new_idx = len(pages)
                        sub_u.page_index = new_idx
                        sub_u.detection.page_index = new_idx
                        sub_u.title = f"[ZIP] {norm_name} ({sub_u.title})"
                        pages.append(sub_u)
                    child_records.append(
                        {
                            "arcname": norm_name,
                            "kind": "doc",
                            "sub_bundle": sub_bundle,
                            "page_range": (start_p, len(pages)),
                        }
                    )
        finally:
            zf.close()
            shutil.rmtree(staging_dir, ignore_errors=True)

        if not pages:
            if encrypted_count > 0:
                raise DocumentProcessError("암호로 보호된 ZIP 압축파일입니다. 암호 해제 후 다시 시도하세요.")
            raise DocumentProcessError("ZIP 내부에 검사 가능한 이미지 또는 문서 파일이 없습니다.")

        return LoadedDocumentBundle(
            source_path=path,
            format_ext=".zip",
            pages=pages,
            raw_payload={"children": child_records},
            warnings=warnings,
        )

    def _export_zip(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        detector: PrivacyDetector,
        sanitizer: ImageSanitizer,
        out_path: Path,
    ) -> None:
        # 하위 문서 임시 출력 전용 폴더 — 내보내기가 끝나면(성공/예외 모두) 삭제
        out_staging = Path(
            tempfile.mkdtemp(prefix=_ZIP_STAGING_PREFIX + "_out_", dir=LOCAL_VAULT_DIR)
        )
        try:
            self._write_sanitized_zip(
                bundle, resolved_modes, detector, sanitizer, out_path, out_staging
            )
        finally:
            shutil.rmtree(out_staging, ignore_errors=True)

    def _write_sanitized_zip(
        self,
        bundle: LoadedDocumentBundle,
        resolved_modes: dict[int, dict[str, str]],
        detector: PrivacyDetector,
        sanitizer: ImageSanitizer,
        out_path: Path,
        out_staging: Path,
    ) -> None:
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for rec in bundle.raw_payload["children"]:
                arcname: str = rec["arcname"]
                p_start, p_end = rec["page_range"]

                if rec["kind"] == "image":
                    p_unit = bundle.pages[p_start]
                    modes = resolved_modes.get(p_start, {})
                    san_im, _, _, _, _, _ = sanitizer.sanitize_pil_image(
                        p_unit.before_image, p_unit.detection.regions, modes
                    )
                    buf = io.BytesIO()
                    fmt = "PNG" if Path(arcname).suffix.lower() == ".png" else "JPEG"
                    san_im.save(buf, format=fmt)
                    zout.writestr(arcname, buf.getvalue())
                else:
                    sub_bundle: LoadedDocumentBundle = rec["sub_bundle"]
                    # sub_bundle의 로컬 페이지 인덱스(0..k-1)로 매핑하여 내보내기
                    orig_indices = [u.page_index for u in sub_bundle.pages]
                    sub_modes: dict[int, dict[str, str]] = {}
                    for local_i, u in enumerate(sub_bundle.pages):
                        global_i = p_start + local_i
                        sub_modes[local_i] = resolved_modes.get(global_i, {})
                        u.page_index = local_i

                    temp_doc_out = out_staging / f"{p_start}_{Path(arcname).name}"
                    self.export_sanitized_bundle(
                        sub_bundle, sub_modes, detector, sanitizer, output_path_override=temp_doc_out
                    )
                    for u, old_i in zip(sub_bundle.pages, orig_indices):
                        u.page_index = old_i
                    zout.write(temp_doc_out, arcname=arcname)

    # ==========================================================================
    # 텍스트·표 기반 문서 시각 미리보기 카드 렌더링 & 스팬 BBox 매핑
    # ==========================================================================
    def _build_visual_text_cards(
        self,
        source_path: Path,
        doc_title: str,
        entries: list[dict[str, Any]],
        start_page_index: int = 0,
    ) -> list[DocPageUnit]:
        """
        추출된 문단/라인/표 셀 엔트리들을 `820x600` 시각 카드 이미지로 페이지네이션하고,
        각 `TextSpanMatch`의 정확한 픽셀 좌표 `(x1, y1, x2, y2)`를 계산해 `DetectedRegion`으로 연결합니다.
        """
        card_w, card_h = 820, 600
        title_font = _load_korean_font(size=17, bold=True)
        body_font = _load_korean_font(size=14, bold=False)
        tag_font = _load_korean_font(size=12, bold=True)

        rows_per_page = 14
        chunks = [entries[i : i + rows_per_page] for i in range(0, max(1, len(entries)), rows_per_page)]
        pages: list[DocPageUnit] = []

        for chunk_idx, chunk in enumerate(chunks):
            p_idx = start_page_index + chunk_idx
            img = Image.new("RGB", (card_w, card_h), (248, 250, 252))
            draw = ImageDraw.Draw(img)

            # 상단 문서 헤더 바
            draw.rectangle([16, 16, card_w - 16, card_h - 16], fill=(255, 255, 255), outline=(203, 213, 225), width=2)
            draw.rectangle([16, 16, card_w - 16, 58], fill=(239, 246, 255), outline=(203, 213, 225), width=1)
            page_badge = f"({chunk_idx + 1}/{len(chunks)})" if len(chunks) > 1 else ""
            draw.text((30, 27), f"📄 {doc_title} {page_badge}", fill=(30, 58, 138), font=title_font)

            regions: list[DetectedRegion] = []
            bindings: dict[str, dict[str, Any]] = {}

            y_cursor = 74
            row_h = 35
            text_x = 132
            max_chars = 58

            for entry in chunk:
                hdr = str(entry.get("header", ""))
                raw_txt = str(entry.get("text", ""))
                disp_txt = raw_txt if len(raw_txt) <= max_chars else (raw_txt[: max_chars - 1] + "…")

                # 좌측 라인/셀 태그
                draw.rounded_rectangle([28, y_cursor, 120, y_cursor + 26], radius=5, fill=(241, 245, 249))
                draw.text((35, y_cursor + 5), hdr[:9], fill=(71, 85, 105), font=tag_font)

                # 본문 텍스트 렌더링
                draw.text((text_x, y_cursor + 4), disp_txt, fill=(15, 23, 42), font=body_font)

                # 민감 스팬 픽셀 좌표 계산
                spans: list[TextSpanMatch] = entry.get("spans", [])
                csv_meta = entry.get("csv_meta")

                for s_i, sp in enumerate(spans):
                    vis_start = min(sp.start, len(disp_txt))
                    vis_end = min(max(vis_start + 1, sp.end), len(disp_txt))
                    prefix_str = disp_txt[:vis_start]
                    match_str = disp_txt[vis_start:vis_end] or sp.matched_text[:4]

                    px_offset = int(draw.textlength(prefix_str, font=body_font))
                    px_width = max(24, int(draw.textlength(match_str, font=body_font)))

                    bx1 = min(card_w - 36, text_x + px_offset - 3)
                    by1 = y_cursor + 1
                    bx2 = min(card_w - 24, bx1 + px_width + 6)
                    by2 = y_cursor + 27

                    rid = f"reg_{len(regions) + 1:02d}"
                    reg = DetectedRegion(
                        region_id=rid,
                        label=sp.label,
                        category=sp.category,
                        risk_level=sp.risk_level,
                        bbox=BoundingBox(bx1, by1, bx2, by2),
                        reason=sp.reason,
                        confidence=0.95,
                        recommended_action=sp.recommended_action,
                    )
                    regions.append(reg)

                    bind_info: dict[str, Any] = {
                        "span": sp,
                        "draw_pos": (bx1, by1, bx2, by2),
                    }
                    if "line_idx" in entry:
                        bind_info["line_idx"] = entry["line_idx"]
                    if csv_meta and s_i < len(csv_meta):
                        r_i, c_i, _ = csv_meta[s_i]
                        bind_info["csv_cell"] = (r_i, c_i)
                    if "docx_target" in entry:
                        bind_info["docx_target"] = entry["docx_target"]
                    if "pptx_target" in entry:
                        bind_info["pptx_target"] = entry["pptx_target"]
                    bindings[rid] = bind_info

                y_cursor += row_h

            overall = (
                RiskLevel.CRITICAL
                if any(r.risk_level == RiskLevel.CRITICAL for r in regions)
                else (RiskLevel.HIGH if regions else RiskLevel.LOW)
            )
            det = DetectionResult(
                image_path=source_path,
                image_width=card_w,
                image_height=card_h,
                overall_risk_level=overall,
                detection_mode="local_ondevice:doc_text_scanner",
                page_index=p_idx,
                regions=regions,
                notes=[
                    f"{doc_title} 로컬 텍스트 정밀 스캔 완료 (외부 서버 전송 0건, 탐지 {len(regions)}건)"
                ],
            )
            pages.append(
                DocPageUnit(
                    page_index=p_idx,
                    title=f"{doc_title} {page_badge}".strip(),
                    before_image=img,
                    detection=det,
                    unit_kind="text_card",
                    bindings=bindings,
                )
            )

        return pages

    @staticmethod
    def _render_sanitized_text_card(
        p_unit: DocPageUnit,
        modes: dict[str, str],
    ) -> tuple[Image.Image, int, int, int]:
        """텍스트 미리보기 카드 위에 선택된 모자이크/가상 대체 텍스트를 시각적으로 반영합니다."""
        after_img = p_unit.before_image.copy()
        draw = ImageDraw.Draw(after_img)
        body_font = _load_korean_font(size=13, bold=True)

        m_cnt = 0
        a_cnt = 0
        k_cnt = 0

        for region in p_unit.detection.regions:
            raw_m = modes.get(region.region_id, region.recommended_action)
            norm = ImageSanitizer._normalize_mode(raw_m)
            if norm == SanitizeMode.KEEP:
                k_cnt += 1
                continue

            bind = p_unit.bindings.get(region.region_id, {})
            span: TextSpanMatch | None = bind.get("span")
            bx1, by1, bx2, by2 = region.bbox.as_tuple()

            if norm == SanitizeMode.MOSAIC:
                m_cnt += 1
                draw.rounded_rectangle([bx1, by1, bx2, by2], radius=4, fill=(30, 41, 59))
                bars = "█" * max(3, min(14, (bx2 - bx1) // 11))
                draw.text((bx1 + 4, by1 + 4), bars, fill=(148, 163, 184), font=body_font)
            else:
                a_cnt += 1
                repl = sanitize_text_span(span.matched_text if span else "", region.label, norm)
                repl_w = max(bx2 - bx1, int(draw.textlength(repl[:18], font=body_font)) + 12)
                rx2 = min(after_img.width - 22, bx1 + repl_w)
                draw.rounded_rectangle(
                    [bx1, by1, rx2, by2],
                    radius=4,
                    fill=(220, 252, 231),
                    outline=(22, 163, 74),
                    width=1,
                )
                draw.text((bx1 + 5, by1 + 4), repl[:18], fill=(21, 128, 61), font=body_font)

        return after_img, m_cnt, a_cnt, k_cnt


def create_synthetic_test_pdf(output_path: str | Path) -> Path:
    """PDF 파이프라인 테스트 및 데모 시연을 위한 합성 2페이지 문서 PDF를 생성합니다."""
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

    title_font = _load_korean_font(size=20, bold=True)
    body_font = _load_korean_font(size=18, bold=False)

    imgs: list[Image.Image] = []
    for title, blocks in page_specs:
        img = Image.new("RGB", (800, 600), (246, 248, 252))
        draw = ImageDraw.Draw(img)
        draw.rectangle([28, 28, 772, 572], outline=(160, 174, 192), width=2)
        draw.text((48, 44), f"[Synthetic PDF Document] {title}", fill=(30, 41, 59), font=title_font)
        for text, box, fill_c, border_c in blocks:
            draw.rectangle(box, fill=fill_c, outline=border_c, width=2)
            draw.text((box[0] + 14, box[1] + 24), text, fill=(31, 41, 55), font=body_font)
        imgs.append(img)

    processor = DocumentProcessor()
    return processor.save_images_as_pdf(imgs, out_path)
