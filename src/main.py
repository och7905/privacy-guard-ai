"""
main.py - Privacy Guard AI 메인 엔트리포인트

역할:
    환경 설정을 로드하고 CLI 모드(단일 이미지 탐지·비식별화 실행) 또는
    인터랙티브 SNS 피드 프리뷰 시연 앱(`sns_preview.py`)을 구동합니다.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any


def load_app_config() -> dict[str, Any]:
    """
    `.env` 및 환경 변수에서 API 키, 입출력 디렉터리, 기본 마스킹 설정을 로드합니다.

    Returns:
        애플리케이션 전역 설정 딕셔너리.
    """
    return {
        "ocr_engine": os.getenv("OCR_ENGINE", "paddleocr"),
        "face_backend": os.getenv("FACE_DETECTOR_BACKEND", "retinaface"),
        "confidence_threshold": float(os.getenv("DETECTION_CONFIDENCE_THRESHOLD", "0.55")),
        "default_mode": os.getenv("DEFAULT_SANITIZE_MODE", "mosaic"),
        "sample_input_dir": Path(os.getenv("SAMPLE_INPUT_DIR", "./test_samples")),
        "output_masked_dir": Path(os.getenv("OUTPUT_MASKED_DIR", "./outputs/masked")),
        "output_ai_replaced_dir": Path(os.getenv("OUTPUT_AI_REPLACED_DIR", "./outputs/ai_replaced")),
    }


def run_pipeline(
    image_path: str | Path,
    mode: str = "mosaic",
    selected_region_ids: list[str] | None = None,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    단일 이미지에 대해 [위험 요소 탐지 -> 선택 영역 비식별화 -> 결과 요약 생성] 전체 파이프라인을 실행합니다.

    Args:
        image_path: 입력 이미지 경로.
        mode: 보호 처리 방식 ("mosaic", "blur", "ai_replace").
        selected_region_ids: 선택적으로 처리할 영역 ID 목록 (`None`이면 권장 위험 영역 전체 처리).
        output_dir: 결과 이미지 저장 디렉터리 (`None`이면 모드별 기본 출력 경로 사용).

    Returns:
        탐지 결과(`DetectionResult`)와 처리 결과(`SanitizeResult`) 요약을 담은 딕셔너리.
    """
    raise NotImplementedError("TODO: PrivacyDetector -> sanitize_image 연동 파이프라인 구현")


def build_arg_parser() -> argparse.ArgumentParser:
    """CLI 실행 인자 파서를 구성합니다."""
    parser = argparse.ArgumentParser(
        prog="privacy-guard-ai",
        description="SNS 업로드 전 개인정보 위험 요소 자동 탐지 및 선택적 모자이크/AI 대체 도구",
    )
    parser.add_argument(
        "--image",
        type=str,
        help="분석 및 비식별화할 단일 이미지 파일 경로",
    )
    parser.add_argument(
        "--mode",
        type=str,
        choices=["mosaic", "blur", "ai_replace"],
        default="mosaic",
        help="개인정보 보호 처리 방식 (기본값: mosaic)",
    )
    parser.add_argument(
        "--preview-ui",
        action="store_true",
        help="SNS 피드 화면 흐름 시연용 웹 프리뷰 UI 실행",
    )
    return parser


def main() -> None:
    """CLI 명령 인자를 해석하여 파이프라인 또는 시연 UI를 실행합니다."""
    parser = build_arg_parser()
    args = parser.parse_args()
    config = load_app_config()

    if args.preview_ui:
        from src.sns_preview import launch_preview_app

        launch_preview_app()
        return

    if args.image:
        run_pipeline(image_path=args.image, mode=args.mode)
        return

    parser.print_help()
    print(f"\n[Loaded Default Output Paths] masked={config['output_masked_dir']}, ai={config['output_ai_replaced_dir']}")


if __name__ == "__main__":
    main()
