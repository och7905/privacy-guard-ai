"""
run_scenarios.py - 5대 핵심 프라이버시 시나리오 일괄 검증 및 시연 리포트 러너

역할:
    `test_samples/` 디렉터리 내 1~5번 테스트 샘플 이미지에 대해
    - 직접 식별 정보(주민번호, 계좌번호, 학번, 성명 등) 탐지 정확도
    - 맥락적 위치·소속 단서(간판 상호명, 학교 로고/직인, 주변 행인 얼굴 등) 탐지 여부
    - 문서형 모자이크(`outputs/masked/`) 및 일상 사진용 AI 자연 대체(`outputs/ai_replaced/`) 결과물 생성
    흐름을 순차 검증합니다.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScenarioSpec:
    """개별 시연/검증 시나리오 명세."""

    scenario_id: str
    filename: str
    title: str
    expected_direct_pii: tuple[str, ...]
    expected_contextual_cues: tuple[str, ...]
    recommended_mode: str  # "mosaic" | "ai_replace"


def get_default_scenarios() -> list[ScenarioSpec]:
    """프로젝트 표준 1~5번 테스트 시나리오 명세 목록을 반환합니다."""
    return [
        ScenarioSpec(
            scenario_id="01",
            filename="01_university_certificate.jpg",
            title="대학 재학 증명서 인증샷",
            expected_direct_pii=("성명", "생년월일", "학번", "문서 발급번호"),
            expected_contextual_cues=("대학교명/학부·학과", "학교 로고 및 총장 직인", "진위확인 바코드/QR"),
            recommended_mode="mosaic",
        ),
        ScenarioSpec(
            scenario_id="02",
            filename="02_bankbook_copy.jpg",
            title="통장사본(계좌 개설/장학금·정산 인증)",
            expected_direct_pii=("예금주 성명", "계좌번호", "고객번호"),
            expected_contextual_cues=("은행명/개설 지점명(거주·생활권 단서)", "거래 인감/서명", "지점 전화번호"),
            recommended_mode="mosaic",
        ),
        ScenarioSpec(
            scenario_id="03",
            filename="03_id_card.jpg",
            title="주민등록증 촬영본",
            expected_direct_pii=("주민등록번호(뒷자리 포함)", "성명", "주민등록 주소", "증명사진 얼굴"),
            expected_contextual_cues=("발급일자", "발급기관장 직인(관할 지자체/거주 지역 단서)"),
            recommended_mode="mosaic",
        ),
        ScenarioSpec(
            scenario_id="04",
            filename="04_driver_license.jpg",
            title="운전면허증 합격/발급 인증샷",
            expected_direct_pii=("운전면허번호", "주민등록번호", "성명", "주소", "증명사진 얼굴", "암호일련번호"),
            expected_contextual_cues=("발급 지방경찰청(지역 단서)", "면허 종별/적성검사 기간"),
            recommended_mode="mosaic",
        ),
        ScenarioSpec(
            scenario_id="05",
            filename="05_selfie_with_signboard.jpg",
            title="상가 간판·거리가 노출된 일상 셀카",
            expected_direct_pii=("본인 얼굴(선택 보호)", "배경 행인 얼굴(제3자 초상권)"),
            expected_contextual_cues=("가게 상호 간판/지점명", "간판 내 지역 전화번호", "도로명·건물 번호판", "EXIF GPS 좌표"),
            recommended_mode="ai_replace",
        ),
    ]


def is_valid_sample_image(sample_path: Path) -> bool:
    """
    테스트 샘플 파일이 실제 이미지 데이터가 채워진 파일인지(빈 플레이스홀더가 아닌지) 확인합니다.

    Args:
        sample_path: 점검할 샘플 이미지 경로.

    Returns:
        파일이 존재하고 크기가 0바이트보다 크면 True, 플레이스홀더 상태이면 False.
    """
    return sample_path.is_file() and sample_path.stat().st_size > 0


def run_single_scenario(
    scenario: ScenarioSpec,
    sample_dir: Path,
    output_root: Path,
) -> dict[str, Any]:
    """
    단일 시나리오에 대해 탐지 및 권장 비식별화 파이프라인을 실행하고 검증 결과를 반환합니다.

    Args:
        scenario: 실행할 시나리오 명세 객체.
        sample_dir: 샘플 이미지가 위치한 디렉터리 (`test_samples/`).
        output_root: 결과 이미지 루트 디렉터리 (`outputs/`).

    Returns:
        시나리오 실행 상태, 탐지 항목 매칭 여부, 생성된 파일 경로를 담은 리포트 딕셔너리.
    """
    sample_path = sample_dir / scenario.filename
    if not is_valid_sample_image(sample_path):
        return {
            "scenario_id": scenario.scenario_id,
            "title": scenario.title,
            "status": "SKIPPED_PLACEHOLDER",
            "message": f"'{sample_path}' 파일이 비어 있습니다. 실제 테스트용 이미지를 배치한 뒤 실행하세요.",
        }

    raise NotImplementedError(
        f"TODO: 시나리오 {scenario.scenario_id}({scenario.title}) 탐지·비식별화 검증 로직 구현"
    )


def run_all_scenarios(
    sample_dir: str | Path = "./test_samples",
    output_root: str | Path = "./outputs",
) -> list[dict[str, Any]]:
    """
    1~5번 전체 시나리오를 순차 실행하고 요약 결과를 출력합니다.

    Args:
        sample_dir: 테스트 샘플 폴더 경로.
        output_root: 결과물 저장 루트 폴더 경로.

    Returns:
        각 시나리오별 실행 결과 딕셔너리 리스트.
    """
    sample_base = Path(sample_dir)
    output_base = Path(output_root)
    results: list[dict[str, Any]] = []

    print("=== Privacy Guard AI: 5대 프라이버시 시나리오 점검 ===")
    for spec in get_default_scenarios():
        result = run_single_scenario(spec, sample_base, output_base)
        results.append(result)
        print(f"[{spec.scenario_id}] {spec.title} -> {result['status']}: {result.get('message', 'OK')}")

    return results


if __name__ == "__main__":
    run_all_scenarios()
