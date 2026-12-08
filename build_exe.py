"""
build_exe.py - Privacy Guard AI 단일 실행 파일(PrivacyGuardAI.exe) 빌드 스크립트

사용 방법:
    python build_exe.py
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys

PROJECT_ROOT = Path(__file__).resolve().parent
ENTRYPOINT = PROJECT_ROOT / "src" / "main.py"
GITIGNORE_PATH = PROJECT_ROOT / ".gitignore"
DIST_EXE_PATH = PROJECT_ROOT / "dist" / "PrivacyGuardAI.exe"

REQUIRED_BUILD_IGNORES: tuple[str, ...] = ("build/", "dist/", "*.spec")
SENSITIVE_DIRS: tuple[str, ...] = ("local_vault", "test_samples", "outputs")


def check_pyinstaller_installed() -> bool:
    """PyInstaller 설치 여부를 확인하고 미설치 시 안내 메시지를 출력합니다."""
    if importlib.util.find_spec("PyInstaller") is not None:
        return True

    print("[오류] PyInstaller가 설치되어 있지 않습니다.")
    print("아래 명령어로 설치한 뒤 다시 실행하세요:")
    print("  python -m pip install pyinstaller")
    return False


def check_gitignore_build_rules() -> None:
    """`.gitignore`에 `build/`, `dist/`, `*.spec`이 등록되어 있는지 점검합니다."""
    if not GITIGNORE_PATH.is_file():
        print("[경고] .gitignore 파일을 찾을 수 없습니다. build/, dist/, *.spec 제외 설정을 확인하세요.")
        return

    lines = {
        line.strip()
        for line in GITIGNORE_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    missing = [item for item in REQUIRED_BUILD_IGNORES if item not in lines]
    if missing:
        print(f"[경고] .gitignore에 다음 빌드 산출물 규칙이 누락되어 있습니다: {', '.join(missing)}")
    else:
        print("[점검] .gitignore에 build/, dist/, *.spec 등록 확인 완료.")


def check_sensitive_dirs_excluded() -> None:
    """빌드 번들에 `local_vault/` 등 개인·임시 폴더가 포함되지 않도록 사전 점검합니다."""
    present = [name for name in SENSITIVE_DIRS if (PROJECT_ROOT / name).exists()]
    if present:
        print(
            f"[보안 점검] 로컬 전용 폴더({', '.join(present)})는 PyInstaller 리소스(--add-data)에 포함하지 않습니다."
        )
    else:
        print("[보안 점검] 민감·임시 폴더가 없는 클린 상태입니다.")


def build_executable() -> int:
    """PyInstaller를 호출해 단일 Windows 실행 파일(`dist/PrivacyGuardAI.exe`)을 생성합니다."""
    if not ENTRYPOINT.is_file():
        print(f"[오류] 메인 진입점 파일을 찾을 수 없습니다: {ENTRYPOINT}")
        return 1

    if not check_pyinstaller_installed():
        return 1

    check_gitignore_build_rules()
    check_sensitive_dirs_excluded()

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--noconsole",
        "--name",
        "PrivacyGuardAI",
        "--paths",
        str(PROJECT_ROOT),
        "--collect-all",
        "customtkinter",
        "--collect-all",
        "winocr",
        "--collect-submodules",
        "winrt",
        "--collect-data",
        "cv2",
        str(ENTRYPOINT),
    ]

    print("\n=== PrivacyGuardAI.exe 단일 파일 빌드 시작 ===")
    result = subprocess.run(cmd, cwd=str(PROJECT_ROOT))
    if result.returncode != 0:
        print(f"\n[실패] 빌드가 오류 코드 {result.returncode}(으)로 종료되었습니다.")
        return result.returncode

    print("\n=== 빌드 완료 ===")
    if DIST_EXE_PATH.is_file():
        size_mb = DIST_EXE_PATH.stat().st_size / (1024 * 1024)
        print(f"생성 경로: dist/PrivacyGuardAI.exe ({size_mb:.1f} MB)")
    else:
        print("생성 경로: dist/PrivacyGuardAI.exe")

    print("\n[테스트 실행 방법]")
    print("  1. PowerShell 또는 파일 탐색기에서 아래 실행 파일을 실행합니다:")
    print("     .\\dist\\PrivacyGuardAI.exe")
    print("  2. 실행된 앱에서 '📂 파일 열기 (이미지·문서·ZIP)'를 눌러 파일을 선택해")
    print("     탐지 및 보정 결과가 실행 파일 옆 outputs/ 폴더에 저장되는지 확인하세요.")
    print("  (선택) 얼굴 탐지 정밀도를 높이려면 실행 파일 옆 local_vault/models/ 에")
    print("         face_detection_yunet_2023mar.onnx 를 두면 자동 로드됩니다(없으면 Haar 폴백).")
    return 0


if __name__ == "__main__":
    raise SystemExit(build_executable())
