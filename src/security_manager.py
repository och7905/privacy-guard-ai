"""
security_manager.py - 로컬 보안 경로 격리 및 민감 로그 마스킹 모듈

역할:
    1. 프로젝트 루트 기준 격리 폴더(`outputs/`, `local_vault/`) 경로 관리
    2. `.gitignore` 필수 보안 예외 항목 누락 여부 점검
    3. 로그/UI 출력 시 Windows 사용자 계정 경로(`C:\\Users\\...`), 키·토큰 형태 문자열 자동 마스킹

앱은 100% 온디바이스로 동작하며 외부 API 키를 저장·로드하지 않습니다.
"""

from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable

# 프로젝트 루트 및 격리 디렉터리 정의 (절대 경로 하드코딩 금지)
# PyInstaller --onefile 실행 시에는 실행 파일(.exe)이 위치한 폴더에 outputs/ 및 local_vault/를 생성합니다.
if getattr(sys, "frozen", False):
    PROJECT_ROOT: Path = Path(sys.executable).resolve().parent
else:
    PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
OUTPUTS_DIR: Path = PROJECT_ROOT / "outputs"
MASKED_OUTPUT_DIR: Path = OUTPUTS_DIR / "masked"
AI_REPLACED_OUTPUT_DIR: Path = OUTPUTS_DIR / "ai_replaced"
LOCAL_VAULT_DIR: Path = PROJECT_ROOT / "local_vault"
LOCAL_MODELS_DIR: Path = LOCAL_VAULT_DIR / "models"
GITIGNORE_PATH: Path = PROJECT_ROOT / ".gitignore"

REQUIRED_GITIGNORE_ENTRIES: tuple[str, ...] = (
    "test_samples/",
    "outputs/",
    "local_vault/",
    "models/",
    "*.onnx",
    "browser_profile/",
    "config.json",
    ".env",
    ".env.*",
    "build/",
    "dist/",
    "__pycache__/",
)

# 민감정보 마스킹 정규식 패턴
_WIN_USER_PATH_RE = re.compile(r"(?i)[a-z]:[\\/]users[\\/][^\\/\s'\"]+")
_API_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\._\-]{12,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|cookie)\s*[=:]\s*['\"]?)([^\s'\",;}{]+)"),
)


def ensure_isolated_dirs() -> dict[str, Path]:
    """
    로컬 결과/모델 폴더가 존재하도록 보장합니다. (샘플 폴더는 만들지 않음)

    Returns:
        주요 격리 디렉터리 경로 매핑 딕셔너리.
    """
    dirs = {
        "masked": MASKED_OUTPUT_DIR,
        "ai_replaced": AI_REPLACED_OUTPUT_DIR,
        "local_vault": LOCAL_VAULT_DIR,
        "local_models": LOCAL_MODELS_DIR,
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def verify_gitignore_security(
    required_entries: Iterable[str] = REQUIRED_GITIGNORE_ENTRIES,
) -> list[str]:
    """
    `.gitignore` 파일에 필수 보안 예외 항목이 모두 포함되어 있는지 점검합니다.

    Returns:
        누락된 항목 리스트 (모두 포함되어 있으면 빈 리스트).
    """
    if not GITIGNORE_PATH.is_file():
        # 설치형/패키징 배포 본에는 .gitignore가 없을 수 있으므로(소스 체크아웃이 아님) 점검을 건너뜀다.
        return []

    lines = {
        line.strip()
        for line in GITIGNORE_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    return [entry for entry in required_entries if entry not in lines]


def to_safe_display_path(target_path: str | Path) -> str:
    """
    경로를 로그나 UI에 표시할 때 프로젝트 상대 경로로 축약하거나 사용자 계정명을 마스킹합니다.
    """
    raw = str(target_path)
    try:
        resolved = Path(target_path).resolve()
        rel = resolved.relative_to(PROJECT_ROOT)
        return f"./{rel.as_posix()}"
    except Exception:
        return mask_sensitive_text(raw)


def mask_sensitive_text(text: str) -> str:
    """
    문자열 내 Windows 사용자 계정 경로(`C:\\Users\\...`), API 키, 토큰을 마스킹합니다.
    """
    if not text:
        return ""

    masked = text
    # 프로젝트 루트 경로가 포함되어 있으면 상대 경로 표기로 치환
    project_str = str(PROJECT_ROOT)
    masked = masked.replace(project_str, "<PROJECT_ROOT>")
    masked = masked.replace(PROJECT_ROOT.as_posix(), "<PROJECT_ROOT>")

    # 일반 Windows 사용자 경로 마스킹
    masked = _WIN_USER_PATH_RE.sub("<USER_HOME>", masked)

    # API 키 및 토큰 패턴 마스킹
    for pattern in _API_KEY_PATTERNS:
        if pattern.groups >= 2:
            masked = pattern.sub(r"\1***REDACTED***", masked)
        elif pattern.groups == 1:
            masked = pattern.sub(r"\1***REDACTED***", masked)
        else:
            masked = pattern.sub("***REDACTED***", masked)

    return masked


def safe_log(message: str, level: str = "INFO") -> str:
    """
    민감정보가 마스킹된 타임스탬프 로그 문자열을 생성합니다.
    """
    ts = datetime.now().strftime("%H:%M:%S")
    clean_msg = mask_sensitive_text(message)
    return f"[{ts}] [{level.upper()}] {clean_msg}"

