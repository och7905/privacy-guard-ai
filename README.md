# Privacy Guard AI

> **SNS 업로드 전 개인정보·위치 단서 자동 탐지 및 선택적 모자이크 / AI 감성 대체 솔루션**

**Privacy Guard AI**는 사용자가 SNS나 커뮤니티에 사진을 올리기 직전, 사진 속 **얼굴·신분증/문서 정보(직접 식별자)** 뿐 아니라 **상가 간판·학교 로고·바코드·EXIF GPS(맥락적 위치·소속 단서)** 까지 자동으로 탐지하고, 사용자의 선택에 따라 **깔끔한 모자이크** 또는 **사진 분위기를 해치지 않는 생성형 AI 이미지 대체(Inpainting)** 를 수행하는 프라이버시 보안 프로젝트입니다.

---

## 주요 기능

1. **다층 프라이버시 위험 탐지 (`src/detector.py`)**
   - **얼굴 탐지**: 본인 및 배경 행인(제3자 초상권) 얼굴 영역 검출
   - **문서·신분증 민감 텍스트(OCR + 패턴 분석)**: 주민등록번호, 운전면허번호, 암호일련번호, 학번, 계좌번호, 성명, 상세 주소 등
   - **맥락적 위치·소속 단서 탐지**: 상호 간판·지점명, 지역 전화번호, 학교 로고/직인, 증명서 진위확인 바코드/QR, EXIF GPS 좌표
2. **선택적 비식별화 및 생성형 AI 자연 대체 (`src/sanitizer.py`)**
   - 원하는 영역만 골라 가리는 **선택적 모자이크 / 가우시안 블러 / 단색 마스킹**
   - 일상 셀카의 감성을 유지하는 **생성형 AI 기반 가상 간판·자연 배경 치환**
   - 사진 파일 내 민감 **EXIF 메타데이터 일괄 정화**
3. **실제 SNS 피드 흐름 시연 & BM 연계 (`src/sns_preview.py`)**
   - 업로드 전 위험도 경고 -> 영역별 보호 방식 선택 -> Before/After 비교 -> **SNS 피드 게시 목업**
   - 무료 모자이크 vs 유료 AI 크레딧 차감·구독 전환 및 B2B 안전 인증 배지 UX 시연

---

## 프로젝트 폴더 구조

```text
privacy-guard-ai/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── test_samples/                    # [Git 제외] 시나리오별 테스트 샘플 이미지 보관 폴더
│   ├── 01_university_certificate.jpg
│   ├── 02_bankbook_copy.jpg
│   ├── 03_id_card.jpg
│   ├── 04_driver_license.jpg
│   └── 05_selfie_with_signboard.jpg
├── outputs/                         # [Git 제외] 비식별화 결과 이미지 출력 폴더
│   ├── masked/                      # 모자이크 / 블러 처리 결과물
│   └── ai_replaced/                 # 생성형 AI 자연 대체 결과물
├── src/
│   ├── main.py                      # CLI 및 시연 앱 실행 메인 엔트리포인트
│   ├── detector.py                  # 얼굴·민감 텍스트·맥락적 위치 단서 탐지 모듈
│   ├── sanitizer.py                 # 선택적 모자이크/블러 및 AI 인페인팅 대체 모듈
│   └── sns_preview.py               # SNS 업로드 흐름 & 피드 목업·BM 시연 UI 모듈
├── docs/
│   ├── scenario_guide.md            # 1~5번 시나리오별 탐지 대상 및 라이브 시연 가이드
│   └── business_model.md            # 구독·AI 크레딧·B2B API 연계 수익 모델(BM) 문서
└── tests/
    └── run_scenarios.py             # 5대 대표 시나리오 일괄 점검 러너
```

---

## 시작하기 (Quick Start)

### 1. 가상환경 생성 및 패키지 설치

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS / Linux
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. 환경 변수 설정

`.env.example` 파일을 복사해 `.env` 파일을 생성하고, 사용할 Vision / Inpainting API 키를 입력합니다.

```bash
cp .env.example .env
```

### 3. 테스트 샘플 이미지 배치

`test_samples/` 내 5개 `.jpg` 파일은 보안을 위해 **빈 플레이스홀더** 상태로 제공됩니다.  
[docs/scenario_guide.md](docs/scenario_guide.md)를 참고하여 합성/테스트용 샘플 이미지를 각 파일명에 맞게 배치한 뒤 테스트를 진행하세요.

### 4. 실행 예시

```bash
# CLI 도움말 및 기본 설정 확인
python -m src.main --help

# 5대 시나리오 샘플 상태 및 일괄 검증 러너 실행
python -m tests.run_scenarios
```

---

## 보안 및 개인정보 취급 주의사항

- `test_samples/`, `outputs/`, `.env`는 `.gitignore`를 통해 **Git 버전 관리 대상에서 엄격히 제외**되어 있습니다.
- 개발 및 시연 시 실제 타인의 주민등록증·운전면허증·계좌 원본 대신 반드시 **가상 더미 데이터로 제작된 샘플 이미지**를 사용하시기 바랍니다.

---

## 상세 문서

- [시나리오별 탐지 대상 및 시연 가이드 (`docs/scenario_guide.md`)](docs/scenario_guide.md)
- [비즈니스 모델 및 수익화 전략 (`docs/business_model.md`)](docs/business_model.md)
