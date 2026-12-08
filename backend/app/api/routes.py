from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
import json
import re
import urllib.parse
import httpx
from datetime import datetime
import asyncio
from pydantic import BaseModel
from typing import Optional, Any

from google import genai
from google.genai import types

# MailReader Imports
from app.schemas.email import EmailAnalyzeRequest, EmailAnalyzeResponse
from app.services.analyzer import analyze_email_pipeline, analyze_email_stream

# Service Imports
from app.services.database import get_db, log_analysis, get_cached_analysis, get_recent_logs
from app.services.virustotal_service import check_url_virustotal
from app.services import rag_service
from app.services.link_sandbox import inspect_url_static
from app.services.browser_analyzer import inspect_url_pooled
from app.services.gemini_service import (
    UrlAnalysisSchema,
    TextAnalysisSchema,
    generate_structured_with_fallback,
)
from app.core.config import settings

router = APIRouter()

# --- Pydantic Models for Zp ---
class URLRequest(BaseModel):
    url: Optional[str] = None
    text: Optional[str] = None
    action_type: Optional[str] = "hover"
    is_spoofed: Optional[bool] = False
    target_brand: Optional[str] = None
    is_exact_match: Optional[bool] = False
    enable_deep_scan: Optional[bool] = False
    # 링크 문맥 (비공식 APK/불법 다운로드 등 의미적 위험 탐지용)
    link_text: Optional[str] = None
    page_title: Optional[str] = None
    page_url: Optional[str] = None
    # 지연 로깅: True면 위험(<=40)만 즉시 저장하고, 나머지는 실제 툴팁 노출 시 commit
    defer_log: Optional[bool] = False

class CommitLogRequest(BaseModel):
    action_type: str = "hover"
    content: str
    status: str
    reason: str
    raw_data: Optional[Any] = None

class TextAnalyzeRequest(BaseModel):
    selected_text: str


# --- 비공식·불법 다운로드 / APK / 크랙 위험 감지 및 점수 일관성 보정 ---
OFFICIAL_APP_STORE_DOMAINS = (
    "play.google.com",
    "apps.apple.com",
    "apps.microsoft.com",
    "www.microsoft.com",
    "www.minecraft.net",
    "minecraft.net",
    "store.steampowered.com",
    "store.epicgames.com",
    "www.nintendo.com",
    "store.playstation.com",
    "github.com",
)

THIRD_PARTY_APK_OR_FILE_HOSTS = (
    "apkpure", "apkmirror", "uptodown", "softonic", "malavida", "happymod",
    "mcpedl", "mcpdl", "modcombo", "an1.com", "apkcombo", "apkpure.net",
    "apkdone", "liteapks", "moddroid", "oceanofgames", "fitgirl", "igg-games",
    "mediafire.com", "mega.nz", "zippyshare", "rapidgator", "uploaded.net",
    "1fichier.com", "anonfiles", "gofile.io",
)

HIGH_RISK_FILE_EXT_RE = re.compile(
    r"\.(apk|xapk|apkm|exe|msi|bat|cmd|scr|vbs|ps1|jar|dmg|pkg)(\?|$|#|/)",
    re.IGNORECASE,
)

HIGH_RISK_PIRACY_RE = re.compile(
    r"(크랙|복돌|불법\s*다운|무료\s*다운|키젠|프리서버|토렌트|해킹\s*툴|핵\s*다운|치트\s*다운|"
    r"crack(ed)?|keygen|warez|torrent|mod[\s\-_]*apk|apk[\s\-_]*mod|unlocked[\s\-_]*apk|"
    r"free[\s\-_]*download[\s\-_]*(apk|adk|minecraft|game)|"
    r"(apk|adk)[\s\-_]*(android|다운|download)|"
    r"android[\s\-_]*(apk|adk|다운|download)|"
    r"(minecraft|마크|마인크래프트).{0,35}(apk|adk|다운|download|무료|크랙|복돌|1\.\d+))",
    re.IGNORECASE,
)

MEDIUM_RISK_DOWNLOAD_RE = re.compile(
    r"(\bapk\b|\badk\b|다운로드|download|설치\s*파일|installer|setup\.exe|버전\s*다운)",
    re.IGNORECASE,
)


def _detect_risky_download_signals(
    url: str,
    link_text: Optional[str] = None,
    page_title: Optional[str] = None,
) -> dict:
    """
    URL과 링크 주변 문맥(링크 텍스트, 페이지 제목)에서
    비공식 APK/실행파일/불법 게임 다운로드/크랙 유도 위험을 탐지합니다.
    """
    parsed = urllib.parse.urlparse(url or "")
    host = (parsed.hostname or "").lower()

    # 공식 스토어 및 공식 배포처는 예외 처리
    if any(host == d or host.endswith("." + d) for d in OFFICIAL_APP_STORE_DOMAINS):
        return {"level": "none", "max_score": 100, "reasons": []}

    decoded_url = urllib.parse.unquote(url or "")
    combined_text = " ".join(filter(None, [decoded_url, link_text or "", page_title or ""]))
    link_and_url = " ".join(filter(None, [decoded_url, link_text or ""]))

    reasons = []
    level = "none"
    max_score = 100

    # 1. 비공식 직접 실행/설치 파일 확장자 (.apk, .exe 등)
    if HIGH_RISK_FILE_EXT_RE.search(decoded_url):
        reasons.append("비공식 사이트의 실행/설치 파일(.apk/.exe 등) 직접 다운로드 링크")
        level = "high"
        max_score = min(max_score, 25)

    # 2. 불법 다운로드 / 크랙 / 모드 APK / 비공식 게임 APK 패턴
    if HIGH_RISK_PIRACY_RE.search(link_and_url) or (
        HIGH_RISK_PIRACY_RE.search(combined_text) and MEDIUM_RISK_DOWNLOAD_RE.search(link_and_url)
    ):
        reasons.append("비공식·불법 게임/앱 다운로드(APK/크랙/모드 등) 유도 패턴 감지")
        level = "high"
        max_score = min(max_score, 30)

    # 3. 제3자 비공식 APK·파일공유 사이트
    if any(h in host for h in THIRD_PARTY_APK_OR_FILE_HOSTS):
        reasons.append(f"비공식 제3자 앱/파일 배포 사이트({host})")
        if level != "high":
            if MEDIUM_RISK_DOWNLOAD_RE.search(combined_text):
                level = "high"
                max_score = min(max_score, 35)
            else:
                level = "medium"
                max_score = min(max_score, 50)

    return {"level": level, "max_score": max_score, "reasons": reasons}


def _enforce_score_consistency(score: int, reason: str, risk_signal: dict) -> int:
    """
    LLM이 설명(reason)에는 '받지 마세요/위험/비공식'이라고 경고하면서
    점수(safety_score)는 75~85점(안전)으로 주는 모순을 강제 보정합니다.
    """
    adjusted = max(0, min(100, int(score)))

    # 1. 사전 탐지된 비공식/불법 다운로드 상한 적용
    if risk_signal and risk_signal.get("max_score", 100) < adjusted:
        adjusted = risk_signal["max_score"]

    reason_text = (reason or "").strip()

    # 2. 강한 금지/위험 경고 표현이 있는데 점수가 41점 이상이면 위험 구간(<=35)으로 보정
    strong_warning_re = re.compile(
        r"(받지\s*마|다운로드\s*하지\s*마|설치\s*하지\s*마|접속\s*하지\s*마|클릭\s*하지\s*마|이용\s*하지\s*마|"
        r"들어가\s*지\s*마|피하\s*세요|절대\s*금지|불법|크랙|복돌|악성\s*코드|악성\s*앱|바이러스|랜섬웨어|"
        r"피싱|사기\s*사이트|개인정보\s*탈취|해킹\s*위험)"
    )
    if strong_warning_re.search(reason_text) and adjusted > 35:
        adjusted = 35

    # 3. 주의/비공식 경고 표현이 있는데 점수가 71점 이상(안전)이면 주의 구간(<=55)으로 보정
    caution_re = re.compile(
        r"(비공식|주의\s*하세요|주의가\s*필요|조심\s*하세요|위험할\s*수|출처가\s*불분명|검증되지\s*않|"
        r"공식\s*스토어|공식\s*사이트에서\s*받|보안\s*위험|신뢰하기\s*어렵)"
    )
    if caution_re.search(reason_text) and adjusted > 55:
        adjusted = 55

    return adjusted

# --- Helper Functions for Zp ---
async def get_domain_age_rdap(domain: str):
    """
    [OSINT] 실제 RDAP API를 호출하여 도메인 생성일을 확인합니다.
    """
    parts = domain.split('.')
    if len(parts) > 2:
        domain = '.'.join(parts[-2:])
        
    try:
        async with httpx.AsyncClient(timeout=1.0) as client:
            res = await client.get(f"https://rdap.org/domain/{domain}")
            
            if res.status_code == 200:
                data = res.json()
                for event in data.get("events", []):
                    if event.get("eventAction") == "registration":
                        reg_date_str = event.get("eventDate")
                        if reg_date_str:
                            reg_date = datetime.fromisoformat(reg_date_str.replace('Z', '+00:00'))
                            now = datetime.now(reg_date.tzinfo)
                            days_old = (now - reg_date).days
                            if days_old < 30:
                                return f"생성된 지 {days_old}일 밖에 안 된 신규(위험) 도메인!!"
                            else:
                                years = days_old // 365
                                return f"생성된 지 {years}년 이상 된 오래된 안전 도메인"
    except Exception as e:
        print(f"[RDAP] 도메인 수집 오류({domain}): {e}")
        pass
        
    return "도메인 생성일 정보 보안 처리됨 (수년 이상 된 일반 도메인일 확률 높음)"

def get_genai_client():
    if settings.GEMINI_API_KEY and settings.GEMINI_API_KEY != "YOUR_GEMINI_API_KEY":
        return genai.Client(api_key=settings.GEMINI_API_KEY)
    return None


# ==============================================================================
# Endpoints
# ==============================================================================

@router.post("/api/analyze-email", response_model=EmailAnalyzeResponse)
async def analyze_email(request: EmailAnalyzeRequest):
    """MailReader 단일 JSON 응답 (프리페치 및 하위 호환용)"""
    try:
        result = await analyze_email_pipeline(
            message_id=request.message_id,
            access_token=request.access_token,
            dom_sender=request.sender,
            dom_subject=request.subject,
            dom_body_text=request.body_text,
            dom_links=request.links,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/api/analyze-email/stream")
async def analyze_email_streaming(request: EmailAnalyzeRequest):
    """MailReader 2단계 NDJSON 스트리밍 응답 (1차 빠른 판정 즉시 표시 -> 필요 시 동적 분석 업데이트)"""
    async def event_generator():
        try:
            async for event in analyze_email_stream(
                message_id=request.message_id,
                access_token=request.access_token,
                dom_sender=request.sender,
                dom_subject=request.subject,
                dom_body_text=request.body_text,
                dom_links=request.links,
            ):
                yield json.dumps(event, ensure_ascii=False) + "\n"
        except Exception as e:
            yield json.dumps({"stage": "error", "message": str(e)}, ensure_ascii=False) + "\n"

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")

@router.post("/api/v1/analyze")
async def analyze_url(req: URLRequest):
    """Zp NDJSON 스트리밍 (Hover/URL)"""
    async def event_generator():
        try:
            if not req.url:
                yield json.dumps({"status": "error", "message": "Hover action requires a valid URL."}) + "\n"
                return
                
            domain = req.url.split("//")[-1].split("/")[0].lower()

            parts = domain.split('.')
            base_domain = domain
            if len(parts) > 2:
                base_domain = f"{parts[-2]}.{parts[-1]}"
            top_brands = ["apple.com", "naver.com", "google.com", "amazon.com", "github.com", "facebook.com", "netflix.com"]

            # 사용자 생성 콘텐츠/파일공유 호스팅은 공식 홈페이지 자동 통과에서 제외
            public_hosting_domains = [
                "github.io", "vercel.app", "netlify.app", "pages.dev", "web.app",
                "drive.google.com", "docs.google.com", "sites.google.com", "storage.googleapis.com",
            ]
            is_public_hosting = any(domain == ph or domain.endswith("." + ph) for ph in public_hosting_domains)

            # 비공식·불법 다운로드 / APK / 크랙 위험 신호 사전 분석 (URL + 링크 텍스트 + 페이지 제목)
            risk_signal = _detect_risky_download_signals(req.url, req.link_text, req.page_title)

            is_backend_exact_match = base_domain in top_brands
            brand_name = base_domain if is_backend_exact_match else req.target_brand
            
            if (
                (is_backend_exact_match or (req.is_exact_match and req.target_brand))
                and not is_public_hosting
                and risk_signal["level"] == "none"
            ):
                early_data = {
                    "url": req.url,
                    "safety_score": 100,
                    "reason": f"[{brand_name}] 공식 홈페이지입니다. 안전하게 이용하세요. (로컬 검증 완료)",
                    "deferred_log": bool(req.defer_log),
                }
                if not req.defer_log:
                    log_analysis("hover", req.url, "100", f"[{brand_name}] 공식 도메인 즉시 인증", raw_data=json.dumps({"reason": "exact_match"}, ensure_ascii=False))
                yield json.dumps({"status": "success", "data": json.dumps(early_data, ensure_ascii=False)}) + "\n"
                return
            
            cached = get_cached_analysis(req.url)
            if cached:
                status_val = str(cached["status"])
                if not status_val.isdigit():
                    if "SAFE" in status_val: status_val = "100"
                    elif "WARNING" in status_val: status_val = "50"
                    elif "DANGER" in status_val: status_val = "10"
                    else: status_val = "50"

                cached_score = int(status_val)
                cached_reason = cached["reason"]
                adjusted_cached = _enforce_score_consistency(cached_score, cached_reason, risk_signal)

                # 이전에 잘못 '안전'으로 캐시됐던 불법/비공식 다운로드 링크는 재분석하도록 캐시 우회
                if not (risk_signal["level"] == "high" and cached_score > 40):
                    cache_data = {
                        "url": req.url,
                        "safety_score": adjusted_cached,
                        "reason": cached_reason,
                        "deferred_log": False,  # 이미 캐시에 존재하므로 재저장 불필요
                    }
                    yield json.dumps({"status": "success", "data": json.dumps(cache_data, ensure_ascii=False)}) + "\n"
                    return
            
            yield json.dumps({"progress": "바이러스토탈 및 도메인 정보 검색 중... 🔍"}) + "\n"
            
            domain_age_task = asyncio.create_task(get_domain_age_rdap(domain))
            vt_task = asyncio.create_task(check_url_virustotal(req.url))
            
            domain_age, vt_result = await asyncio.gather(domain_age_task, vt_task)
            
            vt_info = "미확인 (기록 없거나 대기열 초과)"
            if vt_result:
                if vt_result.get("status") == "VT_DANGER":
                    vt_info = "위험 (기존 보안 엔진 블랙리스트에 이미 감지된 악성 도메인!)"
                    early_data = json.dumps({"safety_score": 10, "reason": "전문 보안 엔진(VirusTotal) 블랙리스트에 이미 감지된 악성 사이트입니다. 절대 접속하지 마세요! (빠른 차단)"})
                    log_analysis("hover", req.url, "10", "전문 보안 엔진(VirusTotal)에서 차단됨", raw_data=json.dumps({"vt_findings": vt_result}, ensure_ascii=False))
                    yield json.dumps({"status": "success", "data": early_data}) + "\n"
                    return
                else:
                    vt_info = "안전 (전문 보안 엔진 블랙리스트에 없음)"
            
            yield json.dumps({"progress": "AI(LLM)가 정보를 받아 처리 중... 🤖"}) + "\n"
            
            # --- 2-Tier Deep Scan (Optional) ---
            deep_scan_info = ""
            screenshot_bytes = None
            raw_data_dict = {"domain_age": domain_age}
            if vt_result: raw_data_dict["vt_findings"] = vt_result

            if req.enable_deep_scan or is_public_hosting:
                # 1단계: 정적 검사
                yield json.dumps({"progress": "🔍 정밀 분석 1단계 — 정적 HTML 검사 중..."}) + "\n"
                try:
                    static_res = await inspect_url_static(req.url)
                    raw_data_dict["static_findings"] = static_res
                    static_str = json.dumps(static_res, ensure_ascii=False)
                    
                    # 1단계 결과 요약 메시지
                    static_flags = []
                    if static_res.get("has_password_field"): static_flags.append("비밀번호 입력란 감지")
                    if static_res.get("has_login_form"): static_flags.append("의심 폼 감지")
                    if static_res.get("final_url") and static_res.get("final_url") != req.url: static_flags.append("리다이렉션 감지")
                    static_summary = f"정적 검사 완료 ({'⚠️ ' + ', '.join(static_flags) if static_flags else '이상 없음'})"
                    yield json.dumps({"progress": f"✅ {static_summary}"}) + "\n"
                    
                    # 2단계: 풀링된 Playwright 가상 브라우저 실행 (New Headless + 멀티모달 스크린샷)
                    yield json.dumps({"progress": "🕵️ 정밀 분석 2단계 — 가상 브라우저 동적·시각 검사 중..."}) + "\n"
                    
                    capture_ss = getattr(settings, "PLAYWRIGHT_CAPTURE_SCREENSHOT", True)
                    dynamic_res = await inspect_url_pooled(req.url, capture_screenshot=capture_ss)
                    if isinstance(dynamic_res, dict):
                        dynamic_res = dict(dynamic_res)
                        screenshot_bytes = dynamic_res.pop("_screenshot_bytes", None)
                    raw_data_dict["dynamic_findings"] = dynamic_res
                    dynamic_str = json.dumps(dynamic_res, ensure_ascii=False)
                    
                    # 2단계 결과 요약 메시지
                    dyn_flags = []
                    if dynamic_res.get("is_redirected"): dyn_flags.append("리다이렉션 감지")
                    if dynamic_res.get("has_password_field"): dyn_flags.append("비밀번호 폼 감지")
                    if dynamic_res.get("has_hidden_form"): dyn_flags.append("히든 폼 감지")
                    if dynamic_res.get("screenshot_captured"): dyn_flags.append("화면 캡처 완료")
                    dyn_summary = f"동적 검사 완료 ({'⚠️ ' + ', '.join(dyn_flags) if dyn_flags else '이상 없음'})"
                    yield json.dumps({"progress": f"✅ {dyn_summary}"}) + "\n"
                    
                    deep_scan_info = f"""
                    [정밀 분석 (Deep Scan) 결과]
                    - 정적 DOM 검사 결과: {static_str}
                    - 동적 샌드박스(Playwright) 실행 결과: {dynamic_str}
                    """
                except Exception as ex:
                    yield json.dumps({"progress": f"⚠️ 정밀 분석 중 오류 발생: {str(ex)[:50]}"}) + "\n"
                    deep_scan_info = f"정밀 분석 실패: {ex}"
            # -----------------------------------
            
            target_str = req.target_brand if req.target_brand else "없음"
            is_https = "사용 중 (안전함)" if str(req.url).startswith("https://") else "미사용 - HTTP 기반의 암호화되지 않은 취약한 연결 (개인정보 탈취 위험 높음!)"
            link_text_str = (req.link_text or "").strip()[:160] or "(없음)"
            page_title_str = (req.page_title or "").strip()[:160] or "(없음)"
            risk_signal_str = (
                f"위험 등급={risk_signal['level'].upper()} / 감지 사유: {', '.join(risk_signal['reasons'])}"
                if risk_signal["reasons"]
                else "특이 다운로드/불법 패턴 없음"
            )
            vision_instruction = (
                "\n[시각적 분석 지침] 첨부된 스크린샷은 대상 URL의 실제 화면입니다. 유명 브랜드 로고 사칭, 가짜 로그인 페이지, 시각적 위장 여부를 함께 판단하세요."
                if screenshot_bytes else ""
            )
            
            prompt = f"""
            당신은 보안 취약계층(어르신, 초·중학생, 비전문가)을 보호하는 친절한 보안 전문가입니다.
            '인증서 만료', 'XSS' 같은 어려운 기술 용어는 쓰지 말고, 중학생도 바로 이해할 수 있는 쉬운 일상어로 1~2문장으로 대답하세요.
            
            [검사 대상]
            - 대상 URL: {req.url}
            - 사용자가 마우스를 올린 링크 문구: {link_text_str}
            - 현재 보고 있는 페이지 제목: {page_title_str}
            
            [사전 분석 메타데이터]
            - HTTPS 사용 여부: {is_https}
            - Levenshtein 타이포스쿼팅 탐지: {req.is_spoofed} (사칭 타겟: {target_str})
            - 도메인 나이(RDAP): {domain_age}
            - VirusTotal 보안 DB 감지 여부: {vt_info}
            - 비공식/불법 다운로드·APK·크랙 사전 탐지: {risk_signal_str}
            {deep_scan_info}{vision_instruction}
            
            [중요: 보안 취약계층 기준 안전도 점수(0~100) 판정 규칙]
            기술적으로 HTTPS가 켜져 있거나 도메인이 오래되었더라도, 일반 사용자가 클릭했을 때 악성 앱·바이러스·사기에 노출될 가능성이 높으면 절대 '안전(71점 이상)'을 주면 안 됩니다!
            - **0 ~ 40점 (위험 / 자동 차단 대상)**:
              1) 피싱·사칭 사이트, 악성코드 유포, 투명/히든 폼(has_hidden_form: true) 감지
              2) **비공식 경로의 게임/앱 불법 다운로드(마인크래프트 APK/ADK, 크랙, 모드, 복돌, 무료 다운, 출처 불명 .apk/.exe 설치파일)** — 공식 스토어(Google Play, App Store 등)가 아닌 곳에서 설치파일을 받게 하는 링크는 악성 앱 감염 위험이 매우 크므로 반드시 15~35점(위험)으로 평가하세요.
            - **41 ~ 70점 (주의 요망)**:
              출처가 불명확한 제3자 파일 공유·블로그 다운로드, 검증되지 않은 해외 다운로드 포털, 과도한 광고 유도 링크
            - **71 ~ 100점 (안전함)**:
              공식 홈페이지, 공식 앱 스토어, 신뢰할 수 있는 뉴스·백과사전·정상 웹페이지
            
            [점수-설명 일관성 필수 규칙]
            설명(reason)에 "받지 마세요", "위험합니다", "비공식 사이트", "주의하세요" 같은 경고를 적으면서 점수를 71점 이상(안전)으로 주는 모순을 절대 만들지 마세요!
            경고할 링크라면 점수 역시 반드시 40점 이하(위험) 또는 41~65점(주의)으로 일치시켜야 합니다.
            """
            
            client = get_genai_client()
            if client is None:
                yield json.dumps({"status": "error", "message": "Gemini API 키가 설정되지 않았습니다."}) + "\n"
                return
            
            contents = [prompt]
            if screenshot_bytes:
                contents.append(types.Part.from_bytes(data=screenshot_bytes, mime_type="image/png"))
                
            parsed_url_res = await generate_structured_with_fallback(
                client=client,
                contents=contents,
                schema=UrlAnalysisSchema,
                fallback_json_hint='{"safety_score": 0-100, "reason": "쉬운 한국어 1~2문장 설명"}',
            )
            res_data = parsed_url_res.model_dump()
            # 점수-설명 모순 및 비공식/불법 다운로드 상한 강제 보정
            final_score = _enforce_score_consistency(
                res_data.get("safety_score", 50),
                res_data.get("reason", ""),
                risk_signal,
            )
            res_data["safety_score"] = final_score
            res_data["url"] = req.url
            if risk_signal["reasons"]:
                raw_data_dict["risky_download_signals"] = risk_signal
            res_data["details"] = raw_data_dict

            # 지연 로깅: 위험(<=40)은 즉시 기록, 안전/주의는 defer_log=True일 때 실제 표시 시점에 commit
            should_save_now = (not req.defer_log) or (final_score <= 40)
            res_data["deferred_log"] = not should_save_now
            if should_save_now:
                try:
                    log_score = str(final_score)
                    log_reason = res_data.get("reason", "")
                    log_analysis("hover", req.url, log_score, log_reason, raw_data=json.dumps(raw_data_dict, ensure_ascii=False))
                except Exception as db_e:
                    print("DB 로그 저장 에러:", db_e)
                
            yield json.dumps({"status": "success", "data": json.dumps(res_data, ensure_ascii=False)}) + "\n"
        except Exception as e:
            yield json.dumps({"status": "error", "message": str(e)}) + "\n"
            
    return StreamingResponse(event_generator(), media_type="application/x-ndjson")


@router.post("/api/v1/analyze/text")
async def analyze_rag_text(req: TextAnalyzeRequest):
    """Zp NDJSON 스트리밍 (Drag/Text)"""
    async def event_generator():
        try:
            yield json.dumps({"progress": "과거 사례 검색 중... 🔍"}) + "\n"
            
            retrieved_context = ""
            highest_sim_info = ""
            if rag_service.collection is not None:
                results = rag_service.collection.query(query_texts=[req.selected_text], n_results=3)
                
                if results and "documents" in results and len(results["documents"]) > 0 and len(results["documents"][0]) > 0:
                    docs = results["documents"][0]
                    metas = results["metadatas"][0]
                    distances = results.get("distances", [[999]])[0]
                    
                    if len(distances) > 0:
                        sim_pct = max(0, min(100, int((1 - distances[0]) * 100)))
                        top_label = str(metas[0].get("label", "unknown"))
                        label_name = "알 수 없음"
                        if top_label == "2": label_name = "악성 피싱 판례"
                        elif top_label in ["1", "3"]: label_name = "안전 문구 판례"
                        elif top_label in ["4", "5"]: label_name = "악성 스팸 판례"
                        else: label_name = f"라벨 {top_label}"
                        
                        highest_sim_info = f"\n\n💡 참고: 기존에 축적된 과거 신고 사례 중 가장 유사한 내용은 [{label_name}] (유사도 {sim_pct}%) 입니다."

                    if len(distances) > 0 and distances[0] < 0.15:
                        best_label = str(metas[0].get("label", "0"))
                        
                        raw_data_dict = {"rag_match": True, "distance": distances[0], "metadata": metas[0]}
                        raw_str = json.dumps(raw_data_dict, ensure_ascii=False)
                        
                        if best_label == "2":
                            reason_msg = "이미 신고 및 검증이 완료된 악성 사기 문구와 완전히 일치하여, 추가 분석 없이 즉시 차단했습니다."
                            log_analysis("drag", req.selected_text, "5", reason_msg, raw_str)
                            yield json.dumps({"risk_level": "위험", "score": 95, "reason": reason_msg, "mitigation": "절대로 링크를 클릭하지 마세요."}) + "\n"
                            return
                        elif best_label in ["1", "3"]:
                            reason_msg = "확인된 안전 문구와 완전히 일치하여 실시간 확인 과정을 생략하고 통과시킵니다."
                            log_analysis("drag", req.selected_text, "95", reason_msg, raw_str)
                            yield json.dumps({"risk_level": "안전", "score": 5, "reason": reason_msg, "mitigation": "안심하세요."}) + "\n"
                            return
                        elif best_label in ["4", "5"]:
                            reason_msg = "스팸 및 광고성 메시지로 분류된 기존 사례와 내용이 완전히 동일하여 즉시 차단되었습니다."
                            log_analysis("drag", req.selected_text, "15", reason_msg, raw_str)
                            yield json.dumps({"risk_level": "위험", "score": 85, "reason": reason_msg, "mitigation": "즉시 삭제하세요."}) + "\n"
                            return

                    context_pieces = []
                    for i, doc in enumerate(docs):
                        label = metas[i].get("label", "unknown")
                        source = metas[i].get("source", "unknown")
                        context_pieces.append(f"[사례 {i+1} : 과거 라벨 {label} ({source})]\n> 내용: {doc}")
                    retrieved_context = "\n\n".join(context_pieces)
            else:
                retrieved_context = "(로컬 Vector DB가 오프라인입니다.)"

            yield json.dumps({"progress": "AI가 정보를 받아 처리 중... 🤖"}) + "\n"

            rag_prompt = f"""
            당신은 개인용 보안 시스템의 코어 엔진 역할을 하는 RAG(검색 증강 생성) 기반 위협 분석 AI입니다.
            전문적인 기술 용어(RAG, 레이블, 데이터베이스 명칭 등)는 절대 쓰지 말고, 중학생도 이해할 수 있는 쉬운 일상어로 1~2문장으로 판정 이유를 대답해야 합니다.
            사용자가 웹에서 의심스러워 드래그한 텍스트에 스미싱, 피싱, 악성 메일 유도 등 사회공학적 사기 의도가 있는지 분석하세요.

            **[분석 대상 텍스트]**
            "{req.selected_text}"

            **[RAG 지식베이스 검색 결과: 유사 과거 판례 3건]**
            {retrieved_context}
            
            위의 RAG 판례 기록과 텍스트 문맥을 대조하여 실질적 위협도를 종합 분석하세요.
            분석 결과는 **0~100점**의 score로 표기해야 합니다.
            
            반드시 지정된 아래 JSON Schema 형식으로만 응답하세요:
            {{"risk_level": "위험", "score": 95, "reason": "분석 결과, 이 문구는 기존에 신고된 과거 택배 사칭 수법과 내용이 매우 유사한 위험한 사기 문자 유형입니다.", "mitigation": "메시지에 포함된 링크를 절대로 클릭하지 마세요."}}
"""

            client = get_genai_client()
            if client is None:
                yield json.dumps({"risk_level": "에러", "score": 50, "reason": "Gemini API 키가 설정되지 않았습니다.", "mitigation": "-"}) + "\n"
                return

            try:
                parsed_text_res = await generate_structured_with_fallback(
                    client=client,
                    contents=rag_prompt,
                    schema=TextAnalysisSchema,
                    fallback_json_hint='{"risk_level": "안전"|"주의"|"위험", "score": 0-100, "reason": str, "mitigation": str}',
                    safety_settings=[
                        types.SafetySetting(category=types.HarmCategory.HARM_CATEGORY_HATE_SPEECH, threshold=types.HarmBlockThreshold.BLOCK_NONE),
                        types.SafetySetting(category=types.HarmCategory.HARM_CATEGORY_HARASSMENT, threshold=types.HarmBlockThreshold.BLOCK_NONE),
                        types.SafetySetting(category=types.HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT, threshold=types.HarmBlockThreshold.BLOCK_NONE),
                        types.SafetySetting(category=types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT, threshold=types.HarmBlockThreshold.BLOCK_NONE),
                    ],
                )
                res_data = parsed_text_res.model_dump()
                try:
                    # RAG 최고 유사도 정보가 있으면 AI의 reason에 덧붙이기
                    if highest_sim_info:
                        res_data["reason"] = res_data.get("reason", "") + highest_sim_info

                    # 팝업 UI의 안전도 로직과 맞추기 위해 점수 역산 (100 - risk_score = safety_score)
                    score = int(res_data.get("score", 50))
                    
                    raw_data_dict = {"rag_match": False, "ai_used": True}
                    if retrieved_context:
                        raw_data_dict["retrieved_context"] = retrieved_context
                        
                    raw_str = json.dumps(raw_data_dict, ensure_ascii=False)
                    
                    log_analysis("drag", req.selected_text, str(100 - score), res_data.get("reason", ""), raw_str)
                except Exception as e:
                    print("Drag DB Log Error:", e)
                yield json.dumps(res_data, ensure_ascii=False) + "\n"
            except Exception:
                yield json.dumps({"risk_level": "에러", "score": 0, "reason": "AI 파싱 오류", "mitigation": "-"}) + "\n"
                
        except Exception as e:
            error_msg = str(e)
            if "503" in error_msg or "UNAVAILABLE" in error_msg:
                yield json.dumps({"risk_level": "분석 지연", "score": 50, "reason": "현재 API 서버 지연이 발생했습니다.", "mitigation": "나중에 다시 시도하세요."}) + "\n"
            else:
                yield json.dumps({"risk_level": "시스템 오류", "score": 50, "reason": f"에러 발생: {error_msg}", "mitigation": "-"}) + "\n"

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")


@router.post("/api/clear-db")
async def clear_db():
    """Zp DB 초기화"""
    try:
        with get_db() as conn:
            conn.execute('DELETE FROM security_logs')
            conn.execute('DELETE FROM email_logs')
        return {"status": "success", "message": "Database cleared safely."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/api/logs/commit")
async def commit_deferred_log(req: CommitLogRequest):
    """호버 툴팁이 실제로 사용자에게 표시된 시점에만 로그를 확정 저장"""
    try:
        raw_str = (
            req.raw_data
            if isinstance(req.raw_data, str)
            else json.dumps(req.raw_data, ensure_ascii=False)
            if req.raw_data is not None
            else None
        )
        log_analysis(req.action_type, req.content, str(req.status), req.reason, raw_data=raw_str)
        return {"status": "success"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/api/logs")
async def get_logs(limit: int = 20):
    """최근 통합 분석 로그 반환"""
    try:
        logs = get_recent_logs(limit=limit)
        return {"status": "success", "logs": logs}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/health")
async def health_check():
    """서버 상태 반환"""
    return {"status": "ok", "message": "Phishing Security Assistant API is running"}
