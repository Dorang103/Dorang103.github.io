#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Enterprise-Focused Security Advisory Collector (KISA 보호나라 + CISA KEV + Filtered NVD + FIRST EPSS)
- Collects advisories published from 2026-12-01 onward.
- Filters out obscure NVD noise (random WordPress plugins, unknown consumer IoT) unless actively exploited.
- Prioritizes enterprise tech stacks (Java/Spring/Tomcat, .NET/IIS/Windows, Linux/Containers, DB, Network/VPN/VMware, Major Web/Apps) and high EPSS exploit probability.
- Preserves Korean advisories (KISA) verbatim and translates foreign advisories into Korean.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests
from bs4 import BeautifulSoup

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT_DIR / "data" / "advisories.json"

START_DATE_STR = "2026-12-01"
START_DATE = dt.date(2026, 12, 1)
KST = dt.timezone(dt.timedelta(hours=9))
SCHEMA_VERSION = 5

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

KISA_RSS_URL = "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
GTX_TRANSLATE_URL = "https://translate.googleapis.com/translate_a/single"
CLIENTS5_TRANSLATE_URL = "https://clients5.google.com/translate_a/t"
GEMINI_MODELS_URL = "https://generativelanguage.googleapis.com/v1beta/models"

CWE_KO_LABELS = {
    "CWE-79": "크로스사이트 스크립팅(XSS)",
    "CWE-89": "SQL 인젝션",
    "CWE-78": "OS 명령어 인젝션",
    "CWE-77": "명령어 인젝션",
    "CWE-94": "코드 인젝션",
    "CWE-22": "경로 탐색(Path Traversal)",
    "CWE-287": "부적절한 인증",
    "CWE-306": "중요 기능 인증 누락",
    "CWE-269": "부적절한 권한 관리",
    "CWE-732": "중요 리소스 권한 설정 오류",
    "CWE-502": "신뢰할 수 없는 데이터 역직렬화",
    "CWE-434": "위험한 파일 업로드",
    "CWE-918": "서버 측 요청 위조(SSRF)",
    "CWE-787": "메모리 경계 밖 쓰기(OOB Write)",
    "CWE-125": "메모리 경계 밖 읽기(OOB Read)",
    "CWE-416": "해제 후 메모리 사용(Use-After-Free)",
    "CWE-119": "메모리 버퍼 오류",
    "CWE-20": "부적절한 입력값 검증",
    "CWE-200": "민감 정보 노출",
    "CWE-352": "크로스사이트 요청 위조(CSRF)",
    "CWE-862": "인가 검증 누락",
    "CWE-863": "부적절한 인가 검증",
}

# Enterprise Stack Watchlist Rules
STACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "java": re.compile(
        r"(?:\bjava\b|\bjdk\b|\bopenjdk\b|\bjre\b|\bspring\b|spring4shell|log4j|log4shell|"
        r"\btomcat\b|\bjetty\b|\bweblogic\b|\bwebsphere\b|\bjboss\b|\bwildfly\b|\bstruts\b|"
        r"\bjenkins\b|\bmaven\b|\bgradle\b|\bkafka\b|\belasticsearch\b|\bopensearch\b|"
        r"\bnetty\b|\bjackson\b|\bactivemq\b|\bhibernate\b)",
        re.IGNORECASE,
    ),
    "dotnet_win": re.compile(
        r"(?:\.net\b|\bdotnet\b|asp\.net|\biis\b|\bwindows\b|\bmicrosoft\b|exchange\s+server|"
        r"\bsharepoint\b|active\s+directory|\bpowershell\b|\bhyper-v\b|\bazure\b|"
        r"\boffice\b|visual\s+studio|윈도우)",
        re.IGNORECASE,
    ),
    "linux_infra": re.compile(
        r"(?:\blinux\b|red\s*hat|\brhel\b|\bubuntu\b|\bdebian\b|\bsuse\b|\bcentos\b|"
        r"rocky\s+linux|almalinux|linux\s+kernel|\bopenssh\b|\bopenssl\b|\bglibc\b|"
        r"\bsudo\b|\bsystemd\b|\bdocker\b|\bkubernetes\b|\bk8s\b|\bcontainerd\b|"
        r"\bpodman\b|\bharbor\b|\bansible\b|\bterraform\b|리눅스)",
        re.IGNORECASE,
    ),
    "db": re.compile(
        r"(?:oracle\s+(?:database|db|autonomous|rdbms|timesten|net\s+services)|oracle\s*제품|"
        r"\bmysql\b|\bmariadb\b|\bpostgresql\b|\bpostgres\b|\bmssql\b|"
        r"sql\s+server|\bredis\b|\bmongodb\b|\btibero\b|\bcubrid\b|\bdb2\b|\bcassandra\b|"
        r"\bclickhouse\b|database\s+server)",
        re.IGNORECASE,
    ),
    "network_sec": re.compile(
        r"(?:\bfortinet\b|\bfortios\b|\bfortigate\b|\bfortimanager\b|palo\s+alto|\bpan-os\b|"
        r"\bivanti\b|pulse\s+secure|\bcisco\b|\bjuniper\b|\bjunos\b|\bsonicwall\b|"
        r"\bcitrix\b|\bnetscaler\b|\bf5\b|\bbig-ip\b|\bvmware\b|\bvcenter\b|\besxi\b|"
        r"\bzyxel\b|check\s+point|\bsophos\b|\bmikrotik\b|\baruba\b|ssl-vpn|\bvpn\b|"
        r"\bfirewall\b|\bsynology\b|\bqnap\b)",
        re.IGNORECASE,
    ),
    "web_app": re.compile(
        r"(?:apache\s+http|\bhttpd\b|\bnginx\b|node\.js|\bnodejs\b|next\.js|\bnextjs\b|"
        r"\bchrome\b|\bchromium\b|\bfirefox\b|\bsafari\b|\bwebkit\b|\bv8\b|\bgitlab\b|"
        r"github\s+enterprise|\batlassian\b|\bconfluence\b|\bjira\b|\bbitbucket\b|"
        r"\bonlyoffice\b|\bzimbra\b|\bkeycloak\b|\bpingidm\b|ping\s+identity|\bibm\b|"
        r"\bsap\b|\bsalesforce\b|\badobe\b)",
        re.IGNORECASE,
    ),
}

WP_PLUGIN_NOISE_RE = re.compile(
    r"(?:plugin\s+for\s+wordpress|theme\s+for\s+wordpress|wordpress\s+plugin|wordpress\s+theme|"
    r"워드프레스용.*플러그인|워드프레스\s+플러그인)",
    re.IGNORECASE,
)

CONSUMER_IOT_NOISE_RE = re.compile(
    r"\b(?:tenda|totolink|d-link\s+dir-|tp-link\s+tl-wr|netis|mercury\s+router|phicomm)\b",
    re.IGNORECASE,
)


def contains_korean(text: str) -> bool:
    return bool(re.search(r"[가-힣]", text or ""))


def is_force_retranslate() -> bool:
    return os.environ.get("FORCE_RETRANSLATE", "").strip().lower() in ("1", "true", "yes")


def clean_spaces(text: str) -> str:
    return re.sub(r"[ \t]+", " ", (text or "")).strip()


def combine_vendor_product(vendor: str, product: str) -> str:
    v = clean_spaces(vendor)
    p = clean_spaces(product)
    if not v:
        return p
    if not p:
        return v
    if p.lower().startswith(v.lower()):
        return p
    return f"{v} {p}"


def clip_english_sentences(text: str, max_chars: int = 680) -> str:
    txt = clean_spaces(text)
    if len(txt) <= max_chars:
        return txt
    cut = txt[:max_chars]
    last_dot = cut.rfind(". ")
    if last_dot >= 220:
        return cut[: last_dot + 1]
    return cut.rstrip() + "..."


def first_sentence_safe(text: str, max_chars: int = 110) -> str:
    """Split on real sentence boundaries without breaking version numbers like 0.22.0."""
    txt = clean_spaces(text)
    if not txt:
        return ""
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z가-힣])", txt, maxsplit=1)
    first = parts[0].strip()
    if len(first) <= max_chars:
        return first
    return first[:max_chars].rsplit(" ", 1)[0].rstrip(".,;:")


def infer_vuln_type_ko(en_text: str) -> str:
    low = (en_text or "").lower()
    patterns = [
        (r"remote code execution|\brce\b|arbitrary code execution|execute arbitrary code", "원격 코드 실행(RCE)"),
        (r"authentication bypass|bypass authentication|missing authentication", "인증 우회"),
        (r"authorization bypass|bypass authorization|missing authorization", "인가 검증 우회"),
        (r"privilege escalation|escalate privileges|elevation of privilege", "권한 상승"),
        (r"command injection|execute arbitrary commands|os command", "명령어 인젝션"),
        (r"sql injection", "SQL 인젝션"),
        (r"server-side request forgery|\bssrf\b", "서버 측 요청 위조(SSRF)"),
        (r"path traversal|path injection|directory traversal", "경로 탐색"),
        (r"arbitrary file upload|unrestricted upload", "임의 파일 업로드"),
        (r"arbitrary file read|arbitrary file write|arbitrary file", "임의 파일 접근"),
        (r"cross-site scripting|\bxss\b", "크로스사이트 스크립팅(XSS)"),
        (r"deserialization", "역직렬화"),
        (r"buffer overflow|stack-based|heap-based|out-of-bounds", "메모리 버퍼 오류"),
        (r"use-after-free|memory corruption|type confusion", "메모리 손상"),
        (r"denial of service|\bdos\b", "서비스 거부(DoS)"),
        (r"information disclosure|sensitive information|leak", "민감 정보 노출"),
    ]
    for pat, label in patterns:
        if re.search(pat, low):
            return label
    return ""


def is_broken_title(title: str) -> bool:
    t = clean_spaces(title)
    if not t:
        return True
    if re.match(r"^\d+\s*(?:에서|이전|부터|의\b)", t):
        return True
    if len(t) < 12 and not any(k in t for k in ("취약점", "권고", "업데이트", "점검")):
        return True
    return False


def polish_korean_text(text: str) -> str:
    t = clean_spaces(text)
    if not t:
        return t
    # Fix reversed machine-translated version ranges like "0.22.0 이전 0.23.1의"
    t = re.sub(r"(\d+(?:\.\d+)+)\s*이전\s*(\d+(?:\.\d+)+)의", r"\1 이상 \2 미만 버전의", t)
    t = re.sub(r"(\d+(?:\.\d+)+)\s*이전의\s*", r"\1 미만 버전의 ", t)
    t = t.replace("공개적으로 공개되었으며", "공개적으로 유출되었으며")
    t = t.replace("공개적으로 공개되어", "공개적으로 유출되어")
    t = re.sub(r"os 명령이 (?:삽입|주입)됩니다", "OS 명령어 인젝션이 발생할 수 있습니다", t, flags=re.IGNORECASE)
    t = t.replace("취약성이", "취약점이").replace("취약성은", "취약점은").replace("취약성을", "취약점을")
    t = t.replace("영향을 받은 ", "영향받는 ")
    return clean_spaces(t)


def severity_from_cvss(score: float | None, fallback: str = "High") -> str:
    if score is None:
        return fallback
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    return "Medium"


def classify_stacks(text_blob: str, is_wp_plugin: bool = False) -> list[str]:
    if is_wp_plugin:
        return []
    matched: list[str] = []
    for stack_key, pattern in STACK_PATTERNS.items():
        if pattern.search(text_blob):
            matched.append(stack_key)
    # Special case: KISA notice "IIS NET" -> dotnet_win
    if re.search(r"\bIIS\s+NET\b", text_blob, re.IGNORECASE) and "dotnet_win" not in matched:
        matched.append("dotnet_win")
    return matched


def detect_pre_auth_remote(vector_str: str, text_blob: str) -> bool:
    vec = (vector_str or "").upper()
    if "AV:N" in vec and "PR:N" in vec and "UI:N" in vec:
        return True
    if re.search(
        r"(?:unauthenticated\s+(?:remote\s+)?attacker|without\s+authentication.*remote|"
        r"인증되지\s+않은\s+원격|무인증\s+원격)",
        text_blob,
        re.IGNORECASE,
    ):
        return True
    return False


def load_existing() -> tuple[dict[str, dict[str, Any]], int]:
    if not DATA_PATH.exists():
        return {}, 0
    try:
        raw = json.loads(DATA_PATH.read_text(encoding="utf-8"))
        version = int(raw.get("schema_version") or 1)
        items = raw.get("advisories", [])
        if not isinstance(items, list):
            return {}, version
        return {str(item["id"]): item for item in items if isinstance(item, dict) and item.get("id")}, version
    except Exception as exc:
        print(f"[WARN] Failed to parse existing advisories.json: {exc}", file=sys.stderr)
        return {}, 0


# ---------------------------------------------------------------------------
# 1. KISA 보호나라 (한글 원문 그대로 보존)
# ---------------------------------------------------------------------------
def parse_kisa_detail(session: requests.Session, url: str, title: str) -> dict[str, Any]:
    summary_lines: list[str] = []
    action_lines: list[str] = []
    affected_parts: list[str] = []
    versions: list[dict[str, str]] = []
    cves: list[str] = []

    try:
        resp = session.get(url, timeout=20)
        resp.raise_for_status()
        html = resp.text
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", html)))

        soup = BeautifulSoup(html, "html.parser")
        prose = soup.select_one("div.s-prose") or soup.select_one(".bbs_view") or soup.body

        if prose:
            current_section = ""
            for elem in prose.find_all(["p", "table"], recursive=True):
                if elem.name == "p":
                    raw_text = elem.get_text("\n", strip=True)
                    if not raw_text:
                        continue
                    lines = [clean_spaces(ln) for ln in raw_text.splitlines() if clean_spaces(ln)]
                    for ln in lines:
                        if ln.startswith("□"):
                            current_section = ln
                            continue
                        if any(k in current_section for k in ("문의사항", "작성", "참고사이트")):
                            continue
                        cleaned = re.sub(r"^[oOㅇ\-•]\s*", "", ln)
                        cleaned = re.sub(r"\s*\[\d+(?:,\s*\d+)*\]\s*", " ", cleaned).strip()
                        if not cleaned:
                            continue
                        if "개요" in current_section or "설명" in current_section:
                            if cleaned not in summary_lines:
                                summary_lines.append(cleaned)
                        elif "해결" in current_section or "조치" in current_section or ln.startswith("※"):
                            if cleaned not in action_lines:
                                action_lines.append(cleaned)

                elif elem.name == "table":
                    rows = elem.find_all("tr")
                    for tr in rows:
                        cols = [clean_spaces(td.get_text(" ", strip=True)) for td in tr.find_all("td")]
                        if not cols:
                            continue
                        non_cve_cols = [c for c in cols if not re.fullmatch(r"CVE-\d{4}-\d+", c)]
                        if len(non_cve_cols) >= 3:
                            prod, vuln_ver, fix_ver = non_cve_cols[0], non_cve_cols[1], non_cve_cols[2]
                            aff_entry = f"{prod} ({vuln_ver})"
                            if aff_entry not in affected_parts:
                                affected_parts.append(aff_entry)
                            fix_entry = f"• {prod}: {fix_ver} 버전으로 업데이트"
                            if fix_entry not in action_lines:
                                action_lines.append(fix_entry)
                            row = {"product": prod, "affected": vuln_ver, "fixed": fix_ver}
                            if row not in versions:
                                versions.append(row)
                        elif len(non_cve_cols) == 2:
                            prod, ver_info = non_cve_cols[0], non_cve_cols[1]
                            aff_entry = f"{prod} ({ver_info})"
                            if aff_entry not in affected_parts:
                                affected_parts.append(aff_entry)
                            row = {"product": prod, "affected": ver_info, "fixed": ""}
                            if row not in versions:
                                versions.append(row)
    except Exception as exc:
        print(f"[WARN] KISA detail fetch failed ({url}): {exc}", file=sys.stderr)

    summary = ". ".join(summary_lines[:3]).strip()
    if not summary:
        summary = f"{title} 관련 KISA 보호나라 공식 보안 권고가 발표되었습니다. 본문 및 원문 링크를 통해 영향 여부를 점검하세요."

    if affected_parts:
        affected = " / ".join(affected_parts[:3])
        if len(affected_parts) > 3:
            affected += f" 외 {len(affected_parts) - 3}건"
    else:
        affected = ""

    if action_lines:
        action = "\n".join(action_lines[:5])
    else:
        action = "영향을 받는 버전을 사용 중인 경우 KISA 보호나라 공지 원문의 해결 방안에 따라 최신 보안 업데이트를 적용하세요."

    return {
        "summary": summary,
        "affected": affected,
        "action": action,
        "versions": versions[:8],
        "cves": cves,
    }


KISA_NON_VULN_RE = re.compile(
    r"(?:피싱|스미싱|사칭|침해사고\s*급증|주의\s*권고|연휴|명절|예방\s*수칙|보안\s*수칙|캠페인)",
    re.IGNORECASE,
)
KISA_VULN_TITLE_RE = re.compile(r"(?:보안\s*업데이트|취약점|패치|제로데이|CVE-\d{4}-\d+)", re.IGNORECASE)


def is_kisa_vulnerability_notice(title: str, cves: list[str]) -> bool:
    """Option A hybrid filter: keep KISA notices with CVE IDs or explicit vulnerability/patch titles, excluding general advisory/phishing campaigns."""
    if cves:
        return True
    if KISA_NON_VULN_RE.search(title or ""):
        return False
    return bool(KISA_VULN_TITLE_RE.search(title or ""))


def collect_kisa(existing: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/xml, text/xml, text/html;q=0.9, */*;q=0.8",
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
    })

    try:
        resp = session.get(KISA_RSS_URL, timeout=25)
        resp.raise_for_status()
        root = ET.fromstring(resp.text.strip())
    except Exception as exc:
        print(f"[WARN] Failed to fetch KISA RSS feed: {exc}", file=sys.stderr)
        preserved = [dict(v) for v in existing.values() if v.get("source") == "KISA 보호나라"]
        return preserved, False

    results: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for item in root.findall("./channel/item"):
        title = clean_spaces(item.findtext("title") or "")
        link = clean_spaces(item.findtext("link") or "")
        pub_date = clean_spaces(item.findtext("pubDate") or "")[:10]
        guid = clean_spaces(item.findtext("guid") or link)

        if not title or not pub_date or pub_date < START_DATE_STR:
            continue

        parsed = urlparse(link or guid)
        qs = parse_qs(parsed.query)
        ntt_id = (qs.get("nttId") or [""])[0]
        item_id = f"KISA-{ntt_id}" if ntt_id else f"KISA-{abs(hash(title + pub_date)) % 1000000}"

        if item_id in seen_ids:
            continue
        seen_ids.add(item_id)

        if item_id in existing and "versions" in existing[item_id]:
            old_item = dict(existing[item_id])
            old_cves = [
                t for t in (old_item.get("tags") or []) if re.fullmatch(r"CVE-\d{4}-\d+", str(t))
            ] + re.findall(r"CVE-\d{4}-\d+", f"{old_item.get('title', '')} {old_item.get('summary', '')}")
            if is_kisa_vulnerability_notice(str(old_item.get("title") or ""), old_cves):
                results.append(old_item)
            else:
                print(f"[INFO] Filtered non-vulnerability KISA notice (cached): {item_id} - {old_item.get('title')}")
            continue

        canonical_url = (
            f"https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId={ntt_id}"
            if ntt_id
            else link
        )
        detail = parse_kisa_detail(session, canonical_url, title)

        if not is_kisa_vulnerability_notice(title, detail["cves"]):
            print(f"[INFO] Filtered non-vulnerability KISA notice: {item_id} - {title}")
            continue

        tags: list[str] = []
        first_word = re.split(r"[\s/·,]+", title)[0]
        if first_word and first_word not in ("보안", "취약점", "제품"):
            tags.append(first_word)
        for cve_id in detail["cves"][:2]:
            tags.append(cve_id)
        if "업데이트" in title:
            tags.append("보안업데이트")
        elif "점검" in title:
            tags.append("보안점검")

        combined_text = f"{title} {detail['summary']}"
        is_urgent = any(k in combined_text for k in ("긴급", "악용", "제로데이", "원격 코드", "원격코드", "RCE"))
        severity = "Critical" if is_urgent else "High"

        results.append({
            "id": item_id,
            "source": "KISA 보호나라",
            "severity": severity,
            "cvss": None,
            "kev": False,
            "date": pub_date,
            "title": title,
            "affected": detail["affected"],
            "summary": detail["summary"],
            "tags": tags[:4],
            "action": detail["action"],
            "url": canonical_url,
            "versions": detail["versions"],
            "_related_cves": detail["cves"],
        })
        time.sleep(0.25)

    for old_id, old_item in existing.items():
        if (
            old_item.get("source") == "KISA 보호나라"
            and old_id not in seen_ids
            and str(old_item.get("date", ""))[:10] >= START_DATE_STR
        ):
            old_cves = [
                t for t in (old_item.get("tags") or []) if re.fullmatch(r"CVE-\d{4}-\d+", str(t))
            ] + re.findall(r"CVE-\d{4}-\d+", f"{old_item.get('title', '')} {old_item.get('summary', '')}")
            if is_kisa_vulnerability_notice(str(old_item.get("title") or ""), old_cves):
                results.append(dict(old_item))

    print(f"[INFO] KISA 보호나라 collected: {len(results)} items")
    return results, True


# ---------------------------------------------------------------------------
# 2. CISA KEV (실제 해킹 악용 확인 취약점 전량 수집)
# ---------------------------------------------------------------------------
def extract_primary_url_from_notes(notes: str, cve_id: str) -> str:
    urls = re.findall(r"https?://[^\s;]+", notes or "")
    for u in urls:
        u_clean = u.rstrip(".,;)")
        if "cisa.gov/news-events/directives" not in u_clean:
            return u_clean
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def collect_cisa_kev(existing: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], set[str]]:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    try:
        resp = session.get(CISA_KEV_URL, timeout=30)
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        print(f"[WARN] Failed to fetch CISA KEV: {exc}", file=sys.stderr)
        preserved = [dict(v) for v in existing.values() if v.get("source") == "CISA KEV"]
        kev_ids = {str(v["id"]) for v in existing.values() if v.get("kev")}
        return preserved, kev_ids

    vulns = payload.get("vulnerabilities", [])
    all_kev_ids = {str(v.get("cveID")) for v in vulns if v.get("cveID")}
    results: list[dict[str, Any]] = []

    for v in vulns:
        cve_id = clean_spaces(v.get("cveID") or "")
        date_added = clean_spaces(v.get("dateAdded") or "")[:10]
        if not cve_id or not date_added or date_added < START_DATE_STR:
            continue

        vendor = clean_spaces(v.get("vendorProject") or "")
        product = clean_spaces(v.get("product") or "")
        target_label = combine_vendor_product(vendor, product)
        vuln_name = clean_spaces(v.get("vulnerabilityName") or f"{target_label} Vulnerability")
        short_desc = clip_english_sentences(v.get("shortDescription") or "")
        req_action = clip_english_sentences(v.get("requiredAction") or "", max_chars=500)
        due_date = clean_spaces(v.get("dueDate") or "")
        ransomware = clean_spaces(v.get("knownRansomwareCampaignUse") or "")

        action_lines = [
            f"1) 제조사({target_label}) 공식 보안 권고에 따라 즉시 보안 패치를 적용하세요.",
            "2) 즉시 패치가 어렵다면 외부 인터넷 접근을 차단하고 제조사가 안내한 임시 완화 조치를 적용하세요.",
        ]
        if due_date:
            action_lines.append(f"• CISA 권장 패치 기한: {due_date}")
        if ransomware.lower() == "known":
            action_lines.append("※ 랜섬웨어 공격 악용 이력이 확인되어 침해 여부 점검도 함께 권장합니다.")
        action_ko = "\n".join(action_lines)

        if (
            not is_force_retranslate()
            and cve_id in existing
            and existing[cve_id].get("source") == "CISA KEV"
            and contains_korean(existing[cve_id].get("summary", ""))
            and contains_korean(existing[cve_id].get("title", ""))
        ):
            cached = dict(existing[cve_id])
            cached["action"] = action_ko
            cached["_raw_en"] = f"{vuln_name} {short_desc}"
            results.append(cached)
            continue

        tags: list[str] = []
        if vendor:
            tags.append(vendor)
        if product and product.lower() != vendor.lower():
            tags.append(product)
        tags.append("악용확인")
        if ransomware.lower() == "known":
            tags.append("랜섬웨어악용")

        results.append({
            "id": cve_id,
            "source": "CISA KEV",
            "severity": "Critical",
            "cvss": existing.get(cve_id, {}).get("cvss"),
            "kev": True,
            "date": date_added,
            "title": vuln_name,
            "affected": target_label,
            "summary": short_desc,
            "tags": tags[:4],
            "action": action_ko,
            "url": extract_primary_url_from_notes(v.get("notes") or "", cve_id),
            "_raw_en": f"{vuln_name} {short_desc}",
            "_needs_translation": True,
            "_translate_action": False,
        })

    print(f"[INFO] CISA KEV collected (>= {START_DATE_STR}): {len(results)} items")
    return results, all_kev_ids


# ---------------------------------------------------------------------------
# 3. FIRST.org EPSS (30일 내 해킹 악용 예측 확률 조회)
# ---------------------------------------------------------------------------
def fetch_epss_scores(cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    unique_cves = sorted({c for c in cve_ids if re.fullmatch(r"CVE-\d{4}-\d+", c)})
    if not unique_cves:
        return {}

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    epss_map: dict[str, tuple[float, float]] = {}

    chunk_size = 80
    for i in range(0, len(unique_cves), chunk_size):
        chunk = unique_cves[i : i + chunk_size]
        try:
            resp = session.get(EPSS_API_URL, params={"cve": ",".join(chunk)}, timeout=20)
            if resp.ok:
                for row in resp.json().get("data") or []:
                    cid = row.get("cve")
                    if cid:
                        epss_val = float(row.get("epss") or 0.0)
                        pct_val = float(row.get("percentile") or 0.0)
                        epss_map[cid] = (epss_val, pct_val)
        except Exception as exc:
            print(f"[WARN] EPSS lookup failed for batch {i}: {exc}", file=sys.stderr)
        time.sleep(0.2)

    print(f"[INFO] Fetched EPSS scores for {len(epss_map)}/{len(unique_cves)} CVEs")
    return epss_map


# ---------------------------------------------------------------------------
# 4. NVD REST API v2.0 (엔터프라이즈 스택 & 고위험 악용 가능 취약점 선별)
# ---------------------------------------------------------------------------
def iter_date_windows(start_d: dt.date, end_d: dt.date, max_days: int = 90):
    cur = start_d
    while cur <= end_d:
        nxt = min(end_d, cur + dt.timedelta(days=max_days - 1))
        yield cur, nxt
        cur = nxt + dt.timedelta(days=1)


def extract_nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            chosen = next((m for m in arr if m.get("type") == "Primary"), arr[0])
            cvss_data = chosen.get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vector = str(cvss_data.get("vectorString") or "")
            sev_raw = str(cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or "").upper()
            if score is not None:
                score_f = float(score)
                if sev_raw == "CRITICAL" or score_f >= 9.0:
                    return score_f, "Critical", vector
                if sev_raw == "HIGH" or score_f >= 7.0:
                    return score_f, "High", vector
                return score_f, "Medium", vector
    return None, "High", ""


def build_version_row(product: str, v_start: str, v_lte: str, v_lt: str) -> dict[str, str] | None:
    v_start = clean_spaces(str(v_start or ""))
    v_lte = clean_spaces(str(v_lte or ""))
    v_lt = clean_spaces(str(v_lt or ""))
    open_start = v_start in ("", "0", "*", "-")
    if v_lt:
        aff = f"{v_lt} 미만" if open_start else f"{v_start} ~ {v_lt} 미만"
        fix = f"{v_lt} 이상"
    elif v_lte:
        aff = f"{v_lte} 이하" if open_start else f"{v_start} ~ {v_lte}"
        fix = f"{v_lte} 이후 패치 버전"
    elif not open_start:
        aff = v_start
        fix = "제조사 패치 버전"
    else:
        return None
    return {"product": product, "affected": aff, "fixed": fix}


def extract_nvd_affected(cve_obj: dict[str, Any]) -> tuple[str, list[str], list[dict[str, str]]]:
    vendors_products: list[str] = []
    tags: list[str] = []
    versions: list[dict[str, str]] = []

    for aff_block in cve_obj.get("affected") or []:
        for ad in aff_block.get("affectedData") or []:
            vendor = clean_spaces(ad.get("vendor") or "")
            product = clean_spaces(ad.get("product") or "")
            if vendor and vendor not in tags:
                tags.append(vendor)
            if product and product not in tags and product.lower() != vendor.lower():
                short_p = product[:36].strip()
                if short_p not in tags:
                    tags.append(short_p)

            ver_parts: list[str] = []
            base_label = combine_vendor_product(vendor, product)
            for ver in (ad.get("versions") or [])[:6]:
                if ver.get("status") and ver.get("status") != "affected":
                    continue
                row = build_version_row(base_label, ver.get("version"), ver.get("lessThanOrEqual"), ver.get("lessThan"))
                if row and row not in versions:
                    versions.append(row)
            for ver in (ad.get("versions") or [])[:2]:
                if ver.get("status") and ver.get("status") != "affected":
                    continue
                v_start = ver.get("version") or ""
                v_lte = ver.get("lessThanOrEqual") or ""
                v_lt = ver.get("lessThan") or ""
                if v_start and v_lte:
                    ver_parts.append(f"{v_start} ~ {v_lte}")
                elif v_start and v_lt:
                    ver_parts.append(f"{v_start} ~ {v_lt} 미만")
                elif v_start and v_start != "*":
                    ver_parts.append(str(v_start))

            label = combine_vendor_product(vendor, product)
            if label:
                if ver_parts:
                    label = f"{label} ({', '.join(ver_parts)})"
                if label not in vendors_products:
                    vendors_products.append(label)

    if not vendors_products:
        for conf in cve_obj.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if not match.get("vulnerable", True):
                        continue
                    crit = str(match.get("criteria") or "")
                    parts = crit.split(":")
                    if len(parts) >= 5:
                        vendor = parts[3].replace("_", " ").title()
                        product = parts[4].replace("_", " ")
                        if vendor and vendor not in tags:
                            tags.append(vendor)
                        if product and product not in tags and product.lower() != vendor.lower():
                            tags.append(product[:36])
                        v_end_inc = match.get("versionEndIncluding")
                        v_end_exc = match.get("versionEndExcluding")
                        label = combine_vendor_product(vendor, product)
                        cpe_ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else ""
                        row = build_version_row(
                            label,
                            match.get("versionStartIncluding") or cpe_ver,
                            v_end_inc or "",
                            v_end_exc or "",
                        )
                        if row and row not in versions:
                            versions.append(row)
                        if v_end_inc:
                            label += f" ({v_end_inc} 이하)"
                        elif v_end_exc:
                            label += f" ({v_end_exc} 미만)"
                        if label and label not in vendors_products:
                            vendors_products.append(label)

    summary_affected = " / ".join(vendors_products[:2])
    if len(vendors_products) > 2:
        summary_affected += f" 외 {len(vendors_products) - 2}종"
    return summary_affected, tags[:2], versions[:8]


def extract_nvd_cwe_ko(cve_obj: dict[str, Any]) -> str:
    for w in cve_obj.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = clean_spaces(d.get("value") or "")
            if val in CWE_KO_LABELS:
                return CWE_KO_LABELS[val]
    return ""


def fetch_nvd_window(
    session: requests.Session,
    start_iso: str,
    end_iso: str,
    severity_param: str,
    delay_sec: float,
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    start_index = 0
    per_page = 500

    while True:
        params = {
            "pubStartDate": start_iso,
            "pubEndDate": end_iso,
            "cvssV3Severity": severity_param,
            "resultsPerPage": per_page,
            "startIndex": start_index,
        }
        try:
            resp = session.get(NVD_API_URL, params=params, timeout=40)
            if resp.status_code in (403, 429):
                print(f"[WARN] NVD rate limit ({resp.status_code}), sleeping 10s...", file=sys.stderr)
                time.sleep(10)
                resp = session.get(NVD_API_URL, params=params, timeout=40)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            print(f"[WARN] NVD query failed ({severity_param}, {start_iso}): {exc}", file=sys.stderr)
            break

        batch = data.get("vulnerabilities") or []
        collected.extend(batch)
        total = int(data.get("totalResults") or 0)
        start_index += len(batch)
        time.sleep(delay_sec)
        if not batch or start_index >= total or start_index >= 1000:
            break

    return collected


def fetch_single_nvd_cve(session: requests.Session, cve_id: str, delay_sec: float) -> dict[str, Any] | None:
    try:
        resp = session.get(NVD_API_URL, params={"cveId": cve_id}, timeout=25)
        time.sleep(delay_sec)
        if not resp.ok:
            return None
        vulns = resp.json().get("vulnerabilities") or []
        return vulns[0].get("cve") if vulns else None
    except Exception:
        return None


def should_keep_nvd_item(
    is_kev: bool,
    is_wp_plugin: bool,
    is_consumer_iot: bool,
    stacks: list[str],
    epss: float,
    epss_pct: float,
) -> bool:
    if is_kev:
        return True
    if is_wp_plugin:
        return epss >= 0.25
    if is_consumer_iot:
        return epss >= 0.30
    if stacks:
        return True
    if epss >= 0.08 or epss_pct >= 0.92:
        return True
    return False


def collect_nvd(
    existing: dict[str, dict[str, Any]],
    existing_schema_version: int,
    all_kev_ids: set[str],
    kev_items: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, tuple[float, str, str]], dict[str, tuple[float, float]]]:
    session = requests.Session()
    headers = {"User-Agent": USER_AGENT}
    nvd_api_key = os.environ.get("NVD_API_KEY", "").strip()
    if nvd_api_key:
        headers["apiKey"] = nvd_api_key
    session.headers.update(headers)
    delay_sec = 0.8 if nvd_api_key else 6.5

    today_utc = dt.datetime.now(dt.timezone.utc).date()
    if (
        not is_force_retranslate()
        and existing_schema_version >= SCHEMA_VERSION
        and any(v.get("source") == "NVD" for v in existing.values())
    ):
        query_start = max(START_DATE, today_utc - dt.timedelta(days=14))
    else:
        query_start = START_DATE

    raw_vulns: list[dict[str, Any]] = []
    for win_start, win_end in iter_date_windows(query_start, today_utc, max_days=90):
        start_iso = f"{win_start.isoformat()}T00:00:00.000"
        end_dt = dt.datetime.combine(win_end, dt.time(23, 59, 59), tzinfo=dt.timezone.utc)
        now_utc = dt.datetime.now(dt.timezone.utc)
        if end_dt > now_utc:
            end_dt = now_utc
        end_iso = end_dt.strftime("%Y-%m-%dT%H:%M:%S.000")

        crit_batch = fetch_nvd_window(session, start_iso, end_iso, "CRITICAL", delay_sec)
        high_batch = fetch_nvd_window(session, start_iso, end_iso, "HIGH", delay_sec)
        raw_vulns.extend(crit_batch)
        raw_vulns.extend(high_batch)

    # Batch-query EPSS scores for all candidate CVEs + CISA KEV CVEs
    candidate_cve_ids = [
        clean_spaces((w.get("cve") or {}).get("id") or "")
        for w in raw_vulns
    ] + [item["id"] for item in kev_items]
    epss_map = fetch_epss_scores([c for c in candidate_cve_ids if c])

    cvss_map: dict[str, tuple[float, str, str]] = {}
    kev_cve_ids = {item["id"] for item in kev_items}

    selected: dict[str, dict[str, Any]] = {}
    seen_nvd_ids: set[str] = set()
    dropped_noise = 0

    for wrapper in raw_vulns:
        cve_obj = wrapper.get("cve") or {}
        cve_id = clean_spaces(cve_obj.get("id") or "")
        if not cve_id or cve_id in seen_nvd_ids:
            continue
        seen_nvd_ids.add(cve_id)

        vuln_status = str(cve_obj.get("vulnStatus") or "")
        if "Rejected" in vuln_status:
            continue

        score, severity, vector_str = extract_nvd_cvss(cve_obj.get("metrics") or {})
        if score is not None:
            cvss_map[cve_id] = (score, severity, vector_str)

        if cve_id in kev_cve_ids:
            continue

        pub_raw = clean_spaces(cve_obj.get("published") or "")
        pub_date = pub_raw[:10]
        if not pub_date or pub_date < START_DATE_STR:
            continue

        en_desc_full = ""
        for d in cve_obj.get("descriptions") or []:
            if d.get("lang") == "en":
                en_desc_full = clean_spaces(d.get("value") or "")
                break
        if not en_desc_full:
            continue

        affected_str, prod_tags, ver_rows = extract_nvd_affected(cve_obj)
        is_kev = (cve_id in all_kev_ids) or bool(cve_obj.get("cisaExploitAdd"))
        epss_val, epss_pct = epss_map.get(cve_id, (0.0, 0.0))

        en_blob = f"{affected_str} {' '.join(prod_tags)} {en_desc_full}"
        is_wp_plugin = bool(WP_PLUGIN_NOISE_RE.search(en_blob))
        is_consumer_iot = bool(CONSUMER_IOT_NOISE_RE.search(en_blob))
        stacks = classify_stacks(en_blob, is_wp_plugin=is_wp_plugin)

        if not should_keep_nvd_item(is_kev, is_wp_plugin, is_consumer_iot, stacks, epss_val, epss_pct):
            dropped_noise += 1
            continue

        pre_auth = detect_pre_auth_remote(vector_str, en_desc_full)

        # Reuse cached Korean translation if already translated & title is healthy
        if (
            not is_force_retranslate()
            and cve_id in existing
            and contains_korean(existing[cve_id].get("summary", ""))
            and contains_korean(existing[cve_id].get("title", ""))
            and not is_broken_title(existing[cve_id].get("title", ""))
        ):
            cached = dict(existing[cve_id])
            if score is not None:
                cached["cvss"] = score
                cached["severity"] = severity
            cached["kev"] = cached.get("kev", False) or is_kev
            cached["stacks"] = stacks
            cached["versions"] = ver_rows
            cached["pre_auth_remote"] = pre_auth
            cached["summary"] = polish_korean_text(cached.get("summary", ""))
            cached["_vector"] = vector_str
            cached["_raw_en"] = en_blob
            selected[cve_id] = cached
            continue

        en_desc = clip_english_sentences(en_desc_full)
        cwe_ko = extract_nvd_cwe_ko(cve_obj) or infer_vuln_type_ko(en_desc_full)

        base_target = combine_vendor_product(
            prod_tags[0] if len(prod_tags) >= 1 else "",
            prod_tags[1] if len(prod_tags) >= 2 else "",
        )
        if base_target and cwe_ko:
            raw_title = f"{base_target} {cwe_ko} 취약점"
            title_needs_tr = False
        elif base_target:
            raw_title = f"{base_target} 보안 취약점"
            title_needs_tr = False
        else:
            raw_title = first_sentence_safe(en_desc, max_chars=110)
            title_needs_tr = True

        # Reuse cached Korean summary if only the title was broken (skip when force_retranslate)
        cached_summary = ""
        if not is_force_retranslate() and cve_id in existing and contains_korean(existing[cve_id].get("summary", "")):
            cached_summary = polish_korean_text(existing[cve_id]["summary"])

        refs = cve_obj.get("references") or []
        ref_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        for r in refs:
            r_tags = r.get("tags") or []
            if "Vendor Advisory" in r_tags or "Patch" in r_tags:
                ref_url = r.get("url") or ref_url
                break

        tags = list(prod_tags)
        if cwe_ko:
            short_cwe = cwe_ko.split("(")[0].strip()
            if short_cwe not in tags:
                tags.append(short_cwe)
        if is_kev and "악용확인" not in tags:
            tags.append("악용확인")

        if affected_str:
            action_ko = f"영향받는 대상({affected_str})을 사용 중인 경우 제조사 보안 권고 및 패치 내역을 확인하여 최신 버전으로 업데이트하세요."
        else:
            action_ko = "공식 NVD 및 제조사 보안 권고 원문을 확인하여 최신 보안 패치를 적용하거나 완화 조치를 수행하세요."

        selected[cve_id] = {
            "id": cve_id,
            "source": "NVD",
            "severity": severity,
            "cvss": score,
            "kev": is_kev,
            "date": pub_date,
            "title": raw_title,
            "affected": affected_str,
            "summary": cached_summary or en_desc,
            "tags": tags[:4],
            "action": action_ko,
            "url": ref_url,
            "stacks": stacks,
            "versions": ver_rows,
            "pre_auth_remote": pre_auth,
            "_vector": vector_str,
            "_raw_en": en_blob,
            "_needs_translation": title_needs_tr or (not bool(cached_summary)),
            "_translate_title": title_needs_tr,
            "_translate_action": False,
        }

    # Preserve older schema-v2+ NVD items outside the 14-day incremental window
    if existing_schema_version >= SCHEMA_VERSION:
        for old_id, old_item in existing.items():
            if (
                old_item.get("source") == "NVD"
                and old_id not in selected
                and old_id not in seen_nvd_ids
                and old_id not in kev_cve_ids
                and str(old_item.get("date", ""))[:10] >= START_DATE_STR
            ):
                selected[old_id] = dict(old_item)

    missing_kev_scores = [
        item["id"] for item in kev_items
        if item["id"] not in cvss_map and item.get("cvss") is None
    ]
    for cve_id in missing_kev_scores[:25]:
        cve_obj = fetch_single_nvd_cve(session, cve_id, delay_sec)
        if cve_obj:
            sc, sev, vec = extract_nvd_cvss(cve_obj.get("metrics") or {})
            if sc is not None:
                cvss_map[cve_id] = (sc, sev, vec)

    print(
        f"[INFO] NVD enterprise-filtered: kept {len(selected)} high-value items, "
        f"filtered out {dropped_noise} low-relevance/plugin noise items."
    )
    return list(selected.values()), cvss_map, epss_map


# ---------------------------------------------------------------------------
# 5. 외국어 -> 한국어 배치 번역기
# ---------------------------------------------------------------------------
def gtx_translate_chunk(session: requests.Session, text: str) -> str:
    txt = text.strip()
    if not txt:
        return txt

    for attempt in range(3):
        try:
            resp = session.post(
                GTX_TRANSLATE_URL,
                params={"client": "gtx", "sl": "en", "tl": "ko", "dt": "t"},
                data={"q": txt},
                timeout=20,
            )
            if resp.ok:
                payload = resp.json()
                if isinstance(payload, list) and payload and isinstance(payload[0], list):
                    translated = "".join(seg[0] for seg in payload[0] if isinstance(seg, list) and seg and seg[0])
                    if translated.strip():
                        return translated.strip()
        except Exception as exc:
            if attempt == 2:
                print(f"[WARN] GTX endpoint failed, trying clients5 fallback: {exc}", file=sys.stderr)
        time.sleep(0.5 * (attempt + 1))

    try:
        resp2 = session.post(
            CLIENTS5_TRANSLATE_URL,
            params={"client": "dict-chrome-ex", "sl": "en", "tl": "ko"},
            data={"q": txt},
            timeout=20,
        )
        if resp2.ok:
            data2 = resp2.json()
            if isinstance(data2, list) and data2:
                return str(data2[0]).strip()
            if isinstance(data2, dict) and data2.get("sentences"):
                return "".join(s.get("trans", "") for s in data2["sentences"]).strip()
    except Exception as exc:
        print(f"[WARN] Secondary translation fallback failed: {exc}", file=sys.stderr)

    return txt


def resolve_gemini_models(session: requests.Session, api_key: str) -> list[str]:
    """Return prioritized list of live free-tier Gemini Flash models."""
    try:
        resp = session.get(
            GEMINI_MODELS_URL,
            headers={"x-goog-api-key": api_key},
            timeout=20,
        )
        if not resp.ok:
            print(f"[WARN] Gemini model list returned HTTP {resp.status_code}", file=sys.stderr)
            return []
        models = resp.json().get("models") or []
        valid: list[str] = []
        for m in models:
            name = str(m.get("name") or "")
            methods = m.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            short = name.removeprefix("models/")
            low = short.lower()
            if "flash" not in low:
                continue
            if any(bad in low for bad in ("omni", "tts", "image", "audio", "live", "thinking", "exp", "robotics", "computer-use")):
                continue
            valid.append(short)

        if not valid:
            return []

        def rank(m_name: str) -> tuple[int, int, int, str]:
            low = m_name.lower()
            is_alias = 2 if low == "gemini-flash-latest" else (1 if low == "gemini-flash-lite-latest" else 0)
            is_non_preview = 0 if "preview" in low else 1
            is_non_lite = 0 if "lite" in low else 1
            return (is_alias, is_non_preview, is_non_lite, m_name)

        valid.sort(key=rank, reverse=True)
        top_candidates = valid[:4]
        print(f"[INFO] Resolved live Gemini Flash candidates: {', '.join(top_candidates)}")
        return top_candidates
    except Exception as exc:
        print(f"[WARN] Failed to resolve Gemini models ({type(exc).__name__})", file=sys.stderr)
        return []


def gemini_translate_batch(
    session: requests.Session, api_key: str, model_name: str, texts: list[str]
) -> list[str] | None:
    """Translate a batch of English vulnerability texts into natural Korean via Gemini API (header auth, never logs key)."""
    if not api_key or not model_name or not texts:
        return None

    url = f"{GEMINI_MODELS_URL}/{model_name}:generateContent"
    prompt = (
        "당신은 한국 기업 보안 담당자를 위한 보안 취약점 브리핑 번역가입니다.\n"
        "아래 JSON 배열의 각 영문 보안 취약점 설명/제목을 자연스럽고 정확한 한국어로 번역하세요.\n"
        "규칙:\n"
        "1. 제품명, 버전 번호, CVE ID, 핵심 영문 보안 약어(RCE, SSRF, XSS, SQLi 등)는 원문을 유지하세요.\n"
        "2. 어색한 직역을 피하고 실무자가 바로 이해할 수 있는 간결한 한국어 문장으로 작성하세요.\n"
        "3. 입력 배열과 정확히 같은 개수·순서의 JSON 문자열 배열로만 응답하세요.\n\n"
        f"입력 JSON:\n{json.dumps(texts, ensure_ascii=False)}"
    )

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }

    for attempt in range(2):
        try:
            resp = session.post(
                url,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                },
                json=payload,
                timeout=60,
            )
            if resp.status_code == 429:
                if attempt == 0:
                    print("[WARN] Gemini API 429 (RPM/quota), waiting 15s and retrying once...", file=sys.stderr)
                    time.sleep(15)
                    continue
                print("[WARN] Gemini API quota/rate limit (429), falling back to Google Translate.", file=sys.stderr)
                return None
            if resp.ok:
                data = resp.json()
                candidates = data.get("candidates") or []
                if candidates:
                    raw_text = ((candidates[0].get("content") or {}).get("parts") or [{}])[0].get("text") or ""
                    parsed = json.loads(raw_text)
                    if isinstance(parsed, list) and len(parsed) == len(texts) and all(isinstance(x, str) for x in parsed):
                        return [polish_korean_text(x) for x in parsed]
            else:
                print(f"[WARN] Gemini API ({model_name}) returned HTTP {resp.status_code}, falling back.", file=sys.stderr)
        except Exception as exc:
            if attempt == 1:
                print(f"[WARN] Gemini API call failed ({type(exc).__name__}), falling back to Google Translate.", file=sys.stderr)
        time.sleep(1.5)

    return None


def translate_foreign_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tasks: list[tuple[dict[str, Any], str, str]] = []
    for item in items:
        if item.get("source") == "KISA 보호나라":
            item["translator"] = "kisa_original"
            continue
        if not item.get("_needs_translation") and contains_korean(item.get("summary", "")) and contains_korean(item.get("title", "")):
            item.setdefault("translator", "google")
            continue

        if item.get("title") and not contains_korean(item["title"]):
            tasks.append((item, "title", clean_spaces(item["title"])))
        if item.get("summary") and not contains_korean(item["summary"]):
            tasks.append((item, "summary", clean_spaces(item["summary"])))
        if item.get("_translate_action", True) and item.get("action") and not contains_korean(item["action"]):
            tasks.append((item, "action", clean_spaces(item["action"])))

    if not tasks:
        print("[INFO] No new foreign text fields require translation.")
        return items

    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    remaining_tasks: list[tuple[dict[str, Any], str, str]] = []
    gemini_ok = 0

    gemini_models = resolve_gemini_models(session, gemini_key) if gemini_key else []
    if gemini_key and gemini_models:
        model_idx = 0
        print(f"[INFO] Translating {len(tasks)} foreign text fields via Gemini API...")
        batch_size = 10
        for i in range(0, len(tasks), batch_size):
            chunk = tasks[i : i + batch_size]
            ko_list = None
            used_model = ""
            while model_idx < len(gemini_models):
                used_model = gemini_models[model_idx]
                ko_list = gemini_translate_batch(session, gemini_key, used_model, [entry[2] for entry in chunk])
                if ko_list is not None:
                    break
                model_idx += 1
                if model_idx < len(gemini_models):
                    print(f"[INFO] Switching Gemini model to next candidate: {gemini_models[model_idx]}")

            if ko_list is not None:
                for (target_item, field_name, _), ko_val in zip(chunk, ko_list):
                    if ko_val:
                        target_item[field_name] = ko_val
                        target_item["translator"] = f"gemini ({used_model})"
                        gemini_ok += 1
                if i + batch_size < len(tasks):
                    time.sleep(4.5)
            else:
                first_fallback_id = chunk[0][0].get("id")
                print(f"[WARN] Switching to Google Translate fallback starting at: {first_fallback_id}")
                remaining_tasks.extend(tasks[i:])
                break
        print(f"[INFO] Gemini API translated {gemini_ok}/{len(tasks)} fields.")
    else:
        remaining_tasks = tasks

    if not remaining_tasks:
        return items

    print(f"[INFO] Translating {len(remaining_tasks)} remaining foreign text fields via Google Translate fallback...")

    SEPARATOR = "\n[[[===]]]\n"
    batch: list[tuple[dict[str, Any], str, str]] = []
    batch_len = 0
    batches: list[list[tuple[dict[str, Any], str, str]]] = []

    for entry in remaining_tasks:
        t_len = len(entry[2]) + len(SEPARATOR)
        if batch and (batch_len + t_len > 3200 or len(batch) >= 10):
            batches.append(batch)
            batch = []
            batch_len = 0
        batch.append(entry)
        batch_len += t_len
    if batch:
        batches.append(batch)

    translated_ok = 0
    for b in batches:
        combined_text = SEPARATOR.join(entry[2] for entry in b)
        result_text = gtx_translate_chunk(session, combined_text)
        parts = [clean_spaces(p) for p in re.split(r"\[\[\[\s*===\s*\]\]\]", result_text)]

        if len(parts) == len(b):
            for (target_item, field_name, _), ko_val in zip(b, parts):
                if ko_val:
                    target_item[field_name] = polish_korean_text(ko_val)
                    target_item["translator"] = "google"
                    translated_ok += 1
        else:
            for target_item, field_name, orig_val in b:
                ko_val = clean_spaces(gtx_translate_chunk(session, orig_val))
                if ko_val:
                    target_item[field_name] = polish_korean_text(ko_val)
                    target_item["translator"] = "google"
                    translated_ok += 1
                time.sleep(0.2)

        time.sleep(0.3)

    print(f"[INFO] Fallback translated {translated_ok}/{len(remaining_tasks)} fields across {len(batches)} requests.")
    return items


# ---------------------------------------------------------------------------
# 6. 중요도(P1/P2), 기술 스택, 주목 근거 배지 산출
# ---------------------------------------------------------------------------
def finalize_intelligence_metadata(
    kisa_items: list[dict[str, Any]],
    kev_items: list[dict[str, Any]],
    nvd_items: list[dict[str, Any]],
    all_kev_ids: set[str],
    cvss_map: dict[str, tuple[float, str, str]],
    epss_map: dict[str, tuple[float, float]],
) -> list[dict[str, Any]]:
    # Also fetch EPSS for any KISA related CVEs not yet in epss_map
    extra_cves: list[str] = []
    for item in kisa_items:
        rel = item.get("_related_cves") or [
            t for t in (item.get("tags") or []) if re.fullmatch(r"CVE-\d{4}-\d+", str(t))
        ]
        for cid in rel:
            if cid not in epss_map:
                extra_cves.append(cid)
    if extra_cves:
        epss_map.update(fetch_epss_scores(extra_cves))

    all_items = kisa_items + kev_items + nvd_items

    for item in all_items:
        item_id = str(item.get("id") or "")
        src = str(item.get("source") or "")
        vec = str(item.get("_vector") or "")

        # Cross-reference CVSS & EPSS
        epss_val = float(item.get("epss") or 0.0) / 100.0 if item.get("epss") else 0.0
        epss_pct = float(item.get("epss_percentile") or 0.0) / 100.0 if item.get("epss_percentile") else 0.0

        if item_id in cvss_map:
            sc, sev, v_str = cvss_map[item_id]
            item["cvss"] = sc
            item["severity"] = sev
            vec = v_str or vec

        if item_id in epss_map:
            epss_val, epss_pct = epss_map[item_id]

        if src == "KISA 보호나라":
            rel_cves = item.get("_related_cves") or [
                t for t in (item.get("tags") or []) if re.fullmatch(r"CVE-\d{4}-\d+", str(t))
            ]
            best_score: float | None = item.get("cvss")
            for cid in rel_cves:
                if cid in all_kev_ids:
                    item["kev"] = True
                if cid in cvss_map:
                    sc, _, v_str = cvss_map[cid]
                    if best_score is None or sc > best_score:
                        best_score = sc
                        vec = v_str or vec
                if cid in epss_map:
                    ev, ep = epss_map[cid]
                    if ev > epss_val:
                        epss_val, epss_pct = ev, ep
            if best_score is not None:
                item["cvss"] = best_score
                item["severity"] = severity_from_cvss(best_score, item.get("severity", "High"))
            elif item.get("kev"):
                item["severity"] = "Critical"

        if src != "KISA 보호나라" and contains_korean(item.get("summary", "")):
            item["summary"] = polish_korean_text(item["summary"])
        item["versions"] = item.get("versions") or []

        # Tech stack classification
        blob = " ".join([
            str(item.get("title") or ""),
            str(item.get("affected") or ""),
            str(item.get("summary") or ""),
            " ".join(str(t) for t in (item.get("tags") or [])),
            str(item.get("_raw_en") or ""),
        ])
        # Note: always recompute stacks using latest rules (do not trust stale cached stacks)
        stacks = classify_stacks(blob, is_wp_plugin=bool(WP_PLUGIN_NOISE_RE.search(blob)))
        item["stacks"] = stacks

        pre_auth = bool(item.get("pre_auth_remote")) or detect_pre_auth_remote(vec, blob)
        item["pre_auth_remote"] = pre_auth

        if epss_val > 0:
            item["epss"] = round(epss_val * 100, 1)
            item["epss_percentile"] = round(epss_pct * 100, 1)
        else:
            item["epss"] = None
            item["epss_percentile"] = None

        # Build concise Korean "Why you should care" reasons
        reasons: list[str] = []
        if item.get("kev"):
            reasons.append("⚡ 실제 해킹 악용(KEV)")
        if src == "KISA 보호나라":
            reasons.append("🇰🇷 KISA 보안권고")
        if epss_pct >= 0.90:
            top_pct = max(1, round((1.0 - epss_pct) * 100))
            reasons.append(f"🔥 악용위험 상위 {top_pct}%")
        if pre_auth:
            reasons.append("🌐 로그인 없이 원격 공격 가능")
        if stacks and len(reasons) < 3:
            reasons.append("🏢 기업 핵심 스택")
        item["reasons"] = reasons[:3]

        # Priority tier: P1 (최우선 필독/대응) vs P2 (주요 기술스택 점검)
        is_p1 = (
            bool(item.get("kev"))
            or src == "KISA 보호나라"
            or epss_val >= 0.10
            or epss_pct >= 0.95
            or (bool(stacks) and item.get("severity") == "Critical" and pre_auth)
        )
        item["priority"] = "P1" if is_p1 else "P2"

    return all_items


def strip_internal_fields(item: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in item.items() if not k.startswith("_")}


def sort_key(item: dict[str, Any]) -> tuple[str, int, int, int, float, float]:
    date_part = str(item.get("date") or "")[:10]
    p1_rank = 1 if item.get("priority") == "P1" else 0
    kev_rank = 1 if item.get("kev") else 0
    sev_rank = {"Critical": 3, "High": 2, "Medium": 1}.get(str(item.get("severity")), 0)
    epss_val = float(item["epss"]) if item.get("epss") is not None else 0.0
    cvss_val = float(item["cvss"]) if item.get("cvss") is not None else 0.0
    return (date_part, p1_rank, kev_rank, sev_rank, epss_val, cvss_val)


def main() -> int:
    existing, schema_ver = load_existing()
    print(f"[INFO] Loaded {len(existing)} existing advisories (schema_version={schema_ver}).")

    kisa_items, _ = collect_kisa(existing)
    kev_items, all_kev_ids = collect_cisa_kev(existing)
    nvd_items, cvss_map, epss_map = collect_nvd(existing, schema_ver, all_kev_ids, kev_items)

    combined = finalize_intelligence_metadata(
        kisa_items, kev_items, nvd_items, all_kev_ids, cvss_map, epss_map
    )
    translate_foreign_items(combined)

    cleaned = [
        strip_internal_fields(item)
        for item in combined
        if str(item.get("date") or "")[:10] >= START_DATE_STR
    ]
    cleaned.sort(key=sort_key, reverse=True)

    now_kst = dt.datetime.now(KST).strftime("%Y-%m-%d %H:%M KST")
    p1_count = sum(1 for x in cleaned if x.get("priority") == "P1")
    output = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": now_kst,
        "advisories": cleaned,
    }

    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    DATA_PATH.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[INFO] Wrote {len(cleaned)} high-signal advisories (P1: {p1_count}) "
        f"to {DATA_PATH} (updated_at={now_kst})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
