#!/usr/bin/env python3
"""정부 깃(gitlab.aigov.go.kr) 5대 보안 스캐너(Gitleaks/Semgrep/OSV/Trivy/Syft) JSON 결과 정규화 및 HMAC-SHA256 콜백 스크립트."""
import argparse
import hashlib
import hmac
import json
import os
import re
import time
import urllib.request

SECRET_SCRUB_PATTERNS = [
    re.compile(r'AIza[0-9A-Za-z_-]{20,}'),
    re.compile(r'sk-(?:proj-)?[A-Za-z0-9_-]{20,}'),
    re.compile(r'gh[pousr]_[A-Za-z0-9]{20,}'),
    re.compile(r'github_pat_[A-Za-z0-9_]{20,}'),
    re.compile(r'AKIA[0-9A-Z]{16}'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----'),
]


def scrub_text(value: str, literal_secret: str = '') -> str:
    text = str(value or '')
    if literal_secret and len(literal_secret) >= 6:
        text = text.replace(literal_secret, 'REDACTED')
    for pat in SECRET_SCRUB_PATTERNS:
        text = pat.sub('REDACTED', text)
    return text


def korean_fix_hint(tool: str, rule_id: str, message: str = '') -> str:
    r = (rule_id or '').lower()
    m = (message or '').lower()
    if tool == 'gitleaks':
        return '감지된 API 키/시크릿을 코드에서 제거하고 폐기(재발급)한 뒤 환경변수(Secret)로 분리하세요.'
    if 'defused-xml' in r or 'defusedxml' in m or 'xml' in r:
        return 'xml.etree 대신 defusedxml 패키지로 교체하세요 (예: import defusedxml.ElementTree as ET).'
    if 'urllib' in r or 'urllib' in m:
        return '동적 urllib 호출 시 http/https 스킴만 허용하도록 화이트리스트를 검증하세요.'
    if 'ds-0002' in r or 'root' in m:
        return 'Dockerfile 하단 CMD 앞에 USER appuser 같은 비루트 실행 계정을 추가하세요.'
    if tool == 'osv-scanner':
        return '취약점이 보고된 패키지를 보안 패치 버전으로 올리고 == 로 버전을 고정하세요.'
    if tool == 'semgrep':
        return '정부 GitLab Semgrep 보안 규칙에 따라 안전 API 또는 입력 검증 로직으로 수정하세요.'
    if tool == 'trivy':
        return 'Trivy 인프라/워크플로우 권고사항(비루트 계정·고정 버전)을 반영하세요.'
    return '보안 점검 항목을 확인해 안전 설정으로 보완하세요.'


def _load_json(path: str | None, default):
    if not path or not os.path.isfile(path):
        return default
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def build_report(
    post_id: int,
    run_url: str = '',
    gitleaks_data=None,
    semgrep_data=None,
    osv_data=None,
    trivy_data=None,
    syft_data=None,
) -> dict:
    findings = []
    auto_quarantine = False

    # 1. Gitleaks
    gl_list = gitleaks_data if isinstance(gitleaks_data, list) else []
    gitleaks_status = 'fail' if gl_list else 'pass'
    if gl_list:
        auto_quarantine = True
    for item in gl_list[:15]:
        sec = str(item.get('Secret') or '')
        rule = str(item.get('RuleID') or 'secret-detected')
        findings.append({
            'tool': 'gitleaks',
            'severity': 'CRITICAL',
            'rule': rule,
            'file': str(item.get('File') or ''),
            'line': int(item.get('StartLine') or 1),
            'message': scrub_text(f"시크릿 패턴 탐지 ({rule}): REDACTED", sec),
            'fix_hint': korean_fix_hint('gitleaks', rule),
        })

    # 2. Semgrep
    sg_results = semgrep_data.get('results', []) if isinstance(semgrep_data, dict) else []
    semgrep_status = 'pass'
    for item in sg_results[:20]:
        extra = item.get('extra') or {}
        sev = str(extra.get('severity') or 'WARNING').upper()
        rule = str(item.get('check_id') or 'semgrep-rule')
        msg = scrub_text(extra.get('message') or rule)
        if sev in ('ERROR', 'CRITICAL', 'HIGH'):
            semgrep_status = 'fail'
        elif semgrep_status == 'pass':
            semgrep_status = 'warn'
        findings.append({
            'tool': 'semgrep',
            'severity': sev,
            'rule': rule,
            'file': str(item.get('path') or ''),
            'line': int((item.get('start') or {}).get('line') or 1),
            'message': msg[:220],
            'fix_hint': korean_fix_hint('semgrep', rule, msg),
        })

    # 3. OSV-Scanner
    osv_results = osv_data.get('results', []) if isinstance(osv_data, dict) else []
    osv_status = 'pass'
    for src in osv_results:
        src_path = str((src.get('source') or {}).get('path') or '')
        for pkg in src.get('packages') or []:
            p_info = pkg.get('package') or {}
            p_name = str(p_info.get('name') or '')
            p_ver = str(p_info.get('version') or '')
            for v in pkg.get('vulnerabilities') or []:
                vid = str(v.get('id') or 'OSV-VULN')
                osv_status = 'fail'
                findings.append({
                    'tool': 'osv-scanner',
                    'severity': 'HIGH',
                    'rule': vid,
                    'file': src_path,
                    'line': 1,
                    'message': scrub_text(f'{p_name}=={p_ver}: {vid} ({v.get("summary") or ""})')[:220],
                    'fix_hint': korean_fix_hint('osv-scanner', vid),
                })

    # 4. Trivy
    tr_results = trivy_data.get('Results', []) if isinstance(trivy_data, dict) else []
    trivy_status = 'pass'
    for res in tr_results:
        target = str(res.get('Target') or '')
        for mis in res.get('Misconfigurations') or []:
            sev = str(mis.get('Severity') or 'MEDIUM').upper()
            mid = str(mis.get('ID') or 'TRIVY-MISCONFIG')
            title = scrub_text(mis.get('Title') or mid)
            if sev in ('CRITICAL', 'HIGH'):
                trivy_status = 'fail'
            elif trivy_status == 'pass':
                trivy_status = 'warn'
            findings.append({
                'tool': 'trivy',
                'severity': sev,
                'rule': mid,
                'file': target,
                'line': 1,
                'message': title[:220],
                'fix_hint': korean_fix_hint('trivy', mid, title),
            })
        for vuln in res.get('Vulnerabilities') or []:
            sev = str(vuln.get('Severity') or 'MEDIUM').upper()
            vid = str(vuln.get('VulnerabilityID') or 'CVE')
            if sev in ('CRITICAL', 'HIGH'):
                trivy_status = 'fail'
            elif trivy_status == 'pass':
                trivy_status = 'warn'
            findings.append({
                'tool': 'trivy',
                'severity': sev,
                'rule': vid,
                'file': target,
                'line': 1,
                'message': scrub_text(f"{vuln.get('PkgName', '')}=={vuln.get('InstalledVersion', '')}: {vid}")[:220],
                'fix_hint': korean_fix_hint('osv-scanner', vid),
            })

    # 5. Syft SBOM
    artifacts = syft_data.get('artifacts', []) if isinstance(syft_data, dict) else []
    sbom_pkgs = []
    ecosystems = set()
    for art in artifacts[:40]:
        eco = str(art.get('type') or 'unknown')
        ecosystems.add(eco)
        ver = str(art.get('version') or '')
        sbom_pkgs.append({
            'ecosystem': eco,
            'name': str(art.get('name') or ''),
            'version': ver or 'unknown',
            'pinned': bool(ver),
        })
    sbom_status = 'pass' if sbom_pkgs or isinstance(syft_data, dict) else 'na'
    sbom_summary = {
        'total_packages': len(artifacts),
        'pinned_count': sum(1 for p in sbom_pkgs if p['pinned']),
        'unpinned_count': sum(1 for p in sbom_pkgs if not p['pinned']),
        'ecosystems': sorted(ecosystems),
        'packages': sbom_pkgs,
    }

    all_statuses = [gitleaks_status, semgrep_status, osv_status, trivy_status, sbom_status]
    if 'fail' in all_statuses:
        overall_grade = 'fail'
    elif 'warn' in all_statuses:
        overall_grade = 'warn'
    else:
        overall_grade = 'pass'

    return {
        'post_id': int(post_id),
        'scan_tier': 'deep_5tool',
        'overall_grade': overall_grade,
        'gitleaks_status': gitleaks_status,
        'semgrep_status': semgrep_status,
        'osv_status': osv_status,
        'trivy_status': trivy_status,
        'sbom_status': sbom_status,
        'findings': findings[:50],
        'sbom_summary': sbom_summary,
        'workflow_run_url': run_url,
        'auto_quarantine': auto_quarantine,
    }


def sign_payload(secret: str, timestamp_str: str, raw_body: str) -> str:
    msg = f'{timestamp_str}.{raw_body}'.encode('utf-8')
    digest = hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()
    return f'sha256={digest}'


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--post-id', type=int, required=True)
    ap.add_argument('--callback-url', required=True)
    ap.add_argument('--run-url', default='')
    ap.add_argument('--gitleaks', default='')
    ap.add_argument('--semgrep', default='')
    ap.add_argument('--osv', default='')
    ap.add_argument('--trivy', default='')
    ap.add_argument('--syft', default='')
    args = ap.parse_args()

    secret = os.environ.get('SCANNER_CALLBACK_SECRET', '').strip()
    if not secret:
        raise SystemExit('SCANNER_CALLBACK_SECRET is required')

    report = build_report(
        post_id=args.post_id,
        run_url=args.run_url,
        gitleaks_data=_load_json(args.gitleaks, []),
        semgrep_data=_load_json(args.semgrep, {}),
        osv_data=_load_json(args.osv, {}),
        trivy_data=_load_json(args.trivy, {}),
        syft_data=_load_json(args.syft, {}),
    )
    raw_body = json.dumps(report, separators=(',', ':'), ensure_ascii=False)
    ts = str(int(time.time()))
    sig = sign_payload(secret, ts, raw_body)

    req = urllib.request.Request(
        args.callback_url,
        data=raw_body.encode('utf-8'),
        method='POST',
        headers={
            'Content-Type': 'application/json',
            'User-Agent': 'kosme-gov-scanner/1.0',
            'X-Scan-Timestamp': ts,
            'X-Scan-Signature': sig,
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        print('CALLBACK_OK:', resp.status, resp.read().decode('utf-8'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
