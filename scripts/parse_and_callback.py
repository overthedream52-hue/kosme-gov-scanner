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


def _load_json_checked(path: str | None, default):
    if not path:
        return default, False
    if not os.path.isfile(path):
        return default, True
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f), False
    except Exception:
        return default, True


def _load_json(path: str | None, default):
    data, _ = _load_json_checked(path, default)
    return data


def parse_source_manifests(source_dir: str) -> dict:
    """소스 트리에서 검사 대상 파일 수와 매니페스트(requirements/package/pyproject) 의존성을 추출한다."""
    info = {
        'scanned_files': 0,
        'total_candidate_files': 0,
        'packages': [],
        'unpinned_sources': [],
    }
    if not source_dir or not os.path.isdir(source_dir):
        return info

    skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build'}
    seen = set()

    def push_dep(ecosystem: str, name: str, version: str, pinned: bool, rel_path: str) -> None:
        clean = name.strip()
        if not clean:
            return
        k = (ecosystem.lower(), clean.lower())
        if k in seen:
            return
        seen.add(k)
        info['packages'].append({
            'ecosystem': ecosystem,
            'name': clean,
            'version': version.strip() or 'unpinned',
            'pinned': bool(pinned),
        })
        if not pinned and rel_path not in info['unpinned_sources']:
            info['unpinned_sources'].append(rel_path)

    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in skip_dirs]
        for fname in sorted(files):
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, source_dir).replace(os.sep, '/')
            lower = fname.lower()
            is_manifest = bool(
                re.match(r'^requirements.*\.txt$', lower)
                or lower in ('package.json', 'pyproject.toml')
            )
            is_code = bool(
                re.search(r'\.(py|js|mjs|ts|sh|ya?ml)$', lower)
                or lower == 'dockerfile'
                or re.match(r'^\.env(\..+)?$', lower)
            )
            if not (is_manifest or is_code):
                continue
            info['total_candidate_files'] += 1
            info['scanned_files'] += 1
            if not is_manifest:
                continue
            try:
                content = open(full, 'r', encoding='utf-8', errors='replace').read()
            except Exception:
                continue

            if re.match(r'^requirements.*\.txt$', lower):
                for raw_line in content.splitlines():
                    line = raw_line.split('#', 1)[0].strip()
                    if not line or line.startswith('-'):
                        continue
                    m_pin = re.match(r'^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*==\s*([A-Za-z0-9.*+_!-]+)', line)
                    if m_pin:
                        push_dep('PyPI', re.sub(r'\[.*\]', '', m_pin.group(1)), m_pin.group(2), True, rel)
                        continue
                    m_rng = re.match(r'^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(>=|<=|~=|!=|>|<)\s*([A-Za-z0-9.*+_!-]+)', line)
                    if m_rng:
                        push_dep('PyPI', re.sub(r'\[.*\]', '', m_rng.group(1)), m_rng.group(3), False, rel)
                        continue
                    m_bare = re.match(r'^([A-Za-z0-9_.-]+)', line)
                    if m_bare:
                        push_dep('PyPI', m_bare.group(1), '', False, rel)
            elif lower == 'package.json':
                try:
                    pkg = json.loads(content)
                except Exception:
                    pkg = {}
                for sec in ('dependencies', 'devDependencies'):
                    block = pkg.get(sec)
                    if not isinstance(block, dict):
                        continue
                    for pname, spec in block.items():
                        s = str(spec or '').strip()
                        exact = bool(re.match(r'^\d+\.\d+\.\d+$', s))
                        push_dep('npm', str(pname), s, exact, rel)
            elif lower == 'pyproject.toml':
                m_deps = re.search(r'dependencies\s*=\s*\[([\s\S]*?)\]', content)
                if m_deps:
                    for item in re.findall(r'["\']([^"\']+)["\']', m_deps.group(1)):
                        m_pin = re.match(r'^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9.*+_!-]+)', item.strip())
                        if m_pin:
                            push_dep('PyPI', m_pin.group(1), m_pin.group(2), True, rel)
                        else:
                            m_name = re.match(r'^([A-Za-z0-9_.-]+)', item.strip())
                            if m_name:
                                push_dep('PyPI', m_name.group(1), '', False, rel)
    return info


def build_report(
    post_id: int,
    run_url: str = '',
    gitleaks_data=None,
    semgrep_data=None,
    osv_data=None,
    trivy_data=None,
    syft_data=None,
    source_dir: str = '',
    missing_tools=None,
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

    # 5. Syft SBOM + 소스 매니페스트 보완
    artifacts = syft_data.get('artifacts', []) if isinstance(syft_data, dict) else []
    sbom_pkgs = []
    ecosystems = set()
    seen_pkgs = set()
    for art in artifacts[:40]:
        eco = str(art.get('type') or 'unknown')
        name = str(art.get('name') or '')
        ecosystems.add(eco)
        ver = str(art.get('version') or '')
        seen_pkgs.add((eco.lower(), name.lower()))
        sbom_pkgs.append({
            'ecosystem': eco,
            'name': name,
            'version': ver or 'unknown',
            'pinned': bool(ver),
        })

    manifest_info = parse_source_manifests(source_dir)
    manifest_unpinned = 0
    for mp in manifest_info['packages']:
        if not mp['pinned']:
            manifest_unpinned += 1
        key = (mp['ecosystem'].lower(), mp['name'].lower())
        if key not in seen_pkgs and len(sbom_pkgs) < 40:
            seen_pkgs.add(key)
            ecosystems.add(mp['ecosystem'])
            sbom_pkgs.append(mp)

    if manifest_unpinned > 0:
        if osv_status in ('pass', 'na'):
            osv_status = 'warn'
        findings.append({
            'tool': 'osv-scanner',
            'severity': 'LOW',
            'rule': 'unpinned-dependency-versions',
            'file': manifest_info['unpinned_sources'][0] if manifest_info['unpinned_sources'] else 'requirements.txt',
            'line': 1,
            'message': f'버전이 == 로 고정되지 않은 의존성 {manifest_unpinned}건이 있습니다.',
            'fix_hint': '정부 GitLab OSV·SBOM 재현성 확보를 위해 requirements.txt 버전을 == 로 고정하는 것을 권장합니다.',
        })

    # Fail-closed: 리포트 누락/파싱 실패 도구는 pass 로 숨기지 않고 warn 처리
    missing_norm = {str(t).strip().lower() for t in (missing_tools or []) if str(t).strip()}
    sbom_status = 'pass' if (sbom_pkgs or isinstance(syft_data, dict)) else 'na'

    if 'gitleaks' in missing_norm:
        if gitleaks_status in ('pass', 'na'):
            gitleaks_status = 'warn'
        findings.append({
            'tool': 'gitleaks',
            'severity': 'WARNING',
            'rule': 'scanner-output-missing',
            'file': '',
            'line': 1,
            'message': 'Gitleaks 결과 리포트가 생성되지 않았거나 파싱에 실패했습니다.',
            'fix_hint': 'Actions 실행 로그에서 Gitleaks 단계 오류 여부를 확인하세요.',
        })
    if 'semgrep' in missing_norm:
        if semgrep_status in ('pass', 'na'):
            semgrep_status = 'warn'
        findings.append({
            'tool': 'semgrep',
            'severity': 'WARNING',
            'rule': 'scanner-output-missing',
            'file': '',
            'line': 1,
            'message': 'Semgrep 결과 리포트가 생성되지 않았거나 파싱에 실패했습니다.',
            'fix_hint': 'Actions 실행 로그에서 Semgrep 단계 오류 여부를 확인하세요.',
        })
    if 'osv-scanner' in missing_norm or 'osv' in missing_norm:
        if osv_status in ('pass', 'na'):
            osv_status = 'warn'
        findings.append({
            'tool': 'osv-scanner',
            'severity': 'WARNING',
            'rule': 'scanner-output-missing',
            'file': '',
            'line': 1,
            'message': 'OSV-Scanner 결과 리포트가 생성되지 않았거나 파싱에 실패했습니다.',
            'fix_hint': 'Actions 실행 로그에서 OSV-Scanner 단계 오류 여부를 확인하세요.',
        })
    if 'trivy' in missing_norm:
        if trivy_status in ('pass', 'na'):
            trivy_status = 'warn'
        findings.append({
            'tool': 'trivy',
            'severity': 'WARNING',
            'rule': 'scanner-output-missing',
            'file': '',
            'line': 1,
            'message': 'Trivy 결과 리포트가 생성되지 않았거나 파싱에 실패했습니다.',
            'fix_hint': 'Actions 실행 로그에서 Trivy 단계 오류 여부를 확인하세요.',
        })
    if 'syft' in missing_norm or 'sbom' in missing_norm:
        if sbom_status in ('pass', 'na'):
            sbom_status = 'warn'
        findings.append({
            'tool': 'sbom',
            'severity': 'WARNING',
            'rule': 'scanner-output-missing',
            'file': '',
            'line': 1,
            'message': 'Syft SBOM 결과 리포트가 생성되지 않았거나 파싱에 실패했습니다.',
            'fix_hint': 'Actions 실행 로그에서 Syft 단계 오류 여부를 확인하세요.',
        })

    sbom_summary = {
        'total_packages': max(len(artifacts), len(sbom_pkgs)),
        'pinned_count': sum(1 for p in sbom_pkgs if p['pinned']),
        'unpinned_count': sum(1 for p in sbom_pkgs if not p['pinned']),
        'scanned_files': manifest_info['scanned_files'],
        'total_candidate_files': manifest_info['total_candidate_files'],
        'truncated_files': 0,
        'skipped_files': 0,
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
    ap.add_argument('--source-dir', default='')
    ap.add_argument('--gitleaks', default='')
    ap.add_argument('--semgrep', default='')
    ap.add_argument('--osv', default='')
    ap.add_argument('--trivy', default='')
    ap.add_argument('--syft', default='')
    args = ap.parse_args()

    secret = os.environ.get('SCANNER_CALLBACK_SECRET', '').strip()
    if not secret:
        raise SystemExit('SCANNER_CALLBACK_SECRET is required')

    missing_tools = []
    gl_data, gl_miss = _load_json_checked(args.gitleaks, [])
    if gl_miss:
        missing_tools.append('gitleaks')
    sg_data, sg_miss = _load_json_checked(args.semgrep, {})
    if sg_miss:
        missing_tools.append('semgrep')
    osv_data, osv_miss = _load_json_checked(args.osv, {})
    if osv_miss:
        missing_tools.append('osv-scanner')
    tr_data, tr_miss = _load_json_checked(args.trivy, {})
    if tr_miss:
        missing_tools.append('trivy')
    sy_data, sy_miss = _load_json_checked(args.syft, {})
    if sy_miss:
        missing_tools.append('syft')

    report = build_report(
        post_id=args.post_id,
        run_url=args.run_url,
        gitleaks_data=gl_data,
        semgrep_data=sg_data,
        osv_data=osv_data,
        trivy_data=tr_data,
        syft_data=sy_data,
        source_dir=args.source_dir,
        missing_tools=missing_tools,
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
