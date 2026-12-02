# KOSME 딸깍 · Track B (정부 깃 5종 심층 스캐너 러너)

Cloudflare Workers 에서 직접 띄울 수 없는 리눅스 5대 공식 스캐너(**Gitleaks · Semgrep · OSV-Scanner · Trivy · Syft**)를 GitHub Actions 격리 환경에서 무료로 실행하고, 결과를 **HMAC-SHA256 서명 콜백**으로 `/api/board/admin/scan-callback`에 전송하는 독립 스캐너 패키지입니다.

## 1분 연동 방법 (선택 · 심층 풀스캔 필요 시)

1. 이 폴더(`tools/gov_scanner_runner/`) 내용을 새 공개/비공개 GitHub 저장소(예: `kosme-gov-scanner`)에 올립니다.
2. 콜백 서명 시크릿을 1개 생성합니다:
   ```bash
   openssl rand -hex 32   # SCANNER_CALLBACK_SECRET
   ```
3. **GitHub 스캐너 저장소 Secrets** (`Settings → Secrets and variables → Actions`)에 등록:
   - `SCANNER_CALLBACK_SECRET`: 위에서 만든 64자리 랜덤 값
4. **Fine-grained PAT 발급** (스캐너 저장소 **단 1개**만 선택, 권한: `Actions: Read and write`, `Metadata: Read-only` → `SCANNER_DISPATCH_TOKEN`)
5. **Cloudflare Pages 시크릿 등록 및 재배포**:
   ```bash
   cd /Users/nod/Projects/kosme-ai-special-lecture/sites/kosme-click-private-test
   wrangler pages secret put SCANNER_CALLBACK_SECRET --project-name=kosme-ttalkkak
   wrangler pages secret put SCANNER_REPO --project-name=kosme-ttalkkak           # 예: overthedream52-hue/kosme-gov-scanner
   wrangler pages secret put SCANNER_DISPATCH_TOKEN --project-name=kosme-ttalkkak
   wrangler pages deploy dist --project-name=kosme-ttalkkak --branch=main
   ```

연동 후에는 새 저장소 등록 시 자동 백그라운드 디스패치 또는 관리자 콘솔(`/board/admin/`)에서 **[5종 심층 스캔]** 버튼으로 즉시 실행됩니다.
