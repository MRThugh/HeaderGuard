<div align="center">
  <h1>HeaderGuard ☢</h1>
  <p>
    <b>Nuclear Grade HTTP Security Headers Scanner</b><br>
    Passive analyzer for modern web security headers with strict validation<br>
    by <b>MR.Thugh</b> • 2026 Edition
  </p>

  <p>
    <img src="https://img.shields.io/badge/Bash-v5+-blue?style=for-the-badge&logo=gnubash" alt="Bash"/>
    <img src="https://img.shields.io/badge/Security-Headers-red?style=for-the-badge" alt="Security Headers"/>
    <img src="https://img.shields.io/badge/Version-5.2-8A2BE2?style=for-the-badge" alt="Version 5.2"/>
    <img src="https://img.shields.io/github/license/MRThugh/HeaderGuard?style=for-the-badge" alt="License"/>
  </p>
</div>

## What does it do?

HeaderGuard is a fast, passive Bash tool that scans HTTP response headers and checks for the presence and strength of critical security protections:

- Strict-Transport-Security (HSTS)
- Content-Security-Policy (CSP)
- Permissions-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Cross-Origin-Opener-Policy (COOP)
- Cross-Origin-Resource-Policy (CORP)
- Cross-Origin-Embedder-Policy (COEP)

### Key Features
- Very strict regex validation + detection of weak/misconfigured values
- Cyberpunk-style colorful output with big MR.Thugh banner
- JSON output support (perfect for scripts, CI/CD, monitoring)
- Detects information leaks (Server, X-Powered-By, etc.)
- Supports `--insecure` (skip SSL verification), `--json`, `--verbose`
- Nuclear-grade rating system (NUCLEAR / GODMODE / ELITE / PRO / VULNERABLE)

## Installation

```bash
git clone https://github.com/MRThugh/HeaderGuard.git
cd HeaderGuard
chmod +x headerguard.sh
# Optional: make it global or shorter
sudo ln -s "$(pwd)/headerguard.sh" /usr/local/bin/hg
