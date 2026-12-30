# ZEHNEX

Tajik-heritage AI platform. The landing page follows the supplied burgundy/emerald/gold design and ornamental Z emblem.

## Local development
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
export ZEHNEX_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn backend.app.main:app --reload
```
Open http://localhost:8000. API health: /api/health.

## Deployment environment
Set `ZEHNEX_SECRET_KEY` to a long random secret, `ZEHNEX_ADMIN_EMAILS` to the administrator email list, and mount persistent storage at `/data`. Add AI provider keys only as server environment variables. Never put secrets in frontend files or commit them.

## Early access status
The registration UI and API are implemented. Accounts require a configured secret and persistent database. AI chat requires at least one valid provider key. Google OAuth, email verification, password reset, PostgreSQL migration and production monitoring are not yet implemented. Do not treat this build as a production service until those are complete.
