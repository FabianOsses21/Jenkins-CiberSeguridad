FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DB_PATH=/data/database.db
WORKDIR /app
RUN useradd --uid 10001 --create-home flaskapp && install -d -o flaskapp -g flaskapp /data
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt && python -m pip check
COPY vulnerable_app.py create_db.py serve.py ./
USER flaskapp
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).close()"]
CMD ["python", "serve.py"]

FROM runtime AS checks
USER root
RUN python -m venv /opt/checks && /opt/checks/bin/pip install --no-cache-dir bandit==1.9.4 pip-audit==2.10.1
COPY tests/ ./tests/
USER flaskapp
