FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system --gid 10001 ctfte \
 && useradd --system --uid 10001 --gid ctfte --home-dir /app --shell /usr/sbin/nologin ctfte

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install .
COPY config ./config
RUN mkdir -p /app/data && chown -R ctfte:ctfte /app/data

USER ctfte
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/live', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "ctfte.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
