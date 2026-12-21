# Avin backend + local Chromium (Railway / any Docker host).
# Render free still deploys via render.yaml (python env) - untouched.
FROM python:3.12-slim
WORKDIR /srv

# Chromium + minimal runtime deps (fonts so screenshots render text).
# nodejs kept: agent code tasks may shell out to it.
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium \
      fonts-liberation \
      fonts-noto-core \
      ca-certificates \
      nodejs npm \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static

ENV DATA_DIR=/srv/data \
    PYTHONUNBUFFERED=1 \
    BROWSER_ENGINE=local \
    CHROMIUM_BIN=/usr/bin/chromium
RUN mkdir -p /srv/data

EXPOSE 7860
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-7860}"]
