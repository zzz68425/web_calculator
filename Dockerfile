FROM python:3.13-bookworm

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    UV_PYTHON_DOWNLOADS=never

RUN python -m pip install --no-cache-dir uv

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project --no-cache

COPY . .

VOLUME ["/data"]
ENTRYPOINT ["/app/.venv/bin/python", "main.py", "--db-path", "/data/website.db"]
