FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLCONFIGDIR=/tmp/matplotlib

RUN useradd --create-home --uid 10001 bench
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY ragsec ./ragsec
RUN pip install ".[plots]"

COPY data ./data
COPY configs ./configs

USER bench
ENTRYPOINT ["ragsec"]
CMD ["run", "-c", "configs/default.yaml", "--out", "/results"]
