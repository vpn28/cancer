FROM python:3.11-slim

# Minimal Dockerfile for running the Cancer API
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
	&& apt-get install -y --no-install-recommends build-essential \
	&& rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY apps ./apps
COPY cancer ./cancer

RUN python -m pip install --upgrade pip setuptools wheel
RUN python -m pip install -e .

WORKDIR /workspace

# Optional host-mounted tools for local research workflows:
# AFL++ for authorized fuzzing, radare2/rabin2 for reverse engineering,
# Ghidra for static analysis, checksec for hardening checks, and gdb/lldb for debugging.

EXPOSE 8000

CMD ["cancer", "api", "serve", "--host", "0.0.0.0", "--port", "8000"]
