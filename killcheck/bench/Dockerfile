# Build from the repository root:  docker build -f killcheck/bench/Dockerfile -t we-bench .
# The image holds a COPY of the scanner and the bench scripts; samples live only in Docker volumes, never on the host.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --create-home runner
COPY src /src
COPY killcheck/bench/ /opt/we/
ENV PYTHONDONTWRITEBYTECODE=1
