FROM python:3.15-slim
LABEL org.opencontainers.image.source="https://github.com/generalwax2018/prismCIP" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.description="NERC CIP low impact compliance for small utilities"
WORKDIR /srv
RUN useradd -r -u 10001 prismcip
ARG REQUIREMENTS=requirements.txt
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r ${REQUIREMENTS}
COPY app ./app
COPY scripts ./scripts
ENV PRISMCIP_DATA_DIR=/data
RUN mkdir -p /data && chown prismcip /data
USER prismcip
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
