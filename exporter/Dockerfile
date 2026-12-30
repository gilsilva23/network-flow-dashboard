FROM python:3.12.8-slim-bookworm

WORKDIR /app
COPY exporter/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --system --no-create-home exporter
COPY exporter/flow_exporter.py .

USER exporter
EXPOSE 9109
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9109/metrics', timeout=2)"
CMD ["python", "flow_exporter.py"]
