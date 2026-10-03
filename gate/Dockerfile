FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GATE_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Non-root; /data holds the accounts DB (mounted as a persistent named volume).
RUN useradd -u 10001 -m labuser && mkdir -p /data && chown labuser /data
USER 10001

EXPOSE 8004
CMD ["python", "app.py"]
