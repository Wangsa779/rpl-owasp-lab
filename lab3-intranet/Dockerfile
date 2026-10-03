FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Intentional RCE (A06 YAML) lands as a non-root user.
RUN useradd -u 10001 -m labuser && mkdir -p /data && chown labuser /data
USER 10001

EXPOSE 8003
CMD ["python", "app.py"]
