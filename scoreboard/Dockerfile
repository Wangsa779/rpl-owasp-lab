FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN useradd -u 10001 -m labuser && mkdir -p /data && chown labuser /data
USER 10001

EXPOSE 8000
# The scoreboard is NOT intentionally vulnerable; gunicorn would be fine too.
CMD ["python", "app.py"]
