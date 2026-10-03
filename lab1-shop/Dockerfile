FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as an unprivileged user so that the intentional RCE (A06) lands as a
# non-root account inside the container, never as root.
RUN useradd -u 10001 -m labuser && mkdir -p /data && chown labuser /data
USER 10001

EXPOSE 8001
# debug=True is intentional (A05); use_debugger is disabled in code so there is
# no interactive Werkzeug console.
CMD ["python", "app.py"]
