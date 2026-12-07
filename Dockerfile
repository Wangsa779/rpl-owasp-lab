# Single-container build for free platforms (Render, Northflank, Fly, etc.).
#
# Runs the login gate, the scoreboard, and all four labs inside one 512 MB
# container.  nginx listens on the platform-provided $PORT and proxies to the
# six Flask apps on loopback (see nginx.single.conf.template and
# entrypoint.single.sh).  The multi-container docker-compose files are untouched.

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# nginx + envsubst.  iputils-ping is here for lab3/lab4's diagnostics page.
# PyYAML==5.3.1 (kept deliberately old for lab1's unsafe-loader exercise) has no
# cp311 wheel but installs its pure-Python fallback fine without a compiler.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        nginx \
        gettext-base \
        iputils-ping \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dedicated unprivileged runtime user.  The intentionally vulnerable labs (and
# any command injection from lab3/lab4) execute as this uid, never as root.
RUN useradd -m -u 1000 -s /bin/bash appuser

# Install gunicorn plus the union of every app's requirements.  Copy them under
# distinct names so the six same-named requirements.txt files do not collide.
COPY gate/requirements.txt          /tmp/req/gate.txt
COPY scoreboard/requirements.txt    /tmp/req/scoreboard.txt
COPY lab1-shop/requirements.txt     /tmp/req/lab1.txt
COPY lab2-bank/requirements.txt     /tmp/req/lab2.txt
COPY lab3-intranet/requirements.txt /tmp/req/lab3.txt
COPY lab4-tower/requirements.txt    /tmp/req/lab4.txt

RUN pip install --no-cache-dir gunicorn==21.2.0 \
 && pip install --no-cache-dir \
        -r /tmp/req/gate.txt \
        -r /tmp/req/scoreboard.txt \
        -r /tmp/req/lab1.txt \
        -r /tmp/req/lab2.txt \
        -r /tmp/req/lab3.txt \
        -r /tmp/req/lab4.txt \
 && rm -rf /tmp/req

# Application code and the single-container runtime files.
COPY gate                ./gate
COPY scoreboard          ./scoreboard
COPY lab1-shop           ./lab1-shop
COPY lab2-bank           ./lab2-bank
COPY lab3-intranet       ./lab3-intranet
COPY lab4-tower          ./lab4-tower
COPY nginx.single.conf.template entrypoint.single.sh ./

RUN chmod +x entrypoint.single.sh \
 && chown -R appuser:appuser /app /etc/nginx

# Nginx binds the unprivileged platform port ($PORT, default 8080) and writes
# all of its runtime files under /tmp/nginx, so it needs no root privileges.
EXPOSE 8080

USER appuser

CMD ["./entrypoint.single.sh"]
