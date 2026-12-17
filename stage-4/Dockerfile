# Exposure stage 2 — lean runtime image.
# Builds with network (pip), runs with none: everything it needs is vendored
# into the image. Binds 0.0.0.0:$PORT (default 8080); state lives in
# $STATE_DIR, which Docker keeps across a restart of the container.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    STATE_DIR=/var/lib/exposure

WORKDIR /app

COPY app/ /app/app/
COPY dashboard/ /app/dashboard/

RUN pip install --no-cache-dir uvicorn==0.58.0 \
    && mkdir -p /var/lib/exposure

EXPOSE 8080

CMD ["python", "-m", "app.main"]
