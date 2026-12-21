FROM golang:1.26-alpine AS wireproxy-build
RUN CGO_ENABLED=0 go install github.com/windtf/wireproxy/cmd/wireproxy@v1.1.3

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
RUN groupadd --gid 10001 wiregate && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin wiregate \
    && install -d -o 10001 -g 10001 -m 0700 /data /app/static
RUN install -d -o 10001 -g 10001 -m 0755 /run/wiregate
COPY --from=wireproxy-build /go/bin/wireproxy /usr/local/bin/wireproxy
COPY app.py /app/app.py
COPY monitoring.py /app/monitoring.py
COPY panel.py /app/panel.py
COPY static/ /app/static/
RUN chmod 0555 /app/app.py && chmod 0444 /app/static/*
USER 10001:10001
EXPOSE 8080 1080
WORKDIR /app
CMD ["python", "-u", "/app/app.py"]
