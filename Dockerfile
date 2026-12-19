# syntax=docker/dockerfile:1
FROM debian:bookworm-slim AS parser-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY vendor/pe-parser/ ./
RUN make clean && make CFLAGS='-Wall -Wextra -Wformat=2 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -Iinclude' \
    LDLIBS='-lcrypto -pie -Wl,-z,relro,-z,now'

FROM python:3.12-slim-bookworm AS api
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 libseccomp2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ backend/
COPY frontend/ frontend/
COPY --from=parser-build /build/parser /usr/local/bin/pe-parser
ENV PARSER_PATH=/usr/local/bin/pe-parser PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "backend.app:application", "--config", "backend/gunicorn.conf.py"]

FROM nginx:1.28-alpine AS web
COPY deploy/nginx.conf /etc/nginx/nginx.conf
COPY frontend/ /usr/share/nginx/html/
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx", "-g", "daemon off;"]
