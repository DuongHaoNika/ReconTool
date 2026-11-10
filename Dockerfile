FROM golang:1.24-alpine AS subfinder
RUN CGO_ENABLED=0 go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.8
FROM subfinder AS tools
ENV CGO_ENABLED=0 GOMAXPROCS=2 GOFLAGS=-p=2
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.1
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10
RUN apk add --no-cache build-base
RUN CGO_ENABLED=1 go install -ldflags '-linkmode external -extldflags "-static"' github.com/projectdiscovery/katana/cmd/katana@v1.1.2
RUN go install github.com/lc/gau/v2/cmd/gau@v2.2.4
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.10
RUN go install github.com/ffuf/ffuf/v2@v2.1.0
FROM subfinder AS amass
ENV CGO_ENABLED=0 GOMAXPROCS=2 GOFLAGS=-p=2
RUN go install github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0
FROM subfinder AS puredns
ENV CGO_ENABLED=0 GOMAXPROCS=2 GOFLAGS=-p=2
RUN go install github.com/d3mondev/puredns/v2@v2.1.1
FROM tools AS massdns
RUN mkdir /src && wget -T 120 -q -O /tmp/massdns.tar.gz https://codeload.github.com/blechschmidt/massdns/tar.gz/refs/tags/v1.1.0 && tar -xzf /tmp/massdns.tar.gz -C /src --strip-components=1
# massdns 1.1.0 needs the POSIX sockaddr cast with modern GCC.
RUN sed -i 's/bind(tcp_socket, \&src_addr,/bind(tcp_socket, (const struct sockaddr *)\&src_addr,/' /src/src/main.c
RUN make -C /src LDFLAGS=-static PROJECT_FLAGS='-DMASSDNS_REVISION=\"v1.1.0\"'
FROM python:3.12-slim AS app
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
ARG PIP_INDEX_URL=https://pypi.org/simple
RUN python -m pip install --no-cache-dir --retries 8 --timeout 60 --index-url "$PIP_INDEX_URL" -r requirements.txt
COPY requirements-tools.txt .
RUN python -m pip install --no-cache-dir --retries 8 --timeout 60 --index-url "$PIP_INDEX_URL" -r requirements-tools.txt
COPY --from=subfinder /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /go/bin/dnsx /go/bin/httpx /go/bin/katana /go/bin/gau /go/bin/nuclei /go/bin/ffuf /usr/local/bin/
COPY --from=amass /go/bin/amass /usr/local/bin/amass
COPY --from=puredns /go/bin/puredns /usr/local/bin/puredns
COPY --from=massdns /src/bin/massdns /usr/local/bin/massdns
COPY app app
RUN useradd -m recon && mkdir /data && chown recon:recon /data
USER recon
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
FROM python:3.12-slim AS browser
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-dejavu-core ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /browser
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt playwright==1.51.0
COPY app /browser/app
COPY browser_service /browser
RUN useradd -m recon
USER recon
ENV CHROMIUM_PATH=/usr/bin/chromium
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8001"]
