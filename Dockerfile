FROM debian:bookworm-slim AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libbrotli-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN make

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        libbrotli1 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --shell /usr/sbin/nologin brscan

COPY --from=build /src/brscan /usr/local/bin/brscan

USER brscan
EXPOSE 8088

ENTRYPOINT ["brscan", "serve", "--bind", "0.0.0.0", "--port", "8088"]
