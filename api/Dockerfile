FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY api /src/api
WORKDIR /src/api
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/api/target/release/hbbs-api /usr/local/bin/hbbs-api
EXPOSE 21114
VOLUME /data
ENV HBBS_API_DATA=/data
ENTRYPOINT ["hbbs-api"]
CMD ["--listen", "0.0.0.0:21114", "--data-dir", "/data"]
