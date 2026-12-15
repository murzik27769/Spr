FROM rust:1.89 AS build
WORKDIR /app
COPY Cargo.toml .
COPY Cargo.lock .
COPY src ./src
RUN cargo build --release
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/wmnms /usr/local/bin/wmnms
EXPOSE 8080
CMD ["wmnms"]
