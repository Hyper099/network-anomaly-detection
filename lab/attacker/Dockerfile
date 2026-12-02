FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap hping3 hydra curl apache2-utils procps \
 && rm -rf /var/lib/apt/lists/*
COPY passwords.txt /passwords.txt
CMD ["sleep", "infinity"]
