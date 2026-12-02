FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssh-server tcpdump apache2-utils procps \
 && rm -rf /var/lib/apt/lists/*
# Deliberately weak credentials: this container only exists on the lab's internal network.
RUN echo 'root:sunshine' | chpasswd \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && mkdir -p /run/sshd \
 && htpasswd -bc /etc/nginx/.htpasswd admin sunshine
COPY nginx.conf /etc/nginx/sites-available/default
# A few small pages and one ~270 KB file for the benign browsing and download scenarios.
RUN head -c 200000 /dev/urandom | base64 > /var/www/html/report.txt \
 && for p in about docs news pricing contact; do echo "<html><body><h1>$p</h1></body></html>" > /var/www/html/$p.html; done
CMD service ssh start && nginx -g 'daemon off;'
