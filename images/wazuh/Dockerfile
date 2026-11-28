# Wazuh manager built from Wazuh's own packages, so it runs on arm64 as well as
# amd64 (the official wazuh/wazuh-manager image is amd64 only).
FROM debian:bookworm-slim
ARG WAZUH_VERSION=4.12.0-1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates gnupg iproute2 iputils-ping procps python3 python3-requests supervisor jq lsb-release \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && apt-get install -y --no-install-recommends wazuh-manager=${WAZUH_VERSION} \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN rm -f /etc/supervisor/conf.d/* && mkdir -p /var/log/campus /opt/campus
COPY supervisord.conf /etc/supervisor/supervisord.conf
CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
