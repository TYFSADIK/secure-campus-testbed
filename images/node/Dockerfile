# One image for every emulated machine: switches, cores, servers, endpoints and
# devices. Ansible decides what each one runs; supervisord keeps it running.
FROM debian:bookworm-slim
ARG WAZUH_VERSION=4.12.0-1
ENV DEBIAN_FRONTEND=noninteractive
RUN echo "deb http://deb.debian.org/debian bookworm-backports main" > /etc/apt/sources.list.d/backports.list \
 && apt-get update && apt-get install -y --no-install-recommends -t bookworm-backports suricata \
 && apt-get install -y --no-install-recommends \
      iproute2 bridge-utils ethtool iputils-ping netcat-openbsd socat curl ca-certificates \
      nftables keepalived wireguard-tools dnsmasq ulogd2 ulogd2-json \
      hostapd wpasupplicant freeradius freeradius-utils \
      tcpdump nmap jq procps less openssl gnupg isc-dhcp-client iputils-arping \
      postgresql-15 postgresql-client-15 \
      python3 python3-venv python3-yaml python3-apt supervisor lsb-release \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=10.60.100.30 apt-get install -y --no-install-recommends wazuh-agent=${WAZUH_VERSION} \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt
# Nothing starts by itself: services and addresses are applied by Ansible.
RUN rm -f /etc/supervisor/conf.d/* && mkdir -p /var/log/campus /opt/campus
COPY supervisord.conf /etc/supervisor/supervisord.conf
CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
