FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY dhcpy ./dhcpy
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# DHCP uses UDP/67 + UDP/68 (privileged), so the container runs as root.
EXPOSE 67/udp 68/udp 8080/tcp 8081/tcp 8082/tcp

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
