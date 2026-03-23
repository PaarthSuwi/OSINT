FROM python:3.11-slim-bullseye

# System setup & dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    tor \
    clamav \
    clamav-daemon \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user and group
RUN groupadd -g 10001 osint && \
    useradd -u 10000 -g osint -m -s /bin/bash osint

# Setup directories with correct permissions
RUN mkdir -p /app /data/db /data/quarantine /data/logs /var/run/clamav /var/lib/tor /var/log/tor && \
    chown -R osint:osint /app /data /var/run/clamav /var/log/clamav /var/lib/clamav /var/lib/tor /var/log/tor /etc/tor && \
    chmod 700 /data

# Fix ClamAV configurations to run as our strict osint user instead of default clamav user
RUN sed -i 's/DatabaseOwner clamav/DatabaseOwner osint/g' /etc/clamav/freshclam.conf || echo "DatabaseOwner osint" >> /etc/clamav/freshclam.conf && \
    if [ -f /etc/clamav/clamd.conf ]; then sed -i 's/User clamav/User osint/g' /etc/clamav/clamd.conf; else echo "User osint" > /etc/clamav/clamd.conf; fi && \
    echo "LocalSocket /var/run/clamav/clamd.sock" >> /etc/clamav/clamd.conf

# Initial update of ClamAV database securely as the restricted user
RUN freshclam --user=osint

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY .. /app/

# Switch to non-root user definitively
USER osint:osint

ENTRYPOINT ["/bin/bash", "/app/docker/entrypoint.sh"]
