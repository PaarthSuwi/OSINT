#!/bin/bash
set -e

# Enforce strict Tor kill-switch inside the hardened Docker container
export OSINT_USE_TOR=1

# Start Tor daemon in background
echo "[*] Starting Tor daemon..."
tor -f /app/docker/torrc &

# Start ClamAV daemon
echo "[*] Starting ClamAV daemon..."
clamd &

# Wait for services to be ready
sleep 5

# Start the main TUI application
echo "[*] Starting OSINT TUI..."
cd /app && exec python -m app.main tui
