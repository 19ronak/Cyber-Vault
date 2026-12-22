#!/bin/sh
set -eu

mkdir -p "${STORAGE_DIR:-/tmp/cybervault}/temporary"
mkdir -p "${STORAGE_DIR:-/tmp/cybervault}/reports"

echo "CyberVault starting with YARA scanning enabled."
echo "Local ClamAV daemon is disabled on this deployment."

exec npm start
