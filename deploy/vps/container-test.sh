#!/usr/bin/env bash
# Rehearsal inside a throw-away Ubuntu 24.04 Docker container (no systemd/ufw/sshd changes).
# From the project folder on Windows:
#   docker run --rm -v "%cd%\dist:/dist:ro" ubuntu:24.04 bash -c "tar -xzf /dist/prooflayer-release-0.7.0.tar.gz -C /root && bash /root/prooflayer-release-0.7.0/deploy/vps/container-test.sh"
set -Eeuo pipefail
export PROOFLAYER_DEPLOY_TEST=1
HERE=$(dirname "$0")
bash "$HERE/harden.sh"
bash "$HERE/install.sh"
bash "$HERE/install.sh" >/dev/null   # second run must keep keys/secrets and succeed
echo "  [OK]   install.sh is idempotent"
bash "$HERE/verify.sh"
