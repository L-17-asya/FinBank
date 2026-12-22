#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update -y
sudo apt-get install -y python3-pip python3-venv nginx git

cd /opt/logsight/backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install gunicorn

echo "Start backend with:"
echo "  gunicorn -w 2 -b 0.0.0.0:5000 app:app"
