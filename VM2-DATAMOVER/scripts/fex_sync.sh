#!/bin/bash
while true; do
    python3 /usr/local/bin/seed_metadata.py >> /var/log/fex-sync.log 2>&1
    sleep 60
done
