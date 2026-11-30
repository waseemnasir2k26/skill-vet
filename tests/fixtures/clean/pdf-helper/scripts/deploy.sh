#!/bin/bash
set -euo pipefail
chmod +x ./bin/run
curl -s -H "Authorization: Bearer $VERCEL_TOKEN" https://api.vercel.com/v9/projects > projects.json
echo "ssh config lives in ~/.ssh/config, do not read private keys"
