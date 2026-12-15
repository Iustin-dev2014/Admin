#!/bin/sh
set -eu
# Keep Nextcloud on a loopback-only non-conflicting port behind the UMN TLS proxy.
sed -i 's/^Listen 80$/Listen 8081/' /etc/apache2/ports.conf
sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8081>/' /etc/apache2/sites-enabled/000-default.conf
