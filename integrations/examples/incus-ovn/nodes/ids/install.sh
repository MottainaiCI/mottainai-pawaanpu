#!/bin/bash
# Configures Suricata on a node, after the installation of the package.
cd "$(dirname "$0")"
. ../env
home='"[10.20.0.0/16,192.0.2.0/24,198.51.100.0/24]"'
c=/etc/suricata/suricata.yaml
sed -i "s#^\( *HOME_NET: \)\"\[192.168.0.0/16.*#\1$home#" $c
grep -q '^include: cluster.yaml' $c || echo 'include: cluster.yaml' >> $c
install -g suricata -m 0640 cluster.yaml /etc/suricata/
install -o suricata -g suricata -m 0640 cluster.rules /var/lib/suricata/rules/
# Without the public rules the file must exist.
[ -e /var/lib/suricata/rules/suricata.rules ] || install -o suricata -g suricata -m 0640 /dev/null /var/lib/suricata/rules/suricata.rules
grep -q '^rc_need' /etc/conf.d/suricata || echo 'rc_need="netif.ids0 netif.ids1"' >> /etc/conf.d/suricata
service suricata
