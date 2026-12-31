#!/bin/sh
# Installs or updates mottainai-pawaanpu on the machine where it runs, as root.
# The compose projects copy it with the files of the node in a private directory:
#   config.yml ca.crt server.crt server.key
#   and, without the packages of Anise: mottainai-pawaanpu pawaanpuctl services/
set -e
umask 077
cd "$(dirname "$0")"
name=mottainai-pawaanpu etc=/etc/mottainai-pawaanpu
[ "$(id -u)" = 0 ] || { echo "install.sh: run it as root" >&2; exit 1; }

# The programs: those of the project, or the packages.
if [ -e $name ]; then
	chmod 0755 $name
	# An error in the new configuration must not stop the daemon in use.
	./$name print -c config.yml > /dev/null
	install -m 0755 $name pawaanpuctl /usr/bin/
	if [ -d /run/systemd/system ]; then
		install -m 0644 services/$name.service /etc/systemd/system/
	else
		install -m 0755 services/$name.initd /etc/init.d/$name
		[ -e /etc/conf.d/$name ] || install -m 0644 services/$name.confd /etc/conf.d/$name
	fi
else
	anise repo update
	anise install -y dev-util/mottainai-pawaanpu dev-util/pawaanpuctl
	$name print -c config.yml > /dev/null
fi

# The user of the commands without isolation.
if ! id $name > /dev/null 2>&1; then
	if command -v useradd > /dev/null; then
		useradd --system --shell /sbin/nologin $name
	else
		addgroup -S $name
		adduser -S -D -H -G $name -s /sbin/nologin $name
	fi
fi

install -d -m 0755 $etc
install -d -m 0700 $etc/tls
install -m 0600 config.yml $etc/config.yml
install -m 0644 ca.crt server.crt $etc/tls/
install -m 0600 server.key $etc/tls/server.key

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl -q enable $name
	systemctl restart $name
else
	rc-update -q add $name default
	rc-service $name restart
fi

# Ready when it answers on its local socket.
for i in $(seq 30); do
	if pawaanpuctl health > /dev/null 2>&1; then
		echo "$name is ready on $(hostname)"
		# The key of the server and the programs aren't needed here any more.
		rm -rf "$PWD"
		exit 0
	fi
	sleep 1
done
echo "$name doesn't answer: read its log" >&2
exit 1
