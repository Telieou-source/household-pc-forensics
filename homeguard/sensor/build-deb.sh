#!/bin/sh
# Builds the sensor package (any processor type) into dist/. Needs dpkg-deb.
set -eu
cd "$(dirname "$0")/.."
V=$(node -p "require('./package.json').version"); D=$(mktemp -d); trap 'rm -rf -- "${D:?}"' EXIT
mkdir -p "$D/DEBIAN" "$D/usr/lib/homeguard-sensor/server" "$D/usr/bin" "$D/lib/systemd/system" "$D/usr/share/doc/homeguard-sensor" dist
cp sensor/sensor.js "$D/usr/lib/homeguard-sensor/"; cp server/ids.js server/link.js server/rules.js server/rules-unix.js "$D/usr/lib/homeguard-sensor/server/"
cp sensor/homeguard-sensor.service "$D/lib/systemd/system/"
printf '#!/bin/sh\nexec /usr/bin/node /usr/lib/homeguard-sensor/sensor.js "$@"\n' > "$D/usr/bin/homeguard-sensor"
cat > "$D/DEBIAN/control" <<C
Package: homeguard-sensor
Version: $V
Architecture: all
Maintainer: Telieou-source <Telieou-source@users.noreply.github.com>
Depends: nodejs (>= 18), suricata, adduser, iproute2
Section: net
Priority: optional
Homepage: https://github.com/Telieou-source/household-pc-forensics
Description: HomeGuard network sensor
 Runs Suricata on a mirror port and shares alerts with the HomeGuard app.
C
cat > "$D/DEBIAN/postinst" <<'C'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  id homeguard-sensor >/dev/null 2>&1 || adduser --system --group --no-create-home --home /var/lib/homeguard-sensor homeguard-sensor >/dev/null
  if [ -d /run/systemd/system ]; then systemctl daemon-reload; if [ -n "$2" ]; then systemctl try-restart homeguard-sensor.service || true; fi; fi
  [ -e /etc/homeguard-sensor.conf ] || echo "Next: sudo homeguard-sensor setup"
fi
C
cat > "$D/DEBIAN/prerm" <<'C'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then systemctl disable --now homeguard-sensor.service || true; fi
C
cat > "$D/DEBIAN/postrm" <<'C'
#!/bin/sh
set -e
if [ "$1" = purge ]; then rm -rf /var/lib/homeguard-sensor; rm -f /etc/homeguard-sensor.conf; fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
C
find "$D" -type d -exec chmod 755 {} +; find "$D" -type f -exec chmod 644 {} +; chmod 755 "$D/DEBIAN/postinst" "$D/DEBIAN/prerm" "$D/DEBIAN/postrm" "$D/usr/bin/homeguard-sensor"
dpkg-deb --root-owner-group -b "$D" "dist/homeguard-sensor-$V-all.deb"
