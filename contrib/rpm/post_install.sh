systemd-sysusers farfield.conf >/dev/null 2>&1 || getent group farfield >/dev/null || groupadd --system farfield
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl try-restart farfieldd.service >/dev/null 2>&1 || true
