# $1 is 0 on erase, 1 on upgrade.
if [ "$1" = "0" ]; then
  systemctl disable --now farfieldd.service >/dev/null 2>&1 || true
fi
