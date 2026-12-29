#!/bin/sh
# Takes administrator rights away from the person who is signed in at the Mac. Their
# account, files and password stay as they are. IT runs it by hand, once per device.
# Runs as root (Fleet script).

account=$(/usr/bin/stat -f %Su /dev/console)
case "$account" in
  '' | root | loginwindow | _mbsetupuser)
    echo 'ERROR: nobody is signed in at the device. Nothing was changed.'
    exit 1
    ;;
esac

is_admin() { /usr/sbin/dseditgroup -o checkmember -m "$account" admin >/dev/null 2>&1; }

if ! is_admin; then
  echo "Nothing to do: $account is not an administrator."
  exit 0
fi
/usr/sbin/dseditgroup -o edit -d "$account" -t user admin
if is_admin; then
  echo "ERROR: $account is still an administrator."
  exit 1
fi
echo "$account is not an administrator any more, from the next sign-in on."
