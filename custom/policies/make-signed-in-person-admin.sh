#!/bin/sh
# Makes the person who is signed in at the Mac an administrator of it. For a device whose
# group may have admin rights (engineering, say); IT runs it by hand, once per device.
# Runs as root (Fleet script).

account=$(/usr/bin/stat -f %Su /dev/console)
case "$account" in
  '' | root | loginwindow | _mbsetupuser)
    echo 'ERROR: nobody is signed in at the device. Nothing was changed.'
    exit 1
    ;;
esac

is_admin() { /usr/sbin/dseditgroup -o checkmember -m "$account" admin >/dev/null 2>&1; }

if is_admin; then
  echo "Nothing to do: $account is an administrator already."
  exit 0
fi
/usr/sbin/dseditgroup -o edit -a "$account" -t user admin
if ! is_admin; then
  echo "ERROR: $account could not be made an administrator."
  exit 1
fi
echo "$account is an administrator now, from the next sign-in on."
