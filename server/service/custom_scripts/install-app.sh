#!/bin/sh
# CUSTOM: appcatalog. The Mac side of install-app.ps1 (see there): built into our Fleet
# server, run as root when an app of the catalog is installed on a Mac.
#   1. Downloads the .pkg from the Fleet server with the Fleet agent's own key, into a
#      folder only root can use.
#   2. Checks its SHA-256, and that macOS accepts its signature (pkgutil) and it is the
#      Developer ID the catalog expects.
#   3. Installs it (installer -pkg), and removes the downloaded file.
# Answers "FLEET-APP-INSTALL v1", "result: installed|failed", "reason: <keyword>".
# NOT TESTED ON A MAC YET.

# Fleet fills these in for every request.
# __REQUEST__

MARKER='FLEET-APP-INSTALL v1'
NODE_KEY_FILE='/opt/orbit/secret-orbit-node-key.txt'
CERT_FILE='/opt/orbit/fleet.pem'
WORK_DIR=''
SOURCE=''
URL_PROBLEM=''

finish() {
    # finish <result> [reason] [installer exit code]
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then rm -rf "$WORK_DIR"; fi
    echo "$MARKER"
    echo "install: $INSTALL_ID"
    echo "result: $1"
    if [ -n "$2" ]; then echo "reason: $2"; fi
    if [ -n "$3" ]; then echo "installer_exit: $3"; fi
    if [ -n "$SOURCE" ]; then echo "source: $SOURCE"; fi
    if [ -n "$URL_PROBLEM" ]; then echo "url_problem: $URL_PROBLEM"; fi
    if [ "$1" = "installed" ]; then exit 0; fi
    exit 1
}

AGENT_KEY=$(tr -d '[:space:]' < "$NODE_KEY_FILE" 2>/dev/null)
case "$AGENT_KEY" in
    ''|*[!A-Za-z0-9+/=_-]*) finish failed no_agent_key ;;
esac

umask 077
WORK_DIR=$(mktemp -d /var/root/fleet-install.XXXXXXXX 2>/dev/null) || WORK_DIR=''
if [ -z "$WORK_DIR" ]; then finish failed cannot_prepare; fi
PKG="$WORK_DIR/installer.pkg"

# pkg_signer puts who signed the package in FIRST and pkgutil's words in CHECK, or returns
# 1 (no signature) or 2 (a signature macOS does not accept). The first certificate pkgutil
# lists is the signer's: "    1. Developer ID Installer: Name (TEAM)".
pkg_signer() {
    FIRST=''
    CHECK=$(/usr/sbin/pkgutil --check-signature "$PKG" 2>&1)
    STATUS=$?
    case "$CHECK" in
        *'Status: no signature'*) return 1 ;;
    esac
    if [ "$STATUS" -ne 0 ]; then return 2; fi
    FIRST=$(printf '%s\n' "$CHECK" | /usr/bin/sed -n 's/^ *1\. //p' | /usr/bin/head -n 1)
    return 0
}

# 1. The vendor's link first. It gives the vendor's current version, so there is no
# SHA-256 to compare: the package must be signed, by who signed it when IT saved the link.
SOURCE_URL=$(printf '%s' "$SOURCE_URL_B64" | /usr/bin/base64 -D 2>/dev/null)
URL_SIGNER=$(printf '%s' "$URL_SIGNER_B64" | /usr/bin/base64 -D 2>/dev/null)
if [ -n "$SOURCE_URL" ]; then
    if ! /usr/bin/curl --silent --fail --location --max-time 1800 --proto '=https' --proto-redir '=https' \
        --output "$PKG" -- "$SOURCE_URL" 2>/dev/null || [ ! -s "$PKG" ]; then
        URL_PROBLEM=url_download_failed
    elif [ "$(/usr/bin/head -c 4 "$PKG")" != 'xar!' ]; then
        URL_PROBLEM=url_not_installer
    else
        pkg_signer
        case $? in
            0)
                # From a link, only a package signed with a Developer ID that Apple issued.
                case "$CHECK" in
                    *'Status: signed by a developer certificate issued by Apple'*)
                        if [ -z "$URL_SIGNER" ] || [ "$FIRST" != "$URL_SIGNER" ]; then URL_PROBLEM=url_signer_mismatch; fi ;;
                    *) URL_PROBLEM=url_signature_invalid ;;
                esac ;;
            1) URL_PROBLEM=url_not_signed ;;
            *) URL_PROBLEM=url_signature_invalid ;;
        esac
    fi
    if [ -z "$URL_PROBLEM" ]; then
        SOURCE=url
    else
        rm -f "$PKG"
        if [ -z "$HAS_FILE" ]; then finish failed "$URL_PROBLEM"; fi
    fi
fi

# 2. Else the file kept on the Fleet server.
if [ -z "$SOURCE" ]; then
SOURCE=file
# The agent's key goes in through standard input, so it is in no process list.
set -- --silent --show-error --fail --max-time 1800 --proto '=https,http' \
    --header 'Content-Type: application/json' --data @- --output "$PKG"
if [ -f "$CERT_FILE" ]; then set -- "$@" --cacert "$CERT_FILE"; fi
printf '{"orbit_node_key":"%s","install_id":%s}' "$AGENT_KEY" "$INSTALL_ID" |
    /usr/bin/curl "$@" "$SERVER_URL/api/fleet/orbit/custom/app_installer" 2>/dev/null
STATUS=$?
if [ "$STATUS" -eq 22 ]; then finish failed download_refused; fi
if [ "$STATUS" -ne 0 ] || [ ! -s "$PKG" ]; then finish failed download_failed; fi

HASH=$(/usr/bin/shasum -a 256 "$PKG" | /usr/bin/awk '{print $1}')
if [ "$HASH" != "$SHA256" ]; then finish failed hash_mismatch; fi

SIGNER=$(printf '%s' "$SIGNER_B64" | /usr/bin/base64 -D 2>/dev/null)
if [ -n "$SIGNER" ]; then
    pkg_signer
    case $? in
        0) if [ "$FIRST" != "$SIGNER" ]; then finish failed signer_mismatch; fi ;;
        1) finish failed not_signed ;;
        *) finish failed signature_invalid ;;
    esac
fi
fi

/usr/sbin/installer -pkg "$PKG" -target / >/dev/null 2>&1
STATUS=$?
if [ "$STATUS" -eq 0 ]; then finish installed '' 0; fi
finish failed installer_failed "$STATUS"
