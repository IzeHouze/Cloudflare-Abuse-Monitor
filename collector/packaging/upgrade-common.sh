
# Shared Cloudflare Abuse Monitor upgrade functions.
# Embedded into Debian maintainer scripts at build time.

STATE_DIR="/var/lib/cloudflare-abuse-monitor"
GUARD_FILE="$STATE_DIR/upgrade-state"
TIMER_STATE_FILE="$STATE_DIR/timer-state"

DROPIN_DIR="/etc/systemd/system/cloudflare-events.service.d"
DROPIN_FILE="$DROPIN_DIR/90-package-upgrade.conf"

TIMER="cloudflare-events.timer"
SERVICE="cloudflare-events.service"


systemd_running()
{
    [ -d /run/systemd/system ]
}


prepare_state_directory()
{
    if [ -L "$STATE_DIR" ]; then
        echo "ERROR: Upgrade state directory is a symbolic link." >&2
        return 1
    fi

    install -d -o root -g root -m 700 "$STATE_DIR"
}


save_timer_state()
{
    prepare_state_directory || return 1

    # Preserve the original state during upgrade retries.
    if [ -f "$TIMER_STATE_FILE" ]; then
        return 0
    fi

    TIMER_STATE=$(systemctl show \
        --property=ActiveState --value "$TIMER") || return 1

    case "$TIMER_STATE" in
        active|activating|reloading)
            TIMER_STATE="active"
            ;;

        inactive|failed|deactivating)
            TIMER_STATE="inactive"
            ;;

        *)
            echo "ERROR: Unknown timer state: $TIMER_STATE" >&2
            return 1
            ;;
    esac

    TEMP_STATE=$(mktemp "$STATE_DIR/timer-state.XXXXXX") || return 1

    printf '%s\n' "$TIMER_STATE" > "$TEMP_STATE" || return 1

    mv -f "$TEMP_STATE" "$TIMER_STATE_FILE" || return 1
}


install_upgrade_guard()
{
    prepare_state_directory || return 1

    if [ -L "$DROPIN_DIR" ]; then
        echo "ERROR: Systemd drop-in directory is a symbolic link." >&2
        return 1
    fi

    install -d -o root -g root -m 755 "$DROPIN_DIR" || return 1

    if [ -L "$DROPIN_FILE" ]; then
        echo "ERROR: Upgrade drop-in is a symbolic link." >&2
        return 1
    fi

    EXPECTED_DROPIN=$(printf '%s\n' \
        '[Unit]' \
        "ConditionPathExists=!$GUARD_FILE")

    if [ -e "$DROPIN_FILE" ]; then

        if [ ! -f "$DROPIN_FILE" ]; then
            echo "ERROR: Unexpected upgrade drop-in file type." >&2
            return 1
        fi

        EXISTING_DROPIN=$(cat "$DROPIN_FILE") || return 1

        if [ "$EXISTING_DROPIN" != "$EXPECTED_DROPIN" ]; then
            echo "ERROR: Conflicting systemd drop-in exists." >&2
            return 1
        fi

    else

        TEMP_DROPIN=$(mktemp "$DROPIN_DIR/.upgrade.XXXXXX") || return 1

        printf '%s\n' "$EXPECTED_DROPIN" > "$TEMP_DROPIN" || return 1

        chmod 644 "$TEMP_DROPIN" || return 1

        mv -f "$TEMP_DROPIN" "$DROPIN_FILE" || return 1

    fi

    if [ -L "$GUARD_FILE" ]; then
        echo "ERROR: Upgrade guard is a symbolic link." >&2
        return 1
    fi

    touch "$GUARD_FILE" || return 1

    chmod 600 "$GUARD_FILE" || return 1
}


suspend_collection()
{
    if ! systemd_running; then
        echo "Systemd not running; service suspension skipped."
        return 0
    fi

    echo "Preparing persistent upgrade protection..."

    save_timer_state || return 1

    install_upgrade_guard || return 1

    systemctl daemon-reload || return 1

    systemctl stop "$TIMER" || return 1

    systemctl stop "$SERVICE" || return 1

    echo "Scheduled collection suspended."
}


remove_upgrade_guard()
{
    if [ -L "$STATE_DIR" ] || [ -L "$DROPIN_DIR" ]; then
        echo "ERROR: Unexpected symbolic link during cleanup." >&2
        return 1
    fi

    if [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ]; then

        EXPECTED_DROPIN=$(printf '%s\n' \
            '[Unit]' \
            "ConditionPathExists=!$GUARD_FILE")

        if [ -L "$DROPIN_FILE" ] || [ ! -f "$DROPIN_FILE" ]; then
            echo "ERROR: Unexpected upgrade drop-in file type." >&2
            return 1
        fi

        EXISTING_DROPIN=$(cat "$DROPIN_FILE") || return 1

        if [ "$EXISTING_DROPIN" != "$EXPECTED_DROPIN" ]; then
            echo "ERROR: Refusing to remove modified drop-in." >&2
            return 1
        fi

        rm -f "$DROPIN_FILE" || return 1

    fi

    rmdir "$DROPIN_DIR" 2>/dev/null || true

    rm -f "$GUARD_FILE" || return 1
}


restore_collection()
{
    if [ ! -f "$TIMER_STATE_FILE" ]; then
        return 0
    fi

    if ! systemd_running; then
        echo "Systemd not running; restoration deferred."
        return 0
    fi

    TIMER_STATE=$(cat "$TIMER_STATE_FILE") || return 1

    case "$TIMER_STATE" in
        active|inactive)
            ;;

        *)
            echo "ERROR: Invalid saved timer state." >&2
            return 1
            ;;
    esac

    remove_upgrade_guard || return 1

    systemctl daemon-reload || return 1

    case "$TIMER_STATE" in
        active)

            echo "Restoring collection timer..."

            systemctl start "$TIMER" || return 1

            echo "Collection timer restored."
            ;;

        inactive)

            systemctl stop "$TIMER" || return 1

            echo "Collection timer remains inactive."
            ;;
    esac

    rm -f "$TIMER_STATE_FILE" || return 1

    rmdir "$STATE_DIR" 2>/dev/null || true
}
