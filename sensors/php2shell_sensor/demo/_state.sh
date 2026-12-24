#!/bin/bash
# Shared state-snapshot library sourced by deploy-detect.sh, deploy-block.sh,
# stop.sh, start.sh, and restore.sh.  Snapshots the target's pre-demo state
# ONCE on first call; subsequent calls see an existing snapshot and leave it
# alone.  restore.sh reads the snapshot to put everything back.
#
# What we snapshot:
#   - Current active state of every ai-counter-sec-*.service unit (so we know
#     whether each was installed before the demo or added during it).
#   - Which ExecStart lines each unit had, so we can distinguish "was running
#     in detect mode" from "was running in block mode".
#   - /etc/php/8.3/apache2/php.ini memory_limit (the demo needs 16M for the
#     trigger-OOM OOM to fire; prod baseline is 128M).
#   - A sentinel marker so restore.sh refuses to run if no demo ever ran.
#
# Usage:
#   . _state.sh
#   snapshot_once        # idempotent; no-op if already snapshotted
#   tune_webapp_for_demo # memory_limit=16M + ensure post_max_size big enough
#   restore_state        # (called only from restore.sh)

SNAPSHOT_DIR="/var/lib/ai-counter-sec/php2shell-demo-snapshot"
SNAPSHOT_FILE="${SNAPSHOT_DIR}/snapshot.env"
PHP_INI_BACKUP="${SNAPSHOT_DIR}/php.ini.pre-demo"

# Resolve the active php.ini for Apache mod_php — version varies with install.
_php_ini_path() {
    # Prefer the one actually loaded by the running Apache worker.
    local p
    for p in /etc/php/*/apache2/php.ini; do
        [[ -f "$p" ]] && { echo "$p"; return 0; }
    done
    echo "/etc/php/8.3/apache2/php.ini"  # fallback
}

snapshot_once() {
    if [[ -f "$SNAPSHOT_FILE" ]]; then
        echo "[state] snapshot already exists at $SNAPSHOT_FILE (demo already in progress)"
        return 0
    fi
    mkdir -p "$SNAPSHOT_DIR"
    echo "[state] capturing pre-demo state to $SNAPSHOT_DIR"

    {
        echo "# pre-demo snapshot taken $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "SNAPSHOT_TAKEN_AT=\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\""
        # Per-sensor state: active? installed? mode?
        for s in rce-sensor egress-sensor php-sensor php2shell-sensor; do
            local unit="ai-counter-sec-${s}.service"
            local active installed mode_flag
            # NB: systemctl is-active prints the state AND returns non-zero when inactive.
            # Under `set -eu` that non-zero would abort; `|| true` protects the capture.
            active="$(systemctl is-active "$unit" 2>/dev/null || true)"
            [[ -z "$active" ]] && active="inactive"
            if [[ -f "/etc/systemd/system/${unit}" ]]; then installed=1; else installed=0; fi
            # Mode info — grep ExecStart for the mitigation flags that distinguish detect/block.
            mode_flag=""
            if [[ "$installed" == "1" ]]; then
                if grep -q -- "--mitigate-oom-bailout" "/etc/systemd/system/${unit}" 2>/dev/null; then
                    mode_flag="mitigate"
                elif grep -q -- "--mode block" "/etc/systemd/system/${unit}" 2>/dev/null; then
                    mode_flag="block"
                else
                    mode_flag="detect"
                fi
            fi
            local pfx="STATE_${s//-/_}"
            echo "${pfx}_ACTIVE=\"${active}\""
            echo "${pfx}_INSTALLED=\"${installed}\""
            echo "${pfx}_MODE=\"${mode_flag}\""
        done
        # Record the php.ini path we care about (for restore's sed target).
        local ini
        ini="$(_php_ini_path)"
        echo "PHP_INI_PATH=\"${ini}\""
    } > "$SNAPSHOT_FILE"

    # Backup php.ini itself — simpler + safer than parsing sed changes.
    cp -a "$(_php_ini_path)" "$PHP_INI_BACKUP"
    echo "[state] snapshot complete"
}

tune_webapp_for_demo() {
    local ini
    ini="$(_php_ini_path)"
    echo "[state] tuning ${ini} for demo (memory_limit=16M, post/upload=64M)"
    sed -i 's/^memory_limit = .*/memory_limit = 16M/'                "$ini"
    sed -i 's/^post_max_size = .*/post_max_size = 64M/'              "$ini"
    sed -i 's/^upload_max_filesize = .*/upload_max_filesize = 64M/'  "$ini"
    # Apache2 service name differs across distros; prefer apache2, fall back.
    systemctl restart apache2 2>/dev/null || systemctl restart httpd 2>/dev/null || true
}

restore_state() {
    if [[ ! -f "$SNAPSHOT_FILE" ]]; then
        echo "[restore] no snapshot at $SNAPSHOT_FILE — nothing to restore"
        return 1
    fi
    # shellcheck disable=SC1090
    . "$SNAPSHOT_FILE"

    # 1. Restore php.ini.
    if [[ -f "$PHP_INI_BACKUP" && -n "${PHP_INI_PATH:-}" ]]; then
        echo "[restore] restoring $PHP_INI_PATH from backup"
        cp -a "$PHP_INI_BACKUP" "$PHP_INI_PATH"
        systemctl restart apache2 2>/dev/null || systemctl restart httpd 2>/dev/null || true
    fi

    # 2. Restore each sensor to its pre-demo state.
    local sensors_dir="/tmp/ai-counter-sec-sensors"
    [[ -d "$sensors_dir" ]] || sensors_dir="/opt/ai-counter-sec/sensors-src"
    for s in rce-sensor egress-sensor php-sensor php2shell-sensor; do
        local unit="ai-counter-sec-${s}.service"
        local pfx="STATE_${s//-/_}"
        local var_inst="${pfx}_INSTALLED"
        local var_actv="${pfx}_ACTIVE"
        local var_mode="${pfx}_MODE"
        local was_installed="${!var_inst:-0}"
        local was_active="${!var_actv:-inactive}"
        local mode="${!var_mode:-detect}"

        if [[ "$was_installed" == "0" ]]; then
            echo "[restore] ${s}: was NOT installed pre-demo — uninstalling"
            systemctl stop   "$unit" 2>/dev/null || true
            systemctl disable "$unit" 2>/dev/null || true
            rm -f "/etc/systemd/system/${unit}"
            rm -rf "/etc/systemd/system/${unit}.d"
            rm -f "/opt/ai-counter-sec/${s//-/_}" \
                  "/opt/ai-counter-sec/${s//-/_}.bpf.o"
        else
            echo "[restore] ${s}: was installed in '${mode}' mode — reinstalling that mode"
            case "$s" in
                php-sensor)
                    if [[ "$mode" == "mitigate" ]]; then
                        PHP_SENSOR_MITIGATE_OOM_BAILOUT=1 bash "${sensors_dir}/install.sh" php_sensor >/dev/null 2>&1 || true
                    else
                        PHP_SENSOR_MITIGATE_OOM_BAILOUT=0 bash "${sensors_dir}/install.sh" php_sensor >/dev/null 2>&1 || true
                    fi
                    ;;
                php2shell-sensor)
                    PHP2SHELL_SENSOR_MODE="${mode:-detect}" bash "${sensors_dir}/install.sh" php2shell_sensor >/dev/null 2>&1 || true
                    ;;
                rce-sensor|egress-sensor)
                    bash "${sensors_dir}/install.sh" "${s//-/_}" >/dev/null 2>&1 || true
                    ;;
            esac
            if [[ "$was_active" != "active" ]]; then
                systemctl stop "$unit" 2>/dev/null || true
            fi
        fi
    done

    systemctl daemon-reload 2>/dev/null || true
    echo "[restore] state restored"
    rm -f "$SNAPSHOT_FILE" "$PHP_INI_BACKUP"
    rmdir "$SNAPSHOT_DIR" 2>/dev/null || true
}

# Expand an optional caller-supplied sensor list:
#   - No args                  → ALL_SENSORS
#   - One or more names/aliases → map aliases to canonical; reject unknowns
# Aliases: rce, egress, php, php2shell (==php2s).
ALL_SENSORS="rce_sensor egress_sensor php_sensor php2shell_sensor"

expand_sensor_list() {
    if [[ $# -eq 0 ]]; then
        echo "$ALL_SENSORS"
        return 0
    fi
    local out=""
    local s c
    for s in "$@"; do
        case "$s" in
            rce|rce_sensor)                 c="rce_sensor" ;;
            egress|egress_sensor)           c="egress_sensor" ;;
            php|php_sensor)                 c="php_sensor" ;;
            php2s|php2shell|php2shell_sensor) c="php2shell_sensor" ;;
            *)
                echo "[sensor-list] ERROR: unknown sensor '${s}'." 1>&2
                echo "[sensor-list]   valid: rce | egress | php | php2shell  (or the full _sensor names)" 1>&2
                return 2 ;;
        esac
        out="${out} ${c}"
    done
    echo "${out# }"
}

# Resolve the sensor source dir the demo scripts will use.  Checks (in order):
#   1. /opt/ai-counter-sec/sensors-src  — persisted by install.sh after any
#      install run (survives setup_target.sh's /tmp sweep).
#   2. /tmp/ai-counter-sec-sensors      — fresh upload from simulate.sh.
#   3. The in-tree sibling (if this script was run from the repo itself).
resolve_sensors_dir() {
    local candidates=(
        "/opt/ai-counter-sec/sensors-src"
        "/tmp/ai-counter-sec-sensors"
        "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." 2>/dev/null && pwd)"
    )
    for c in "${candidates[@]}"; do
        [[ -n "$c" && -f "${c}/install.sh" ]] && { echo "$c"; return 0; }
    done
    echo "" ; return 1
}
