#!/usr/bin/env bash
# Phase 1 ADB 조회 요약 (P1-02~P1-14, P1-19). 조회 명령만 실행하고 원문 대신 종료 코드·줄 수·형식만 출력.
# 사용: scripts/p1_adb_summary.sh <serial 또는 ip:port>   (사용자가 세션 밖 터미널에서 실행)
set -u
S="${1:?serial 필요}"
[[ "$S" =~ ^[A-Za-z0-9._:-]{1,64}$ ]] || { echo "invalid serial"; exit 2; }
ADB="${ADB:-$HOME/HackNyangLab/tools/platform-tools/adb}"
PKG_RE='^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$'

r() { LAST=$(timeout 60 "$ADB" -s "$S" shell "$@" 2>&1); local rc=$?
      printf '%-52s rc=%s lines=%s\n' "$*" "$rc" "$(printf '%s' "$LAST" | grep -c '')"; }

echo "state: $("$ADB" -s "$S" get-state 2>&1)"
for p in ro.product.manufacturer ro.build.version.release ro.build.version.sdk ro.build.version.security_patch ro.product.cpu.abi ro.build.type; do
  printf '%s=%s\n' "$p" "$(timeout 15 "$ADB" -s "$S" shell getprop "$p" 2>&1)"   # 모델·시리얼은 출력하지 않음
done
r pm list packages -3 -i; echo "  user_apps=$(printf '%s\n' "$LAST" | grep -c '^package:') installers: $(printf '%s\n' "$LAST" | sed -nE 's/.*installer=(.*)/\1/p' | sort | uniq -c | tr '\n' ' ')"
r pm list packages -s;    echo "  system_apps=$(printf '%s\n' "$LAST" | grep -c '^package:')"
r pm list packages -f;    echo "  path_format_ok=$(printf '%s\n' "$LAST" | grep -cE '^package:/.+\.apk=')"
r settings get secure enabled_accessibility_services;  echo "  accessibility_count=$(printf '%s' "$LAST" | tr ':' '\n' | grep -c /) raw_is_null=$([ "$LAST" = null ] && echo yes || echo no)"
r settings get secure enabled_notification_listeners;  echo "  notif_listener_count=$(printf '%s' "$LAST" | tr ':' '\n' | grep -c /)"
r dumpsys device_policy;  echo "  admin_lines=$(printf '%s\n' "$LAST" | grep -cE '^\s+admin=|ComponentInfo\{')"
P=$(timeout 15 "$ADB" -s "$S" shell settings get secure enabled_notification_listeners | cut -d: -f1 | cut -d/ -f1 | tr -d '\r')
if [[ "$P" =~ $PKG_RE ]]; then LAST=$(timeout 60 "$ADB" -s "$S" shell dumpsys package "$P" 2>&1); printf "%-52s rc=%s lines=%s\n" "dumpsys package <pkg>" "$?" "$(printf "%s" "$LAST" | grep -c "")"; echo "  granted_true=$(printf '%s\n' "$LAST" | grep -c 'granted=true')"; else echo "dumpsys package: skipped (no valid package)"; fi
r ps -A;                  echo "  header_ok=$(printf '%s\n' "$LAST" | head -1 | grep -c 'PID')"
r ls -la /data/local/tmp; echo "  tmp_entries=$(printf '%s\n' "$LAST" | sed 1d | awk '{print $NF}' | grep -cvE '^\.\.?$')"
