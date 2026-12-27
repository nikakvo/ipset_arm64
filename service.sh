#!/system/bin/sh
# service.sh - ipset-arm64 watchdog.
#
# Waits until netd has set up the firewall (netd flushes the built-in
# chains when it starts, which would remove anything added before it),
# applies the module's rules, then keeps them what they should be:
#
#   - settings.conf changed (WebUI, ctl.sh, a hand edit)  -> apply
#   - a pause ran out                                     -> apply
#   - a managed set disappeared                           -> rebuild it
#   - the module's chains or jumps changed (netd restart,
#     another firewall app, a manual iptables command)    -> repair
#
# It sleeps until something happens (up to r18 it checked all of this every
# 10 s). Every event is a line in one FIFO, and the loop waits in a single
# "read" on it (a shell builtin, no program runs):
#   inotifyd   settings.conf, the list files on the sdcard, the lock file
#              every iptables command opens (our rules may have been changed),
#              the configuration of DNSCrypt Proxy, the tunnels and the
#              status of WG Shield
#   ctl.sh     "wake" whenever it has changed something (lock_release)
# After an iptables command only a quick look compares the module's rules
# (one iptables-save per family); everything else is checked when its own
# event comes, and all of it every FULL s to be safe. The sets themselves
# report nothing: one "ipset list -t" every SETS_EVERY s compares them. Where the events do
# not work, all of it every TICK s as before.
#
# Every check that may act runs under the module lock, so the watchdog never
# acts in the middle of a change made by ctl.sh, and never on a state that
# is seconds old. The result is published to $RUN/health for ctl.sh
# poll/status and the WebUI.

MODDIR=${0%/*}
if [ ! -f "$MODDIR/sh/common.sh" ]; then
  echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] sh/common.sh missing - reflash the module" >> /data/adb/ipset_arm64_data/ipset.log
  exit 1
fi
# shellcheck source=/dev/null
. "$MODDIR/sh/common.sh"
# shellcheck disable=SC2034  # read by lock_release: no "wake" to ourselves
IS_WATCHDOG=1

mkdir -p "$DATA" "$RUN"
load_settings

TICK=10
NETD_WAIT=90
AUTO_EVERY=60       # seconds between checks for due list updates, at least
AUTO_BOOT_DELAY=120 # seconds after start before the first automatic update
SETS_EVERY=15       # seconds between two looks at the sets
FULL=${IPSA_FULL:-900}     # s: check everything although nothing was reported
NEVER=2000000000           # mksh counts in 32 bits
XTLOCK="${IPSA_XTLOCK:-/system/etc/xtables.lock}"
[ -f "$XTLOCK" ] || XTLOCK=""
TAB=$(printf '\t')

renice -n 10 -p $$ >/dev/null 2>&1

# ── Single instance ──────────────────────────────────────────────────────────
MYPID=$$
first_line "$WATCHDOG_PIDFILE"; _old=$FL
if [ "$_old" != "$MYPID" ] && is_service "$_old" "$MODULE_ID"; then
  kill "$_old" 2>/dev/null
  _w=0
  while [ "$_w" -lt 25 ] && is_service "$_old" "$MODULE_ID"; do sleep 0.2 2>/dev/null || sleep 1; _w=$((_w + 1)); done
  is_service "$_old" "$MODULE_ID" && kill -9 "$_old" 2>/dev/null
fi
unset _old _w
echo "$MYPID" > "$WATCHDOG_PIDFILE"

mono_set
STARTED=$NOW
REPAIRS=0
LAST_REPAIR="none"
LAST_REPAIR_AT=0
RETRY_DELAY4=30; RETRY_AT4=0
RETRY_DELAY6=30; RETRY_AT6=0
H_STATE="starting"
LAST_STATUS=""

if [ -z "$IPSET" ] || ! "$IPSET" --version >/dev/null 2>&1; then
  bootlog "service: ipset binary not runnable - watchdog not started"
  log_error "watchdog: ipset binary not runnable, nothing is enforced"
  set_module_status "⚠️ ipset binary not runnable"
  exit 1
fi
if [ -z "$IPT4" ] || [ -z "$RST4" ]; then
  bootlog "service: iptables / iptables-restore not found - watchdog not started"
  log_error "watchdog: iptables or iptables-restore not found, nothing is enforced"
  set_module_status "⚠️ iptables-restore not found"
  exit 1
fi

# ── State published to $HEALTH_FILE ──────────────────────────────────────────
# The family results in F4 / F6 (ok | ok-drop | off | unavailable |
# error:<reason> | unknown), read without forks. Re-read after every apply
# and at every check (ctl.sh can change them).
fam_read() {
  F4=unknown; F6=unknown
  read -r F4 2>/dev/null < "$RUN/fam4"
  read -r F6 2>/dev/null < "$RUN/fam6"
  return 0
}

compute_state() {
  fam_read
  if [ "$ENABLED" != "1" ]; then H_STATE=disabled; return; fi
  if is_paused; then H_STATE=paused; return; fi
  case "$F4" in ok | ok-drop) : ;; *) H_STATE=error; return ;; esac
  case "$F6" in
    ok | ok-drop) H_STATE=protected ;;
    off) if [ "$IPV6" = "1" ]; then H_STATE=partial; else H_STATE=protected; fi ;;
    *) H_STATE=partial ;;
  esac
}

write_health() {
  {
    echo "state=$H_STATE"
    echo "ipv4=$F4"
    echo "ipv6=$F6"
    echo "repairs=$REPAIRS"
    echo "last_repair=$LAST_REPAIR"
    echo "last_repair_at=$LAST_REPAIR_AT"
    echo "watchdog_started=$STARTED"
    echo "clock=monotonic"
    echo "tick_at=$NOW"
  } > "$HEALTH_FILE.tmp" 2>/dev/null && mv -f "$HEALTH_FILE.tmp" "$HEALTH_FILE"
}

fam_label() { # -> FLB
  FLB=""
  case "$F4" in ok | ok-drop) FLB="IPv4" ;; esac
  case "$F6" in ok | ok-drop) FLB="${FLB:+$FLB + }IPv6" ;; esac
  FLB=${FLB:-none}
}

update_module_status() {
  fam_label
  case "$H_STATE" in
    protected) _us="✅ Protected ($FLB)" ;;
    partial)   _us="⚠️ Partly protected ($FLB)" ;;
    paused)    _us="⏸️ Paused" ;;
    disabled)  _us="⭕ Switched off" ;;
    *)         _us="❌ Not enforcing - open the WebUI" ;;
  esac
  if [ "$_us" != "$LAST_STATUS" ]; then
    set_module_status "$_us"
    LAST_STATUS=$_us
  fi
  unset _us
}

# After an apply that left a family in error, re-check that family with a
# growing delay (30 s ... 1 h); the other family is still watched as usual.
# A settings change always retries at once.
after_apply() {
  compute_state
  for _aa_f in 4 6; do
    if [ "$_aa_f" = "4" ]; then _aa_d=$RETRY_DELAY4; _aa_s=$F4; else _aa_d=$RETRY_DELAY6; _aa_s=$F6; fi
    case "$_aa_s" in
      error*)
        _aa_at=$(( $(mono_now) + _aa_d ))
        _aa_d=$((_aa_d * 2)); [ "$_aa_d" -gt 3600 ] && _aa_d=3600
        ;;
      *) _aa_at=0; _aa_d=30 ;;
    esac
    if [ "$_aa_f" = "4" ]; then RETRY_AT4=$_aa_at; RETRY_DELAY4=$_aa_d
    else RETRY_AT6=$_aa_at; RETRY_DELAY6=$_aa_d; fi
  done
  unset _aa_f _aa_d _aa_at _aa_s
}

# What (if anything) needs work. Called with the lock held, in the watchdog
# itself (not in a subshell): the answer goes to WC, "<kind> <family|all>
# <reason>" or empty; kind = config (expected), sync (only the addresses kept
# reachable for DNSCrypt Proxy / WG Shield), retry (a family that failed, on
# its backoff schedule; logged only if the error changes) or repair (changed
# from outside).
# (Space, not "|": mksh treats | in ${x%%pattern} as alternation.)
what_changed() {
  WC=""
  # One "ipset list -t" (headers of every set, no entries) answers both
  # questions below: which sets exist, and whether a source set is linked
  # (References > 0: only ipsa_out<f> / ipsa_in<f> hold a source set -
  # ipctl.sh refuses rules on ipsa_* sets).
  # It comes first: when ipset cannot run or the kernel refuses (the second
  # before a shutdown, before any shutdown property is set), nothing can be
  # concluded and nothing may be rebuilt - look again a little later.
  if ! _wc_t=$("$IPSET" list -t 2>/dev/null); then
    unset _wc_t; at_most LOOK_AT $((NOW + TICK)); return
  fi
  CS=$(conf_stamp)
  first_line "$APPLIED_CONF_MTIME"
  if [ "$CS" != "$FL" ]; then
    WC="config all settings changed"; return
  fi
  if [ -f "$PAUSE_FILE" ] && [ "$(pause_left)" -eq 0 ]; then
    rm -f "$PAUSE_FILE"
    WC="config all pause ended"; return
  fi
  _wc_t="
$_wc_t
"
  _wc_m=""
  if [ "$SOURCES" != "none" ]; then
    for _wc_i in $SRC_IDS; do
      case ",$SOURCES," in *",$_wc_i,"*) : ;; *) continue ;; esac
      [ -s "$CACHE/$_wc_i.txt" ] || continue
      src_lookup "$_wc_i"
      case "$_wc_t" in
        *"
Name: $SS
"*)
          # shellcheck disable=SC3057  # false positive: newline in the pattern
          _wc_r=${_wc_t#*"
Name: $SS
"}
          _wc_r=${_wc_r#*References: }; _wc_r=${_wc_r%%[!0-9]*}
          links_of "$_wc_i"; [ "${_wc_r:-0}" -ge "$LN" ] || _wc_m="$_wc_m $_wc_i" ;;
        *) _wc_m="$_wc_m $_wc_i" ;;
      esac
    done
  fi
  if [ -n "$_wc_m" ]; then
    WC="config all source(s) to load:$_wc_m"; unset _wc_m _wc_i _wc_t _wc_r; return
  fi
  unset _wc_i _wc_m _wc_r
  MM=""
  for _wc_s in $MANAGED_SETS; do
    case "$_wc_t" in *"
Name: $_wc_s
"*) : ;; *) MM="${MM:+$MM }$_wc_s" ;; esac
  done
  unset _wc_s
  if [ -n "$MM" ]; then
    WC="repair all managed set(s) missing: $MM"; unset _wc_t; return
  fi
  # your own blocklist: linked into the sets the rules use?
  links_of user
  for _wc_f in 4 6; do
    _wc_r=${_wc_t#*"Name: ipsa_user$_wc_f
"}
    _wc_r=${_wc_r#*References: }; _wc_r=${_wc_r%%[!0-9]*}
    [ "${_wc_r:-0}" -ge "$LN" ] || { WC="repair all your blocklist was unlinked (IPv$_wc_f)"; unset _wc_t _wc_r _wc_f; return; }
  done
  sets_short_v "$_wc_t"
  if [ -n "$SH" ]; then
    WC="refill all addresses missing in: $SH"; unset _wc_t _wc_r _wc_f; return
  fi
  sets_ours "$_wc_t"; SETS_RAW=$_wc_t; SETS_OK=$SO
  unset _wc_t _wc_r _wc_f
  # DNSCrypt Proxy or WG Shield changed: only their exempt sets are loaded
  # again (the rules already reference them), so no apply, no counter reset.
  if [ "$SIB" = 1 ]; then
    _wc_s=""
    dnsc_changed && _wc_s="dnscrypt"
    wgs_changed && _wc_s="$_wc_s wgshield"
    if [ -n "$_wc_s" ]; then WC="sync all $_wc_s"; unset _wc_s; return; fi
    unset _wc_s
    SIB=0
  fi
  fam_read
  for _wc_f in 4 6; do
    if [ "$_wc_f" = "4" ]; then QB4=""; else QB6=""; fi
    [ "$_wc_f" = "6" ] && ! v6_supported && continue
    if [ "$_wc_f" = "4" ]; then _wc_r=$RETRY_AT4; _wc_s=$F4; else _wc_r=$RETRY_AT6; _wc_s=$F6; fi
    [ "$_wc_r" -gt 0 ] && [ "$NOW" -lt "$_wc_r" ] && continue
    # A family that failed earlier has no stored signature: this is the
    # scheduled retry, not something changed from outside.
    case "$_wc_s" in
      error*)
        # (RETRY_AT 0: the failure came from ctl.sh, not from this loop -
        # retry now, which also starts the backoff.)
        WC="retry $_wc_f IPv$_wc_f: retrying after the earlier failure"; unset _wc_f _wc_r _wc_s; return ;;
    esac
    rules_sig_v "$_wc_f"
    # table unreadable right now (see above)
    [ "$SIG_OK" = "1" ] || { at_most LOOK_AT $((NOW + TICK)); continue; }
    first_line "$RUN/sig$_wc_f"
    if [ "$SIG" != "$FL" ]; then
      WC="repair $_wc_f IPv$_wc_f firewall rules changed from outside"; unset _wc_f _wc_r _wc_s; return
    fi
    quick_learn "$_wc_f"
  done
  unset _wc_f _wc_r _wc_s
}

# How many of ipsa_out / ipsa_in a list must be linked into -> LN
links_of() { # <source id | user>
  case ",$DIRECTIONS," in *",$1:out,"* | *",$1:in,"*) LN=1 ;; *) LN=2 ;; esac
}
# The lines that matter of the module's own sets -> SO (another app's sets
# may change all the time)
sets_ours() { # <text of "ipset list -t">
  SO=""; _so_on=0
  while IFS= read -r _so_l; do
    case "$_so_l" in
      "Name: ipsa_"*) _so_on=1; SO="$SO$_so_l;" ;;
      "Name: "*) _so_on=0 ;;
      "References: "* | "Number of entries: "*) [ "$_so_on" = 0 ] || SO="$SO$_so_l;" ;;
    esac
  done <<EOF
$1
EOF
  unset _so_on _so_l
}
# Changes made with the ipset command report to nobody: ask every SETS_EVERY
# s. One "ipset list -t"; normally its text is the one from last time.
sets_look() {
  SETS_AT=$((NOW + SETS_EVERY))
  _sk_t=$("$IPSET" list -t 2>/dev/null) || return 0
  _sk_t="
$_sk_t
"
  [ "$_sk_t" != "$SETS_RAW" ] || return 0
  sets_ours "$_sk_t"
  if [ "$SO" = "$SETS_OK" ]; then SETS_RAW=$_sk_t; else LOOK_AT=0; fi
}

# ── Quick look ───────────────────────────────────────────────────────────────
# After every iptables command of anyone: are the module's rules still there?
# Its chains stand next to each other in the iptables-save text, so the shell
# itself can look for them as one block (QB), and for each jump line (QJ) -
# no grep, no cksum. Learned from a table whose checksum was right.
QB4=""; QJ4=""; QB6=""; QJ6=""
quick_learn() { # <family>, right after rules_sig_v (its lines are in SIG_L)
  _ql_b=""; _ql_j=""
  while IFS= read -r _ql_l; do
    case "$_ql_l" in
      "-A IPSA_"*) _ql_b="$_ql_b
$_ql_l" ;;
      ?*) _ql_j="$_ql_j$_ql_l
" ;;
    esac
  done <<EOF
$SIG_L
EOF
  # Not one block after all (another kernel or iptables): no quick look
  case "$SIG_D" in *"$_ql_b"*) : ;; *) _ql_b="" ;; esac
  if [ "$1" = 4 ]; then QB4=$_ql_b; QJ4=$_ql_j; else QB6=$_ql_b; QJ6=$_ql_j; fi
  SIG_D=""; SIG_L=""
  unset _ql_b _ql_j _ql_l
}
quick_same() { # <family>: 0 = the rules are in place (or cannot be read now)
  if [ "$1" = 4 ]; then _qs_b=$QB4; _qs_j=$QJ4; else _qs_b=$QB6; _qs_j=$QJ6; fi
  _qs_d=$(ipt_dump "$1")
  case "$_qs_d" in *OUTPUT*) : ;; *) at_most FW_AT $((NOW + TICK)); return 0 ;; esac
  case "$_qs_d" in *"$_qs_b"*) : ;; *) return 1 ;; esac
  while IFS= read -r _qs_l; do
    case "$_qs_l" in '') continue ;; esac
    case "$_qs_d" in *"
$_qs_l
"*) : ;; *) return 1 ;; esac
  done <<EOF
$_qs_j
EOF
  unset _qs_b _qs_j _qs_d _qs_l
  return 0
}
fw_look() {
  L_LAST=$NOW; FW_AT=$NEVER
  L_GAP=$((L_GAP * 2)); [ "$L_GAP" -le "$TICK" ] || L_GAP=$TICK
  fam_read
  for _fl_f in 4 6; do
    if [ "$_fl_f" = 4 ]; then _fl_s=$F4; _fl_b=$QB4; else _fl_s=$F6; _fl_b=$QB6; fi
    # nothing of ours is there, or the retry timer looks after it
    case "$_fl_s" in unavailable | error* | unknown) continue ;; esac
    if [ -z "$_fl_b" ] || ! quick_same "$_fl_f"; then LOOK_AT=0; L_GAP=1; break; fi
  done
  unset _fl_f _fl_s _fl_b
  [ "$LOCK_OK" = 1 ] || at_most FW_AT $((NOW + TICK))
}
# Someone used iptables (often only a question): compare soon. Each
# comparison doubles the wait before the next one, up to TICK s; 30 quiet
# seconds reset it.
need_fw() {
  [ $((NOW - L_EV)) -ge 30 ] && L_GAP=1
  L_EV=$NOW
  _nf_x=$((L_LAST + L_GAP)); [ "$_nf_x" -gt "$NOW" ] || _nf_x=$((NOW + 1))
  at_most FW_AT "$_nf_x"
}

# ── Event source ─────────────────────────────────────────────────────────────
at_most() { eval "[ \"\$$1\" -le \"$2\" ] || $1=$2"; }   # bring a deadline forward
alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }

FIFO_OK=0
INO_PID=""; INO_N=0; INO_FOR=""   # the subshell that runs inotifyd
INO_TRIES=0; INO_AT=0
LOCK_OK=0       # 1 = the iptables lock file has reported since inotifyd started
EV_OK=""

# Runs the command with its output into the FIFO, in a subshell that writes
# "EXIT <number> #E" when it ends.
feed() {
  INO_N=$((INO_N + 1))
  : > "$FEEDS_FILE"
  (
    # stopped just while the program starts (_c not known yet): noted in _q
    _c=""; _q=""
    trap '_q=1; [ -z "$_c" ] || { kill "$_c" 2>/dev/null; exit 0; }' TERM INT
    trap - EXIT HUP
    "$@" >&3 2>/dev/null </dev/null &
    _c=$!
    [ -z "$_q" ] || { kill "$_c" 2>/dev/null; exit 0; }
    echo "$_c" >> "$FEEDS_FILE"
    wait "$_c"
    echo "EXIT $INO_N #E" >&3
  ) &
  INO_PID=$!
  echo "$INO_PID" >> "$FEEDS_FILE"
}
# Helpers left by a watchdog that was killed, not stopped
feeds_clean() {
  if [ -f "$FEEDS_FILE" ]; then
    while read -r _fc_p; do
      [ -n "$_fc_p" ] && [ "$_fc_p" != "$MYPID" ] || continue
      if is_service "$_fc_p" "$MODULE_ID"; then kill "$_fc_p" 2>/dev/null; continue; fi
      case "$(tr '\0' ' ' 2>/dev/null < "/proc/$_fc_p/cmdline")" in
        *"inotifyd - $DATA:"*) kill "$_fc_p" 2>/dev/null ;;
      esac
    done < "$FEEDS_FILE"
  fi
  rm -f "$FEEDS_FILE" "$EV_OK_FILE"
  unset _fc_p
}

INO_BIN=""
if [ -n "$IPSA_INOTIFYD" ]; then INO_BIN=$IPSA_INOTIFYD
elif [ -n "$BB" ] && "$BB" --list 2>/dev/null | grep -qx inotifyd; then INO_BIN="$BB inotifyd"
elif [ -x /system/bin/inotifyd ]; then INO_BIN=/system/bin/inotifyd; fi

# What to watch now -> WATCH. A folder that is not there yet is waited for in
# the folder above it.
watch_list() {
  WATCH="$DATA:wy"
  [ -n "$XTLOCK" ] && WATCH="$WATCH $XTLOCK:0w"
  # The real folder behind /storage/emulated/0: every app's writes end there
  [ -d "$SD_REAL" ] && WATCH="$WATCH $SD_REAL:wydm"
  _wl_up=0
  if [ "$DNSCRYPT_ALLOW" = 1 ]; then
    if [ -d "${DNSC_TOML%/*}" ]; then WATCH="$WATCH ${DNSC_TOML%/*}:wyd"; else _wl_up=1; fi
  fi
  if [ "$WGSHIELD_ALLOW" = 1 ]; then
    _wl_w=${WGS_TUNNELS%/*}
    if [ -d "$_wl_w" ]; then
      [ -d "$WGS_TUNNELS" ] && WATCH="$WATCH $WGS_TUNNELS:wynmd"
      [ -d "${WGS_STATUS%/*}" ] && WATCH="$WATCH ${WGS_STATUS%/*}:wy"
      [ -d "$WGS_TUNNELS" ] && [ -d "${WGS_STATUS%/*}" ] || WATCH="$WATCH $_wl_w:n"
    else _wl_up=1; fi
  fi
  [ "$_wl_up" = 0 ] || WATCH="$WATCH ${DATA%/*}:n"
  unset _wl_up _wl_w
}

# inotifyd is gone: its "EXIT" line said so (the number: not one that was
# replaced already), or its process is no longer there
ino_gone() { [ -n "$INO_PID" ] || return 0; INO_PID=""; LOOK_AT=0; log_warn "events stopped - starting them again"; }

# (Re)start inotifyd when it does not run or watches the wrong places: three
# times, then again after FULL s.
feeds_check() {
  if [ "$FIFO_OK" = 1 ] && [ -n "$INO_BIN" ]; then
    watch_list
    if [ -n "$INO_PID" ] && [ "$INO_FOR" != "$WATCH" ]; then
      stop_child "$INO_PID"; INO_PID=""; INO_TRIES=0
    fi
    if [ -z "$INO_PID" ]; then
      [ $((NOW - INO_AT)) -ge "$FULL" ] && INO_TRIES=0
      if [ "$INO_TRIES" -lt 3 ]; then
        INO_TRIES=$((INO_TRIES + 1)); INO_AT=$NOW
        INO_FOR=$WATCH; LOCK_OK=0
        # shellcheck disable=SC2086 # a program and its applet name; fixed paths
        feed $INO_BIN - $WATCH
        sleep 0.3 2>/dev/null || sleep 1
        if alive "$INO_PID"; then
          # what changed before it listened; and one iptables question, to
          # see whether the lock file reports on this phone
          SIB=1; at_most LOOK_AT $((NOW + 2))
          [ -n "$XTLOCK" ] && ipt 4 -S IPSA_OUT >/dev/null 2>&1
        else INO_PID=""; fi
      fi
    fi
  fi
  _fk_was=$EV_OK
  if [ -n "$INO_PID" ]; then EV_OK=1; else EV_OK=0; fi
  if [ "$EV_OK" != "$_fk_was" ]; then
    if [ "$EV_OK" = 1 ]; then : > "$EV_OK_FILE"
    else rm -f "$EV_OK_FILE"; log_warn "events unavailable - checking every ${TICK}s"; fi
  fi
  unset _fk_was
}

# ── What a line means ────────────────────────────────────────────────────────
# Look when it has been quiet for <n> s, at the latest 10 s after the first
# event: an editor that saves twice within one second would otherwise leave a
# second version with the same time stamp behind.
soon() {
  [ "$EV_FIRST" != 0 ] || EV_FIRST=$NOW
  SOON_AT=$((NOW + $1))
  [ "$SOON_AT" -le $((EV_FIRST + 10)) ] || SOON_AT=$((EV_FIRST + 10))
}
# WG Shield rewrites its status for many reasons; only another server matters
wgs_look() {
  first_line_key "$WGS_STATUS" endpoint
  [ "$KV" = "$WGS_EP" ] || { WGS_EP=$KV; SIB=1; LOOK_AT=0; }
}
# busybox "read" drops what it had when its time runs out in the middle of a
# line: a line can lack its beginning, seldom all of it. So files are known by
# the END of the line, and what is not known at all means "look at everything".
on_event() {
  case "$1" in
    "") SIB=1; soon 2 ;;
    wake | ake | ke | e) LOOK_AT=0 ;;
    "EXIT $INO_N #E") ino_gone ;;
    *"#E") : ;;                                     # one that was replaced
    *xtables.lock | *s.lock) LOCK_OK=1; need_fw ;;
    "x$TAB"*) INO_FOR=""; SIB=1; soon 2 ;;          # a watched folder is gone
    *"$DATA$TAB"settings.conf) soon 1 ;;
    *"$DATA$TAB"ip-*list.txt) soon 2 ;;
    *"$DATA$TAB"*) : ;;                             # our log and temporary files
    *ip-allowlist.txt | *ip-blocklist.txt) soon 2 ;;
    *"${DATA%/*}$TAB"*)                             # a new folder in /data/adb
      case "$1" in *"${TAB}dnscrypt-proxy" | *"${TAB}wg-shield") SIB=1; soon 2 ;; esac ;;
    *"${DNSC_TOML%/*}$TAB"*) case "$1" in *.toml) SIB=1; soon 1 ;; esac ;;
    *"${WGS_STATUS%/*}$TAB"*) case "$1" in *"${TAB}status") wgs_look ;; esac ;;
    *"$SD_REAL"*) soon 2 ;;
    *.log | *.tmp | *.tmp.*) : ;;
    *) SIB=1; soon 2 ;;
  esac
}

# wait_event <seconds>: until a line comes or the time is over. After a line
# whatever follows within 0.2 s is taken too.
wait_event() {
  _t0=$NOW
  if [ "$FIFO_OK" = 0 ]; then sleep "$1"; mono_set; return; fi
  _l=""; _r=1
  read -r -t "$1" _l <&3 2>/dev/null && _r=0
  mono_set
  if [ "$_r" != 0 ] && [ -z "$_l" ]; then
    # a read that comes back at once without a line must not become a busy loop
    [ "$NOW" -gt "$_t0" ] || sleep 1
    return
  fi
  on_event "$_l"
  _i=0
  while [ "$_i" -lt 50 ] && read -r -t 0.2 _l <&3 2>/dev/null; do on_event "$_l"; _i=$((_i + 1)); done
  mono_set
}

# ── The full check ───────────────────────────────────────────────────────────
# The phone is shutting down: stop quietly. (Sets, rules and files of the
# module vanish under a running watchdog then, and every check would fail.)
# Checked when there is work (before acting on it), right after an apply and
# before an automatic update.
# shellcheck disable=SC2034  # read by the log functions in sh/common.sh
stop_for_shutdown() {
  [ "$1" = "locked" ] && lock_release
  # shellcheck disable=SC2034
  QUIET_ON_SHUTDOWN=0
  log_info "watchdog: system shutting down, stopping"
  exit 0
}

do_look() {
  # An "everything" check now and then also asks about the siblings
  [ "$NOW" -lt "$FULL_AT" ] || { SIB=1; FULL_AT=$((NOW + FULL)); rotate_log; }
  LOOK_AT=$NEVER; SOON_AT=$NEVER; EV_FIRST=0
  # busy: ctl.sh wakes us when it is done; ask again in case it was killed
  HOLD_AT=$((NOW + 1))
  lock_try || { LOOK_AT=$((NOW + 2)); HOLD_AT=$LOOK_AT; return; }
  load_settings
  what_changed
  if [ -n "$WC" ]; then
    shutting_down && stop_for_shutdown locked
    _kind=${WC%% *}; _rest=${WC#* }
    _fam=${_rest%% *}; _why=${_rest#* }
    [ "$_fam" = "all" ] && _fam=""
    case "$_kind" in
      sync)
        SIB=0
        case "$_why" in *dnscrypt*) log_info "dnscrypt: $(dnsc_sync)" ;; esac
        case "$_why" in *wgshield*) log_info "wg-shield: $(wgs_sync)" ;; esac
        # not loaded (the stamp is only written then): try again later
        { dnsc_changed || wgs_changed; } && { SIB=1; at_most LOOK_AT $((NOW + 30)); }
        ;;
      *)
        if [ "$_kind" = "repair" ] || [ "$_kind" = "refill" ]; then
          REPAIRS=$((REPAIRS + 1))
          LAST_REPAIR=$_why
          LAST_REPAIR_AT=$NOW
          log_warn "watchdog: $_why - repairing"
        elif [ "$_kind" = "config" ]; then
          log_info "watchdog: $_why - applying"
        fi
        if [ "$_kind" = "refill" ]; then
          # only these sets; the rules and their counters stay
          # shellcheck disable=SC2086
          sets_refill ${_why#*: }
        else
          rules_apply $_fam
        fi
        # Do not publish a failed state (module description, health) that
        # only came from the shutdown.
        shutting_down && stop_for_shutdown locked
        load_settings
        after_apply
        ;;
    esac
    # Once more: is it right now? Also learns the rules for the quick look.
    # Not at once when the same thing comes back within 30 s: another app may
    # remove our rules again and again, or a list may not load.
    mono_set
    at_most LOOK_AT $((NOW + 1))
    case "$WC" in
      repair* | refill* | *"to load:"*)
        [ "$WC" = "$WC_LAST" ] && [ $((NOW - WC_AT)) -lt 30 ] && HOLD_AT=$((NOW + TICK))
        WC_LAST=$WC; WC_AT=$NOW ;;
    esac
  fi
  sd_sync_v
  if [ -n "$SY_OUT" ]; then
    echo "$SY_OUT" | while read -r _l; do log_info "sdcard: $_l"; done
  fi
  lock_release
  compute_state
  write_health
  update_module_status
  first_line_key "$WGS_STATUS" endpoint; WGS_EP=$KV
  # Automatic updates switched or other lists chosen: plan again
  if [ "$AUTO_UPDATE|$SOURCES" != "$AUTO_SEEN" ]; then AUTO_SEEN="$AUTO_UPDATE|$SOURCES"; AUTO_AT=0; fi
  PAUSE_AT=$NEVER
  if [ -f "$PAUSE_FILE" ]; then first_line "$PAUSE_FILE"; case "$FL" in '' | *[!0-9]*) FL=0 ;; esac; PAUSE_AT=$FL; fi
  feeds_check
  # Events for the sdcard folder? If not, it is asked for (see sd_look)
  case " $INO_FOR" in *" $SD_REAL:"*) [ -d "$SD_REAL" ] || at_most SD_AT $((NOW + TICK)) ;; *) at_most SD_AT $((NOW + TICK)) ;; esac
  [ "$EV_OK" = 1 ] || {
    at_most LOOK_AT $((NOW + TICK))
    _dl_n=$((_dl_n + 1)); [ $((_dl_n % 6)) -ne 0 ] || SIB=1
  }
  [ "$LOCK_OK" = 1 ] || at_most FW_AT $((NOW + TICK))
  unset _kind _rest _fam _why
}
_dl_n=0

# Shared storage is mounted when the phone is unlocked for the first time, and
# the list folder may be deleted: nothing reports that, so ask the shell
# itself (no program runs). Watched already: the events tell.
sd_look() {
  SD_AT=$NEVER
  [ "$EV_OK" = 1 ] || return 0       # every full check compares it then
  case " $INO_FOR" in *" $SD_REAL:"*) [ ! -d "$SD_REAL" ] || return 0 ;; esac
  SD_AT=$((NOW + TICK))
  sd_ready || return 0
  if [ -d "$SD_REAL" ]; then LOOK_AT=0; return 0; fi
  # not there yet, or a phone that keeps it elsewhere: compare as before
  lock_try || return 0
  sd_sync_v
  [ -z "$SY_OUT" ] || echo "$SY_OUT" | while read -r _l; do log_info "sdcard: $_l"; done
  lock_release
}

# Automatic list updates, run detached so the watchdog never waits on a
# download. (Not in the first 2 minutes after boot: the network is usually
# not up.) Asked again when the next one is due, at least every half hour (the
# clock may be set, a manual update may have come in between).
auto_look() {
  if [ "$AUTO_UPDATE" = "off" ]; then AUTO_AT=$NEVER; return; fi
  AUTO_AT=$((STARTED + AUTO_BOOT_DELAY))
  [ "$NOW" -ge "$AUTO_AT" ] || return
  AUTO_AT=$((NOW + AUTO_EVERY))
  update_running && return
  _due=$(auto_due)
  if [ -n "$_due" ]; then
    shutting_down && stop_for_shutdown
    log_info "watchdog: starting automatic list update ($AUTO_UPDATE): $_due"
    # shellcheck disable=SC2086
    update_spawn auto $_due
    return
  fi
  _due=$(auto_next)
  [ -n "$_due" ] || { clock_sane && AUTO_AT=$((NOW + 1800)); return; }
  _due=$((_due - $(date +%s)))
  [ "$_due" -le 1800 ] || _due=1800
  [ "$_due" -le "$AUTO_EVERY" ] || AUTO_AT=$((NOW + _due))
}

# ── Wait for netd ────────────────────────────────────────────────────────────
# netd's own chains appear in OUTPUT once it has finished its setup. On a
# ROM without them, go ahead after NETD_WAIT seconds; the watchdog repairs
# the jumps if netd flushes later anyway.
_w=0
while [ "$_w" -lt "$NETD_WAIT" ]; do
  if ipt_dump 4 | grep -qE -- '^-A OUTPUT -j (fw_OUTPUT|bw_OUTPUT|oem_out|st_OUTPUT)$'; then
    break
  fi
  sleep 2
  _w=$((_w + 2))
done
if [ "$_w" -ge "$NETD_WAIT" ]; then
  bootlog "service: netd chains not seen after ${NETD_WAIT}s - applying anyway"
else
  bootlog "service: netd ready after ${_w}s"
fi
unset _w

mono_set
if lock_get 60; then
  rules_apply
  lock_release
else
  log_error "watchdog: could not get the lock for the first apply"
fi
load_settings
after_apply
bootlog "service: firewall applied - state $H_STATE (IPv4: $F4, IPv6: $F6)"
log_info "watchdog started (pid $MYPID) - state $H_STATE, IPv4 $F4, IPv6 $F6, SELinux $(getenforce 2>/dev/null || echo unknown)"
write_health
update_module_status

# ── Loop ─────────────────────────────────────────────────────────────────────
_wd_exit() {
  lock_release
  first_line "$WATCHDOG_PIDFILE"
  [ "$FL" = "$MYPID" ] && rm -f "$WATCHDOG_PIDFILE"
  exit 0
}
trap 'stop_child "$INO_PID"; feeds_clean' EXIT
trap '_wd_exit' TERM INT HUP

feeds_clean
rm -f "$EV_FIFO"
if mkfifo -m 600 "$EV_FIFO" 2>/dev/null; then exec 3<>"$EV_FIFO"; FIFO_OK=1   # read+write: never blocks, never ends
else log_warn "no event pipe - checking every ${TICK}s"; fi

# shellcheck disable=SC2034
QUIET_ON_SHUTDOWN=1
LOOK_AT=0; SOON_AT=$NEVER; FW_AT=$NEVER; SD_AT=0; AUTO_AT=0; PAUSE_AT=$NEVER; FULL_AT=$((NOW + FULL))
EV_FIRST=0; L_EV=0; L_LAST=0; L_GAP=1; SIB=1; WGS_EP=""; AUTO_SEEN=""
SETS_AT=0; SETS_RAW=""; SETS_OK=""
HOLD_AT=0; WC_LAST=""; WC_AT=0     # HOLD_AT: no full check before this moment
while :; do
  mono_set
  [ -z "$INO_PID" ] || alive "$INO_PID" || ino_gone
  if [ "$NOW" -ge "$HOLD_AT" ] && {
    [ "$NOW" -ge "$LOOK_AT" ] || [ "$NOW" -ge "$SOON_AT" ] || [ "$NOW" -ge "$PAUSE_AT" ] || [ "$NOW" -ge "$FULL_AT" ] ||
      { [ "$RETRY_AT4" -gt 0 ] && [ "$NOW" -ge "$RETRY_AT4" ]; } || { [ "$RETRY_AT6" -gt 0 ] && [ "$NOW" -ge "$RETRY_AT6" ]; }
  }; then
    do_look
  elif [ "$NOW" -ge "$FW_AT" ]; then
    fw_look
  elif [ "$NOW" -ge "$SETS_AT" ]; then
    sets_look
  elif [ "$NOW" -ge "$SD_AT" ]; then
    sd_look
  elif [ "$NOW" -ge "$AUTO_AT" ]; then
    auto_look
  else
    # Never longer than a minute: "read -t" stands still while the phone is
    # in deep sleep, the deadlines do not. A pause must end on time.
    _next=$((NOW + 60))
    [ "$PAUSE_AT" = "$NEVER" ] || _next=$((NOW + 10))
    [ "$FIFO_OK" = 1 ] || at_most _next $((NOW + TICK))
    for _x in "$HOLD_AT" "$LOOK_AT" "$SOON_AT" "$PAUSE_AT" "$FULL_AT" "$FW_AT" "$SETS_AT" "$SD_AT" "$AUTO_AT" "$RETRY_AT4" "$RETRY_AT6"; do
      [ "$_x" -gt "$NOW" ] && [ "$_x" -lt "$_next" ] && _next=$_x
    done
    wait_event $((_next - NOW))
  fi
done
