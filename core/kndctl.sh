#!/bin/sh
# Keenetic Network Diagnostic 1.1.0-dev.5 - Entware / BusyBox ash
# No network configuration changes. All API requests are read-only.
set -u
umask 077
PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
export PATH
BASE=/opt/knd
BIN=/opt/bin/kndctl
TV=all
PCAP=0
KEEP=11
POLL=5
LAN=br0
WAN=eth3
API=http://127.0.0.1:9090
VERSION=1.1.0-dev.5
SEG=30
# du -k is allocated KiB. Reserve space for active segment + archive.
BUDGET=92160
WORK="$BASE/session"
RING="$WORK/segments"
ARCH="$BASE/knd-incident.tar.gz"
TAG="$BASE/.knd-diagnostic"
UNINSTALL="$BASE/uninstall.request"
OPLOCK="$BASE/operation.lock"
INCIDENTS="$WORK/incidents.log"
err() { printf '%s\n' "$*" >&2; }
die() { err "$*"; exit 1; }
stamp() { date '+%Y-%m-%dT%H:%M:%S%z'; }
mono() { awk '{print int($1)}' /proc/uptime; }
sizek() { du -sk "$1" | awk 'NR==1 {print $1}'; }
starttime() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'; }
running() {
    [ -r "$BASE/worker.pid" ] && [ -r "$BASE/active" ] || return 1
    [ "$(cat "$BASE/active")" = "$(cat /proc/sys/kernel/random/boot_id)" ] || return 1
    read -r p st < "$BASE/worker.pid" || return 1
    case "$p" in ''|*[!0-9]*) return 1;; esac
    [ "$p" -gt 1 ] && [ -n "$st" ] && [ "$(starttime "$p")" = "$st" ] &&
      kill -0 "$p" 2>/dev/null && [ "$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null | awk '{print $1}')" != Z ]
}
owned() { [ -d "$BASE" ] && [ ! -L "$BASE" ] && [ -f "$TAG" ] && [ "$(cat "$TAG")" = 'Keenetic Network Diagnostic 1' ]; }
operation_lock() {
    i=0
    while ! mkdir "$OPLOCK" 2>/dev/null; do
        if [ -r "$OPLOCK/owner" ]; then
            read -r op_pid op_st op_boot < "$OPLOCK/owner" || :
            case "${op_pid:-}" in ''|*[!0-9]*) :;; *)
                if [ "${op_boot:-}" != "$(cat /proc/sys/kernel/random/boot_id)" ] ||
                   [ "${op_st:-}" != "$(starttime "$op_pid")" ]; then
                    rm -f "$OPLOCK/owner"; rmdir "$OPLOCK" 2>/dev/null || :
                fi ;;
            esac
        fi
        [ "$i" -lt 20 ] || die 'Another KND operation is still in progress; retry.'
        sleep 1; i=$((i+1))
    done
    printf '%s %s %s\n' "$$" "$(starttime "$$")" "$(cat /proc/sys/kernel/random/boot_id)" > "$OPLOCK/owner" || die 'Cannot acquire operation lock'
    trap 'rm -f "$OPLOCK/owner"; rmdir "$OPLOCK" 2>/dev/null || :' EXIT
}
with_incident_lock() (
    OPLOCK="$BASE/incident.lock"
    operation_lock
    "$@"
)
password_input() (
    need stty
    state=$(stty -g < /dev/tty) || die 'A terminal is required to set the password.'
    trap 'stty "$state" < /dev/tty 2>/dev/null || :' EXIT
    trap 'exit 130' INT TERM HUP
    stty -echo < /dev/tty || die 'Cannot hide password'
    printf 'Password (minimum 12 characters): ' > /dev/tty
    IFS= read -r pw < /dev/tty || die 'Password input cancelled'
    printf '\nRepeat password: ' > /dev/tty
    IFS= read -r repeat < /dev/tty || die 'Password input cancelled'
    stty "$state" < /dev/tty
    printf '\n' > /dev/tty
    [ "$pw" = "$repeat" ] || die 'Passwords do not match'
    printf '%s\n' "$pw" | /opt/bin/knd-web "$@"
)
root() { [ "$(id -u)" = 0 ] || die 'Run as root.'; }
need() { for c in "$@"; do command -v "$c" >/dev/null 2>&1 || die "Missing: $c"; done; }
valid_ifname() { case "$1" in ''|*[!a-zA-Z0-9._-]*) return 1;; esac; [ "${#1}" -le 15 ]; }
auto_wan() {
    # Use the lowest-metric IPv4 default in the main routing table.
    # No probes, route modifications, or guessing an ambiguous multipath route.
    ip route show | awk '
      $1=="default" {
        dev="";metric=0;nd=0
        for(i=1;i<=NF;i++){if($i=="dev"&&i<NF){dev=$(i+1);nd++} if($i=="metric"&&i<NF)metric=$(i+1)+0}
        if(nd!=1)dev=""
        if(!found||metric<best){found=1;best=metric;chosen=dev;ambiguous=(dev=="")}
        else if(metric==best&&dev!=chosen)ambiguous=1
      }
      END{if(found&&!ambiguous&&chosen!="")print chosen;else exit 1}' 
}
auto_lan() {
    if [ "$TV" = all ]; then
        dev=$(jq -er '.Interface | strings' "$BASE/lan.json" 2>/dev/null) || dev=
        if [ -z "$dev" ]; then
            # Core-only installations: use Keenetic's home bridge, only if present.
            ip link show dev br0 >/dev/null 2>&1 || return 1
            dev=br0
        fi
        printf '%s\n' "$dev"
    else
        # A local device must have a directly connected route, not a gateway.
        ip route get "$TV" 2>/dev/null | awk '
          NR==1{
            if($1=="local"||$1=="unreachable"||$1=="broadcast")exit 1
            for(i=1;i<=NF;i++){if($i=="via")exit 1;if($i=="dev"&&i<NF)d=$(i+1)}
            if(d!=""&&d!="lo"){print d;exit 0}exit 1
          }'
    fi
}
settings() {
    [ "$#" -le 5 ] || die 'Usage: kndctl start [all|IPv4] [0|1] [5|10|15|30] [LAN] [WAN]'
    TV=${1:-all}; PCAP=${2:-0}; DEPTH=${3:-5}; LAN=${4:-auto}; WAN=${5:-auto}
    if [ "$TV" != all ]; then
        case "$TV" in ''|*[!0-9.]*) die 'Invalid IPv4';; esac
        printf '%s\n' "$TV" | awk -F. 'NF==4 {ok=1;for(i=1;i<=4;i++)if($i==""||$i+0>255||length($i)>3||($i>0&&substr($i,1,1)=="0"))ok=0} END{exit !ok}' || die 'Invalid IPv4'
    fi
    case "$PCAP" in 0|1) :;; *) die 'Invalid capture mode';; esac
    case "$DEPTH" in 5|10|15|30) KEEP=$((DEPTH*2+1));; *) die 'Invalid history depth';; esac
    if [ "$LAN" = auto ]; then LAN=$(auto_lan) || die 'Cannot detect LAN interface; choose it manually.'; fi
    if [ "$WAN" = auto ]; then WAN=$(auto_wan) || die 'Cannot detect unambiguous IPv4 WAN; choose it manually.'; fi
    for intf in "$LAN" "$WAN"; do valid_ifname "$intf" || die 'Invalid or undetected interface'; done
    [ "$LAN" != "$WAN" ] || die 'LAN and WAN must differ'
    if [ "$TV" = all ]; then FILTER='ip or ip6 or arp'; POLL=5; else FILTER="host $TV"; POLL=2; fi
}
preflight() {
    need curl jq ip iptables netstat awk sed grep tar gzip du df nohup nice mktemp wc
    [ -r /proc/sys/kernel/random/boot_id ] || die 'Kernel boot ID unavailable'
    [ -r /proc/net/nf_conntrack ] || die 'conntrack unavailable'
    ip link show dev "$LAN" >/dev/null 2>&1 && ip link show dev "$WAN" >/dev/null 2>&1 || die 'Interface missing'
    if [ "$PCAP" = 1 ]; then
        need tcpdump
        tcpdump -i "$LAN" -d "$FILTER" >/dev/null 2>&1 || die 'LAN filter invalid'
        tcpdump -i "$WAN" -d 'tcp or udp or icmp or icmp6' >/dev/null 2>&1 || die 'WAN filter invalid'
    fi
    free_k=$(df -k "$BASE" | awk 'END {print $4}')
    case "$free_k" in ''|*[!0-9]*) die 'Cannot read disk space';; esac
    [ "$free_k" -ge 524288 ] || die 'Need 512 MiB free on Entware'
}
install() {
    root
    [ -d /opt/bin ] || die 'Entware /opt/bin missing'
    [ ! -e "$BIN" ] && [ ! -L "$BIN" ] || die "$BIN already exists; refusing overwrite"
    [ ! -e "$BASE" ] && [ ! -L "$BASE" ] || die "$BASE already exists; refusing overwrite"
    mkdir -m 700 "$BASE" || die 'Cannot create work directory'
    printf '%s\n' 'Keenetic Network Diagnostic 1' > "$TAG" || die 'Cannot write marker'
    # Interface, collector and disk checks run at session start, not installation.
    tmp=$(mktemp /opt/bin/.kndctl.XXXXXX) || die 'mktemp failed'
    if ! cp "$0" "$tmp" || ! chmod 700 "$tmp" || ! mv "$tmp" "$BIN"; then
        rm -f "$tmp" "$TAG"; rmdir "$BASE"; die 'Installation failed'
    fi
    printf 'Installed Keenetic Network Diagnostic %s: %s\nRun: %s start\n' "$VERSION" "$BIN" "$BIN"
}
preflight_sub() ( preflight )
event() {
    # Bounds event file even under repeated user marks.
    ( ulimit -f 128; printf '%s uptime=%s %s\n' "$(stamp)" "$(mono)" "$*" >> "$WORK/events.log" ) 2>/dev/null
}
health() {
    awk '/^MemAvailable:/{print $2; found=1} END{if(!found) print 0}' /proc/meminfo
}
baseline() {
    printf 'Keenetic Network Diagnostic %s\nScope=%s PCAP=%s History=%s min LAN=%s WAN=%s\n' "$VERSION" "$TV" "$PCAP" "$DEPTH" "$LAN" "$WAN"
    stamp; uname -a; command -v tcpdump >/dev/null && tcpdump --version
    curl -fsS --noproxy '*' --max-time 3 "$API/version" || echo 'Mihomo API unavailable'
    echo
    ip addr show dev "$LAN"; ip addr show dev "$WAN"
    ip rule show; ip route show table all
    for f in /proc/sys/net/netfilter/nf_conntrack_fastnat /proc/sys/net/netfilter/nf_conntrack_fastroute /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established /proc/sys/net/netfilter/nf_conntrack_udp_timeout /proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream; do
        printf '%s=' "$f"; cat "$f" 2>/dev/null
    done
    iptables -t nat -nvxL xkeen; iptables -t mangle -nvxL xkeen
}
# Append only complete snapshots, never cut JSON or conntrack lines at a file limit.
bounded_append() {
    src=$1; dst=$2; limit=$3
    bytes=$(wc -c < "$src") || return 1
    old=0; [ ! -f "$dst" ] || old=$(wc -c < "$dst") || return 1
    [ "$((old+bytes))" -le "$limit" ] || return 2
    cat "$src" >> "$dst"
}
sample() (
    # Linux/ash ulimit -f uses 512-byte blocks. A 4 MiB segment cap
    # covers multiple normal snapshots; explicit limits act before the kernel.
    ulimit -f 8192 || exit 1
    ts=$(stamp)
    tmp="$d/api.tmp"; js="$d/mihomo.tmp"; ct="$d/conntrack.tmp"
    trap 'rm -f "$tmp" "$js" "$ct"' EXIT
    if (ulimit -f 4096; exec curl -fsS --noproxy '*' --max-time 2 --max-filesize 2097152 "$API/connections" -o "$tmp") 2>/dev/null; then
        if jq -ce --arg tv "$TV" --arg ts "$ts" '
          if has("connections") and (.connections==null or (.connections|type=="array")) then
          {time:$ts,connections:[(.connections // [])[] | select($tv=="all" or .metadata.sourceIP==$tv or .metadata.sourceIP==("::ffff:"+$tv)) |
             {id,start,upload,download,chains,rule,rulePayload,metadata:{network:.metadata.network,type:.metadata.type,sourceIP:.metadata.sourceIP,sourcePort:.metadata.sourcePort,destinationIP:.metadata.destinationIP,destinationPort:.metadata.destinationPort,host:.metadata.host,dnsMode:.metadata.dnsMode,remoteDestination:.metadata.remoteDestination}}]}
          else error("unexpected schema") end' "$tmp" > "$js" 2>/dev/null; then
            if [ "$(wc -c < "$js")" -gt 786432 ]; then
                printf '%s MIHOMO_SNAPSHOT_LIMIT (snapshot omitted)\n' "$ts" >> "$d/sample-errors.log"
            elif ! bounded_append "$js" "$d/mihomo.jsonl" 4194304; then
                printf '%s MIHOMO_SEGMENT_LIMIT_OR_WRITE_ERROR (snapshot omitted or write failed)\n' "$ts" >> "$d/sample-errors.log"
            fi
        else
            printf '%s API_JSON_ERROR\n' "$ts" >> "$d/sample-errors.log"
        fi
    else
        printf '%s API_REQUEST_ERROR\n' "$ts" >> "$d/sample-errors.log"
    fi
    if [ "$TV" = all ]; then cap=524288; else cap=196608; fi
    # Count matches across the entire table. Keep complete lines; record every omission.
    LC_ALL=C awk -v ip="$TV" -v ts="$ts" -v cap="$cap" '
        BEGIN{printf "\n=== %s ===\n",ts}
        {
          matchrow=(ip=="all")
          if(!matchrow)for(i=1;i<=NF;i++)if($i=="src="ip||$i=="dst="ip){matchrow=1;break}
          if(matchrow){matched++;n=length($0)+1;if(bytes+n<=cap){print;bytes+=n;written++}}
        }
        END{printf "# CONNTRACK matched=%d written=%d omitted=%d cap_bytes=%d\n",matched,written,matched-written,cap;if(matched>written)exit 3}
    ' /proc/net/nf_conntrack > "$ct"
    rc=$?
    if [ "$rc" -eq 3 ]; then
        printf '%s CONNTRACK_SNAPSHOT_TRUNCATED (see count in snapshot)\n' "$ts" >> "$d/sample-errors.log"
    elif [ "$rc" -ne 0 ]; then
        printf '%s CONNTRACK_READ_ERROR\n' "$ts" >> "$d/sample-errors.log"
        exit 1
    fi
    if ! bounded_append "$ct" "$d/conntrack.log" 4194304; then
        printf '%s CONNTRACK_SEGMENT_LIMIT_OR_WRITE_ERROR (snapshot omitted or write failed)\n' "$ts" >> "$d/sample-errors.log"
    fi
)

resources() (
    ulimit -f 1024 || exit 1
    {
        printf '\n=== %s uptime=%s ===\n' "$(stamp)" "$(mono)"
        head -n 1 /proc/stat
        grep -E '^(MemAvailable|MemFree|SwapFree):' /proc/meminfo
        cat /proc/loadavg
        printf 'conntrack_count='; cat /proc/sys/net/netfilter/nf_conntrack_count
        printf 'conntrack_max='; cat /proc/sys/net/netfilter/nf_conntrack_max
        # BusyBox ip lacks -s; use kernel interface counters instead.
        cat /proc/net/dev
        ip rule show; ip route show table all
        iptables -t nat -nvxL xkeen; iptables -t mangle -nvxL xkeen
        # Router-side Mihomo sockets: may include unrelated connections.
        netstat -ntp 2>/dev/null | awk '/mihomo|xray/'
        grep '^Tcp:' /proc/net/snmp
    } >> "$d/resources.log" 2>&1
)
oldest() {
    for s in "$RING"/seg-*; do [ -d "$s" ] && { printf '%s\n' "$s"; return; }; done
}
prune() {
    # Retain up to 11 completed 30s segments plus the active segment.
    while [ ! -s "$INCIDENTS" ]; do
        count=0
        for s in "$RING"/seg-*; do [ -d "$s" ] && count=$((count+1)); done
        k=$(sizek "$WORK")
        [ -n "$k" ] || return 1
        [ "$count" -le "$KEEP" ] && [ "$k" -lt "$BUDGET" ] && return 0
        s=$(oldest); [ -n "$s" ] || return 1
        [ ! -s "$INCIDENTS" ] || return 0
        if [ "$count" -gt "$KEEP" ]; then
            rm -rf "$s" || return 1
        else
            # Preserve text history preferentially; discard oldest WAN PCAP
            # first, then oldest LAN PCAP if the raw data budget requires it.
            victim=
            for f in "$RING"/seg-*/wan.pcap "$RING"/seg-*/lan.pcap; do
                if [ -f "$f" ]; then victim=$f; break; fi
            done
            [ ! -s "$INCIDENTS" ] || return 0
            if [ -n "$victim" ]; then
                event "PCAP_HISTORY_SHORTENED_DISK file=${victim#"$RING"/}"
                rm -f "$victim" || return 1
            else
                event "TEXT_HISTORY_SHORTENED_DISK oldest=${s##*/}"
                rm -rf "$s" || return 1
            fi
        fi
    done
}
finish_caps() {
    for q in ${lp:-} ${wp:-}; do kill -TERM "$q" 2>/dev/null || :; done
    if [ -n "${lp:-}" ]; then wait "$lp"; rc=$?; printf 'LAN exit=%s\n' "$rc" >> "$d/capture-status.log"; fi
    if [ -n "${wp:-}" ]; then wait "$wp"; rc=$?; printf 'WAN exit=%s\n' "$rc" >> "$d/capture-status.log"; fi
    lp=; wp=
}
archive() {
    # Never package temporary unfiltered API payloads (including reboot recovery).
    for f in "$RING"/seg-*/api.tmp "$RING"/seg-*/mihomo.tmp "$RING"/seg-*/conntrack.tmp; do
        [ ! -f "$f" ] || rm -f "$f" || return 1
    done
    # Raw <= ~115 MiB in ordinary bounded operation; check before duplicating.
    k=$(sizek "$WORK")
    case "$k" in ''|*[!0-9]*) err 'Cannot measure session'; return 1;; esac
    [ "$k" -lt 120000 ] || { err 'Raw data retained: too large to archive under 256 MB limit.'; return 1; }
    [ ! -e "$ARCH" ] || { err 'Archive already exists; raw retained.'; return 1; }
    rm -f "$BASE/.archive.partial"
    if (ulimit -f 240000; nice -n 10 tar -czf "$BASE/.archive.partial" -C "$BASE" session) &&
        gzip -t "$BASE/.archive.partial" &&
        mv "$BASE/.archive.partial" "$ARCH"; then
        [ ! -f "$WORK/result.txt" ] || cp "$WORK/result.txt" "$BASE/last-result.txt"
        [ ! -s "$INCIDENTS" ] || incident_summary "$INCIDENTS" > "$BASE/last-incidents.txt"
        rm -rf "$WORK"
        return 0
    fi
    rm -f "$BASE/.archive.partial"
    err 'Archive failed; raw data retained.'
    return 1
}
run_worker() {
    lp=; wp=; d=
    # HUP ignored by nohup; TERM requests graceful stop.
    trap 'touch "$WORK/stop.request"' TERM INT
    printf '%s %s\n' "$$" "$(starttime "$$")" > "$BASE/worker.pid"
    (ulimit -f 1024; baseline > "$WORK/baseline.log" 2>&1)
    event "START version=$VERSION scope=$TV pcap=$PCAP depth=$DEPTH lan=$LAN wan=$WAN"
    n=0; reason=STOP_REQUEST; cpu_high=0; prev_total=0; prev_idle=0
    while [ ! -f "$WORK/stop.request" ]; do
        if [ -s "$INCIDENTS" ]; then
            [ "$(sizek "$WORK")" -lt "$BUDGET" ] || { reason=MARKED_STORAGE_LIMIT; break; }
        else
            with_incident_lock prune || { reason=PRUNE_FAILED; break; }
        fi
        n=$((n+1)); d="$RING/seg-$(printf '%08d' "$n")"
        mkdir "$d" || { reason=MKDIR_FAILED; break; }
        begin=$(mono); printf '%s uptime=%s\n' "$(stamp)" "$begin" > "$d/start.txt"
        if [ "$PCAP" = 1 ]; then
            (ulimit -f 8192 && exec tcpdump -i "$LAN" -p -nn -s 160 -B 1024 -w "$d/lan.pcap" "$FILTER") > "$d/lan.stderr" 2>&1 & lp=$!
            (ulimit -f 8192 && exec tcpdump -i "$WAN" -p -nn -s 96 -B 1024 -w "$d/wan.pcap" 'tcp or udp or icmp or icmp6') > "$d/wan.stderr" 2>&1 & wp=$!
        fi
        next=0; lanwarn=0; wanwarn=0
        while [ "$(( $(mono)-begin ))" -lt "$SEG" ]; do
            [ ! -f "$WORK/stop.request" ] || break
            sample || event "SAMPLE_FAILED segment=$n"
            t=$(mono)
            if [ "$t" -ge "$next" ]; then
                resources || event "RESOURCE_SAMPLE_FAILED segment=$n"
                next=$((t+10))
                mem=$(health)
                disk=$(df -k "$BASE" | awk 'END{print $4}')
                if [ "$mem" -gt 0 ] && [ "$mem" -lt 32768 ]; then reason=LOW_MEMORY; touch "$WORK/stop.request"; break; fi
                if [ "${disk:-0}" -lt 262144 ]; then reason=LOW_DISK; touch "$WORK/stop.request"; break; fi
                set -- $(awk '/^cpu /{printf "%.0f %.0f\n",$2+$3+$4+$5+$6+$7+$8+$9,$5+$6;exit}' /proc/stat)
                if [ "$#" -eq 2 ]; then
                    total=$1; idle=$2
                    if [ "$prev_total" -gt 0 ] && [ "$total" -gt "$prev_total" ]; then
                        busy=$((100-100*(idle-prev_idle)/(total-prev_total)))
                        if [ "$busy" -ge 95 ]; then cpu_high=$((cpu_high+1)); else cpu_high=0; fi
                        if [ "$cpu_high" -ge 3 ]; then reason=HIGH_CPU; touch "$WORK/stop.request"; break; fi
                    fi
                    prev_total=$total; prev_idle=$idle
                fi
            fi
            if [ "$PCAP" = 1 ] && ! kill -0 "$lp" 2>/dev/null && [ "$lanwarn" -eq 0 ]; then event "LAN_CAPTURE_EXIT segment=$n (check stderr/size; possible gap)"; lanwarn=1; fi
            if [ "$PCAP" = 1 ] && ! kill -0 "$wp" 2>/dev/null && [ "$wanwarn" -eq 0 ]; then event "WAN_CAPTURE_EXIT segment=$n (check stderr/size; possible gap)"; wanwarn=1; fi
            # Reaching the file-size cap must not terminate connection monitoring.
            # If neither capture could even create a PCAP, abort instead.
            if [ "$lanwarn" -eq 1 ] && [ "$wanwarn" -eq 1 ] &&
                [ ! -s "$d/lan.pcap" ] && [ ! -s "$d/wan.pcap" ]; then
                reason=BOTH_CAPTURES_FAILED; touch "$WORK/stop.request"; break
            fi
            sleep "$POLL"
        done
        finish_caps
        printf '%s uptime=%s\n' "$(stamp)" "$(mono)" > "$d/end.txt"
        # Failure at the size cap is a recorded gap, not evidence of packet loss.
        if [ -s "$INCIDENTS" ] && [ "$(sizek "$WORK")" -ge "$BUDGET" ]; then reason=MARKED_STORAGE_LIMIT; break; fi
    done
    [ ! -f "$UNINSTALL" ] || return 0
    with_incident_lock touch "$BASE/finalizing" || return 1
    [ ! -f "$UNINSTALL" ] || return 0
    event "END reason=$reason"
    printf '%s\n' "$reason" > "$WORK/result.txt"
    # Keep a separate lock flag during finalization, including archive creation.
    archive
}
start_cmd() {
    operation_lock
    [ ! -f "$UNINSTALL" ] || die 'Uninstall in progress; retry uninstall.'
    settings "$@"
    preflight
    [ ! -e /opt/prism-diag/active ] || die 'Stop Prism Diagnostic before starting KND (avoid parallel capture).'
    [ ! -e "$ARCH" ] && [ ! -e "$BASE/.archive.partial" ] || die "Copy/remove previous archive first: $ARCH"
    [ ! -f "$BASE/active" ] || die 'Active or interrupted session; use status.'
    mkdir -m 700 "$WORK" 2>/dev/null || die 'Session exists: use status; preserve raw data before retrying.'
    mkdir "$RING" || die 'Cannot create segments'
    rm -f "$BASE/last-result.txt" "$BASE/last-incidents.txt"
    # Archive finalization lock lives outside session.
    cat /proc/sys/kernel/random/boot_id > "$BASE/active" || die 'Cannot create active flag'
    nohup nice -n 10 "$BIN" _run "$TV" "$PCAP" "$DEPTH" "$LAN" "$WAN" </dev/null >/dev/null 2>&1 &
    i=0
    while [ "$i" -lt 5 ]; do
        running && { echo 'Recording started. Wait for requested history to fill if possible.'; return 0; }
        sleep 1; i=$((i+1))
    done
    die 'Worker did not confirm startup; inspect status.'
}
incident_summary() {
    if [ -s "$1" ]; then
        awk 'END {printf "Incidents: %d\nLast incident: %s\n", NR, $1}' "$1"
    else
        echo "Incidents: 0"
    fi
}
status_cmd() {
    printf 'Keenetic Network Diagnostic %s\n' "$VERSION"
    if running; then if [ -f "$BASE/finalizing" ]; then echo "Finalizing: PID $p"; elif [ -f "$WORK/stop.request" ]; then echo "Stopping: PID $p"; else echo "Recording: PID $p"; fi; elif [ -f "$BASE/active" ]; then echo 'Finalizing or stale active flag (see README)'; else echo 'Not recording'; fi
    if [ -d "$WORK" ]; then
        printf 'Raw KiB: '; sizek "$WORK"
        s=$(oldest); if [ -n "$s" ]; then printf 'Oldest retained: '; cat "$s/start.txt"; fi
        [ ! -s "$INCIDENTS" ] || echo 'Incident marked; history frozen. Stop manually when ready.'
        incident_summary "$INCIDENTS"
        tail -n 8 "$WORK/events.log" 2>/dev/null || :
        [ ! -f "$WORK/result.txt" ] || cat "$WORK/result.txt"
    fi
    if [ -f "$ARCH" ]; then ls -lh "$ARCH"; if [ ! -d "$WORK" ]; then if [ -f "$BASE/last-incidents.txt" ]; then cat "$BASE/last-incidents.txt"; else echo "Incidents: 0"; fi; fi; fi
    [ ! -f "$BASE/last-result.txt" ] || { printf 'Last stop reason: '; cat "$BASE/last-result.txt"; }
    printf 'Available RAM KiB: '; health
    df -h "$BASE"
}
mark_locked() {
    [ ! -f "$UNINSTALL" ] || die 'Uninstall in progress.'
    running && [ ! -f "$BASE/finalizing" ] && [ ! -f "$WORK/stop.request" ] || die 'Not recording.'
    # Dedicated bounded log is authoritative, even if the general events log fills.
    n=0
    if [ -s "$INCIDENTS" ]; then
        [ "$(wc -c < "$INCIDENTS")" -lt 60000 ] || die 'Incident log limit reached; stop and save the archive.'
        n=$(awk 'END {print NR+0}' "$INCIDENTS") || die 'Cannot count incidents'
    fi
    n=$((n+1))
    ts=$1; up=$2
    line="$ts uptime=$up MARK incident=$n"
    (ulimit -f 128; printf '%s\n' "$line" >> "$INCIDENTS") || die 'Cannot write incident'
    # Keep the original marker for archive compatibility; never overwrite it.
    if [ "$n" -eq 1 ]; then
        printf '%s\n' "$up" > "$WORK/mark.first" || err 'Cannot write compatibility marker; incident log retained.'
    fi
    (ulimit -f 128; printf '%s\n' "$line" >> "$WORK/events.log") 2>/dev/null || err 'General event log full; incident log retained.'
    echo "Marked: incident #$n at $ts"
}
mark_cmd() {
    [ "$#" -eq 0 ] || die 'Usage: mark'
    ts=$(stamp); up=$(mono)
    operation_lock
    with_incident_lock mark_locked "$ts" "$up"
}
stop_cmd() {
    [ ! -f "$UNINSTALL" ] || die 'Uninstall in progress.'
    if running && [ ! -f "$BASE/finalizing" ]; then touch "$WORK/stop.request" || die 'Cannot request stop'; fi
    if [ -f "$BASE/active" ] && ! running && [ -s "$BASE/active" ] &&
      [ "$(cat "$BASE/active")" != "$(cat /proc/sys/kernel/random/boot_id)" ]; then
        rm -f "$BASE/active" "$BASE/finalizing" "$BASE/worker.pid" "$BASE/.archive.partial"
        if [ -d "$WORK" ]; then
            event "INTERRUPTED_BY_REBOOT"
            printf '%s\n' INTERRUPTED_BY_REBOOT > "$WORK/result.txt"
        fi
    fi
    i=0
    while [ -f "$BASE/active" ] && [ "$i" -lt 90 ]; do sleep 1; i=$((i+1)); done
    [ ! -f "$BASE/active" ] || die 'Worker still finalizing or interrupted; use status. Do not delete raw files.'
    [ ! -f "$UNINSTALL" ] || return 0
    if [ -f "$ARCH" ]; then
        echo "Archive: $ARCH"
        [ ! -f "$BASE/last-result.txt" ] || { printf 'Stop reason: '; cat "$BASE/last-result.txt"; }
    elif [ -d "$WORK" ]; then archive && echo "Archive: $ARCH" || die 'Archive failed; raw retained.'
    else echo 'No recording.'; fi
}
# Only KND tcpdump children with exact capture paths may be terminated if orphaned.
orphan_captures() {
    for proc in /proc/[0-9]*; do
        q=${proc##*/}
        [ "$(cat "$proc/comm" 2>/dev/null)" = tcpdump ] || continue
        st=$(starttime "$q")
        tr '\000' '\n' < "$proc/cmdline" 2>/dev/null | awk -v prefix="$RING/" '
          prev=="-w" && index($0,prefix)==1 {rest=substr($0,length(prefix)+1);if(rest~/^seg-[0-9]+\/(lan|wan)\.pcap$/) found=1}
          {prev=$0} END{exit !found}' || continue
        [ -n "$st" ] && [ "$(starttime "$q")" = "$st" ] || continue
        kill -TERM "$q" 2>/dev/null || :
        j=0
        while [ "$(starttime "$q")" = "$st" ] && [ "$(sed 's/^.*) //' "$proc/stat" 2>/dev/null | awk '{print $1}')" != Z ] && [ "$j" -lt 5 ]; do sleep 1; j=$((j+1)); done
        if [ "$(starttime "$q")" = "$st" ] && [ "$(sed 's/^.*) //' "$proc/stat" 2>/dev/null | awk '{print $1}')" != Z ]; then
            kill -KILL "$q" 2>/dev/null || :
            sleep 1
            [ "$(starttime "$q")" != "$st" ] || [ "$(sed 's/^.*) //' "$proc/stat" 2>/dev/null | awk '{print $1}')" = Z ] || return 1
        fi
    done
}
uninstall_cmd() {
    [ "$#" -eq 1 ] && [ "${1:-}" = --yes ] || die 'Uninstall permanently deletes all KND data. Confirm: kndctl uninstall --yes'
    owned || die 'Unknown work directory; refusing removal'
    operation_lock
    touch "$UNINSTALL" || die 'Cannot request uninstall'
    if [ -f "$BASE/lan.json" ] && [ -f /opt/etc/init.d/S99knd ]; then
        sh /opt/etc/init.d/S99knd stop || die 'Cannot stop KND web service; retry uninstall'
    fi
    if running && [ -d "$WORK" ]; then
        touch "$WORK/stop.request" || die 'Cannot stop capture'
    fi
    i=0
    while running && [ "$i" -lt 120 ]; do sleep 1; i=$((i+1)); done
    ! running || die 'KND worker still running; retry uninstall. No data removed.'
    orphan_captures || die 'A KND capture could not be stopped; retry uninstall.'
    if [ -f "$BASE/lan.json" ]; then
        rm -f /opt/etc/init.d/S99knd /opt/bin/knd-web || die 'Cannot remove KND web service'
    fi
    rm -rf "$BASE" && rm -f "$BIN" || die 'Removal failed'
    echo 'Keenetic Network Diagnostic and all its local data removed.'
}

root
case "${1:-install}" in
    install) install ;;
    *)
        owned || die 'Work directory is not recognized. Install first.'
        case "$1" in
            start) shift; start_cmd "$@" ;;
            status) status_cmd ;;
            interfaces) shift; [ "$#" -le 1 ] || die 'Usage: kndctl interfaces [all|IPv4]'; settings "${1:-all}" 0 5 auto auto; printf 'LAN=%s\nWAN=%s\n' "$LAN" "$WAN" ;;
            mark) shift; mark_cmd "$@" ;;
            stop) stop_cmd ;;
            uninstall) shift; uninstall_cmd "$@" ;;
            password) operation_lock; [ ! -f "$UNINSTALL" ] || die 'Uninstall in progress'; password_input set-password && sh /opt/etc/init.d/S99knd restart ;;
            _setup-lan) shift; password_input setup-lan "$@" ;;
            _run) shift; settings "$@"; [ -f "$BASE/active" ] && [ -d "$RING" ] && ! running || die "Worker already running or not initialized"; run_worker; ret=$?; rm -f "$BASE/active" "$BASE/finalizing" "$BASE/worker.pid"; exit "$ret" ;;
            *) die 'Usage: kndctl start|status|mark|stop|password|uninstall --yes' ;;
        esac ;;
esac
