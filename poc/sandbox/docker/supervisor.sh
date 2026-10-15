# Sandbox supervisor: PID 1 of every Docker sandbox. Runs as SUPERVISOR_UID,
# which differs from the agent's uid, so the agent (no CAP_KILL) cannot signal it.
#
# $1 = self-destruct deadline in seconds. If the runner disappears, the sandbox
# still exits once the deadline sleep ends (the stopped container is removed by
# the next substrate's start-up reaper; see adapter.py ``reap_stale``).
#
# On SIGUSR1 it prints the sandbox's own cgroup v2 counters to the container log,
# framed by a sequence number. The report uses shell builtins only (no fork), so
# it still works when the agent has exhausted the pids limit. pids.current is
# the number of tasks in the sandbox: at rest, only the supervisor and its
# deadline sleep, so anything above that is an agent process still alive.
#
# The same report carries the egress observations (R-EGRESS-GATEWAY), read from
# the sandbox's own network namespace: no-route and datagram counters from
# /proc/net/snmp{,6}, and every neighbour-table entry (one per on-link address
# the sandbox tried to reach). The agent cannot reset or forge any of them.
n=0
report() {
  n=$((n + 1))
  for f in memory.events pids.events cpu.stat; do
    if [ -r "/sys/fs/cgroup/$f" ]; then
      while read -r k v; do echo "@@probe $n $f $k $v"; done < "/sys/fs/cgroup/$f"
    fi
  done
  if [ -r /sys/fs/cgroup/pids.current ]; then
    read -r v < /sys/fs/cgroup/pids.current && echo "@@probe $n pids.current current $v"
  fi
  if [ -r /proc/net/snmp ]; then
    # Lines come in pairs per protocol: a header of names, then the values.
    while read -r proto names && read -r _ values; do
      case $proto in
        Ip:|Udp:)
          # Split on purpose: the kernel writes one row of integers.
          # shellcheck disable=SC2086
          set -- $values
          for k in $names; do
            [ $# -gt 0 ] || break
            case $k in OutNoRoutes|OutDatagrams) echo "@@probe $n snmp.${proto%:} $k $1" ;; esac
            shift
          done ;;
      esac
    done < /proc/net/snmp
  fi
  if [ -r /proc/net/snmp6 ]; then
    while read -r k v; do
      case $k in Ip6OutNoRoutes|Udp6OutDatagrams) echo "@@probe $n snmp6 $k $v" ;; esac
    done < /proc/net/snmp6
  fi
  if [ -r /proc/net/arp ]; then
    while read -r ip _; do
      case $ip in [0-9]*) echo "@@probe $n neigh $ip 1" ;; esac
    done < /proc/net/arp
  fi
  echo "@@end $n"
}
trap report USR1
sleep "$1" &
deadline_pid=$!
echo "@@ready"
# `wait` returns early whenever the USR1 trap fires; keep waiting until the
# deadline sleep itself has exited.
while kill -0 "$deadline_pid" 2>/dev/null; do wait "$deadline_pid"; done
