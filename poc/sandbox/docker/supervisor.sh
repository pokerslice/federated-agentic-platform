# Sandbox supervisor: PID 1 of every Docker sandbox. Runs as SUPERVISOR_UID,
# which differs from the agent's uid, so the agent (no CAP_KILL) cannot signal it.
#
# $1 = self-destruct deadline in seconds. If the runner disappears, the sandbox
# still exits (and `--rm` removes it) once the deadline sleep ends.
#
# On SIGUSR1 it prints the sandbox's own cgroup v2 counters to the container log,
# framed by a sequence number. The report uses shell builtins only (no fork), so
# it still works when the agent has exhausted the pids limit.
n=0
report() {
  n=$((n + 1))
  for f in memory.events pids.events cpu.stat; do
    if [ -r "/sys/fs/cgroup/$f" ]; then
      while read -r k v; do echo "@@probe $n $f $k $v"; done < "/sys/fs/cgroup/$f"
    fi
  done
  echo "@@end $n"
}
trap report USR1
sleep "$1" &
deadline_pid=$!
echo "@@ready"
# `wait` returns early whenever the USR1 trap fires; keep waiting until the
# deadline sleep itself has exited.
while kill -0 "$deadline_pid" 2>/dev/null; do wait "$deadline_pid"; done
