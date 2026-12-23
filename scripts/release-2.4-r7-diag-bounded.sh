#!/bin/bash
# Bounded, streamed execution helpers for the R7 diagnostic orchestrator.

r7_bounded_now_ms() { # $1=var
  local __var="$1" __e="${EPOCHREALTIME:-}" __sec __frac
  if [[ "$__e" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
    __sec="${BASH_REMATCH[1]}"
    __frac="${BASH_REMATCH[2]}"
    while [ "${#__frac}" -lt 3 ]; do __frac="${__frac}0"; done
    printf -v "$__var" '%s' "${__sec}${__frac:0:3}"
  else
    printf -v "$__var" '%s' "$(date +%s%3N)"
  fi
}

r7_bounded_redact_stream() {
  awk '{ gsub(/dht_[A-Za-z0-9]+/, "[REDACTED]"); print; fflush() }'
}

r7_bounded_attempt_timeout() { # remaining_s reserve_s cap_s min_s -> prints bounded seconds
  local __remaining="$1" __reserve="$2" __cap="$3" __min="$4" __avail
  __avail=$((__remaining - __reserve))
  if [ "$__avail" -gt "$__cap" ]; then __avail="$__cap"; fi
  if [ "$__avail" -lt "$__min" ]; then return 1; fi
  printf '%s\n' "$__avail"
}

r7_bounded_terminate_group() { # pgid grace_seconds
  local __pgid="$1" __grace_s="${2:-5}" __t0 __now __deadline
  [ -n "$__pgid" ] || return 0
  kill -TERM -- "-$__pgid" 2>/dev/null || true
  r7_bounded_now_ms __t0
  __deadline=$((__t0 + __grace_s * 1000))
  while kill -0 -- "-$__pgid" 2>/dev/null; do
    r7_bounded_now_ms __now
    [ "$__now" -ge "$__deadline" ] && break
    sleep 0.02
  done
  kill -KILL -- "-$__pgid" 2>/dev/null || true
  return 0
}

r7_bounded_stream() { # timeout_s logfile stdin_file statusfile cmd...
  local timeout_s="$1" logfile="$2" stdin_file="$3" statusfile="$4"
  shift 4
  local grace_s="${R7_BOUNDED_KILL_AFTER_SECONDS:-5}"
  local drain_ms="${R7_BOUNDED_DRAIN_MS:-1000}"
  local tmp fifo pidfile rcfile filter_rcfile log_rcfile logpid cmd_pid pgid
  local t0 t1 deadline now timed_out=0 drain_kill=0 had_e=0 cmd_rc=""
  local filter_rc="" log_rc=""
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/r7-bounded-stream.XXXXXX")"
  fifo="$tmp/out.fifo"; pidfile="$tmp/cmd.pid"; rcfile="$tmp/cmd.rc"
  filter_rcfile="$tmp/filter.rc"; log_rcfile="$tmp/log.rc"
  mkfifo "$fifo"
  : > "$logfile"
  case $- in *e*) had_e=1 ;; esac
  set +e
  (
    r7_bounded_redact_stream < "$fifo" | tee "$logfile"
    local -a __ps=("${PIPESTATUS[@]}")
    printf '%s\n' "${__ps[0]:-124}" > "$filter_rcfile"
    printf '%s\n' "${__ps[1]:-124}" > "$log_rcfile"
  ) &
  logpid=$!
  if [ -n "$stdin_file" ]; then
    setsid bash -c 'echo $$ > "$1"; rcfile="$2"; shift 2; "$@"; rc=$?; printf "%s\n" "$rc" > "$rcfile"; exit "$rc"' \
      r7-bounded "$pidfile" "$rcfile" "$@" < "$stdin_file" > "$fifo" 2>&1 &
  else
    setsid bash -c 'echo $$ > "$1"; rcfile="$2"; shift 2; "$@"; rc=$?; printf "%s\n" "$rc" > "$rcfile"; exit "$rc"' \
      r7-bounded "$pidfile" "$rcfile" "$@" > "$fifo" 2>&1 &
  fi
  cmd_pid=$!
  r7_bounded_now_ms t0
  deadline=$((t0 + timeout_s * 1000))
  pgid=""
  while :; do
    if [ -z "$pgid" ] && [ -r "$pidfile" ]; then
      IFS= read -r pgid < "$pidfile" || true
    fi
    [ -r "$rcfile" ] && break
    r7_bounded_now_ms now
    if [ "$now" -ge "$deadline" ]; then
      timed_out=1
      break
    fi
    sleep 0.05
  done
  [ -n "$pgid" ] || [ ! -r "$pidfile" ] || IFS= read -r pgid < "$pidfile" || true
  if [ -n "$pgid" ]; then
    if [ "$timed_out" = 1 ]; then
      r7_bounded_terminate_group "$pgid" "$grace_s"
    else
      wait "$cmd_pid" 2>/dev/null || true
      local drain_deadline
      r7_bounded_now_ms drain_deadline
      drain_deadline=$((drain_deadline + drain_ms))
      while kill -0 "$logpid" 2>/dev/null; do
        r7_bounded_now_ms now
        [ "$now" -ge "$drain_deadline" ] && break
        sleep 0.02
      done
      if kill -0 "$logpid" 2>/dev/null; then
        drain_kill=1
        r7_bounded_terminate_group "$pgid" "$grace_s"
      fi
    fi
  fi
  if [ "$timed_out" = 1 ] || [ "$drain_kill" = 1 ]; then
    wait "$cmd_pid" 2>/dev/null || true
  fi
  local red_deadline
  r7_bounded_now_ms red_deadline
  red_deadline=$((red_deadline + grace_s * 1000))
  while kill -0 "$logpid" 2>/dev/null; do
    r7_bounded_now_ms now
    [ "$now" -ge "$red_deadline" ] && break
    sleep 0.02
  done
  if kill -0 "$logpid" 2>/dev/null; then
    kill -KILL "$logpid" 2>/dev/null || true
    drain_kill=1
  fi
  wait "$logpid" 2>/dev/null || true
  r7_bounded_now_ms t1
  [ "$had_e" = 1 ] && set -e
  [ -r "$rcfile" ] && { IFS= read -r cmd_rc < "$rcfile" || true; }
  [ -r "$filter_rcfile" ] && { IFS= read -r filter_rc < "$filter_rcfile" || true; }
  [ -r "$log_rcfile" ] && { IFS= read -r log_rc < "$log_rcfile" || true; }
  rm -rf "$tmp"
  R7_BOUNDED_TIMEOUT=0
  R7_BOUNDED_RC="${cmd_rc:-124}"
  R7_BOUNDED_FILTER_RC="${filter_rc:-124}"
  R7_BOUNDED_LOG_RC="${log_rc:-124}"
  R7_BOUNDED_DURATION_MS=$((t1 - t0))
  if [ -n "$cmd_rc" ]; then
    R7_BOUNDED_OUTCOME=normal
    if [ "$timed_out" = 1 ] || [ "$drain_kill" = 1 ] || [ -z "$filter_rc" ] || [ -z "$log_rc" ] \
      || [ "$R7_BOUNDED_FILTER_RC" != 0 ] || [ "$R7_BOUNDED_LOG_RC" != 0 ]; then
      R7_BOUNDED_OUTCOME=stream-failure
    fi
  else
    R7_BOUNDED_TIMEOUT=1
    R7_BOUNDED_OUTCOME=timeout
    if [ "$drain_kill" = 1 ] || { [ -n "$filter_rc" ] && [ "$filter_rc" != 0 ]; } \
      || { [ -n "$log_rc" ] && [ "$log_rc" != 0 ]; }; then
      R7_BOUNDED_OUTCOME=stream-failure
    fi
  fi
  printf 'outcome=%s rc=%s timeout=%s duration_ms=%s filter_rc=%s log_rc=%s\n' \
    "$R7_BOUNDED_OUTCOME" "$R7_BOUNDED_RC" "$R7_BOUNDED_TIMEOUT" \
    "$R7_BOUNDED_DURATION_MS" "$R7_BOUNDED_FILTER_RC" "$R7_BOUNDED_LOG_RC" > "$statusfile"
}

r7_bounded_capture() { # timeout_s outfile errfile stdin_file statusfile cmd...
  local timeout_s="$1" outfile="$2" errfile="$3" stdin_file="$4" statusfile="$5"
  shift 5
  local grace_s="${R7_BOUNDED_KILL_AFTER_SECONDS:-5}"
  local tmp pidfile rcfile cmd_pid pgid t0 t1 deadline now timed_out=0 had_e=0
  local cmd_rc=""
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/r7-bounded-capture.XXXXXX")"
  pidfile="$tmp/cmd.pid"; rcfile="$tmp/cmd.rc"
  : > "$outfile"
  : > "$errfile"
  case $- in *e*) had_e=1 ;; esac
  set +e
  if [ -n "$stdin_file" ]; then
    setsid bash -c 'echo $$ > "$1"; rcfile="$2"; shift 2; "$@"; rc=$?; printf "%s\n" "$rc" > "$rcfile"; exit "$rc"' \
      r7-bounded "$pidfile" "$rcfile" "$@" < "$stdin_file" > "$outfile" 2> "$errfile" &
  else
    setsid bash -c 'echo $$ > "$1"; rcfile="$2"; shift 2; "$@"; rc=$?; printf "%s\n" "$rc" > "$rcfile"; exit "$rc"' \
      r7-bounded "$pidfile" "$rcfile" "$@" > "$outfile" 2> "$errfile" &
  fi
  cmd_pid=$!
  r7_bounded_now_ms t0
  deadline=$((t0 + timeout_s * 1000))
  pgid=""
  while :; do
    if [ -z "$pgid" ] && [ -r "$pidfile" ]; then
      IFS= read -r pgid < "$pidfile" || true
    fi
    [ -r "$rcfile" ] && break
    r7_bounded_now_ms now
    if [ "$now" -ge "$deadline" ]; then
      timed_out=1
      break
    fi
    sleep 0.05
  done
  [ -n "$pgid" ] || [ ! -r "$pidfile" ] || IFS= read -r pgid < "$pidfile" || true
  [ -n "$pgid" ] || pgid="$cmd_pid"
  if [ "$timed_out" = 1 ]; then
    r7_bounded_terminate_group "$pgid" "$grace_s"
  else
    wait "$cmd_pid" 2>/dev/null || true
    r7_bounded_terminate_group "$pgid" "$grace_s"
  fi
  wait "$cmd_pid" 2>/dev/null || true
  r7_bounded_now_ms t1
  [ "$had_e" = 1 ] && set -e
  [ -r "$rcfile" ] && { IFS= read -r cmd_rc < "$rcfile" || true; }
  rm -rf "$tmp"
  R7_BOUNDED_TIMEOUT=0
  R7_BOUNDED_RC="${cmd_rc:-124}"
  R7_BOUNDED_DURATION_MS=$((t1 - t0))
  if [ -n "$cmd_rc" ]; then
    R7_BOUNDED_OUTCOME=normal
  else
    R7_BOUNDED_TIMEOUT=1
    R7_BOUNDED_OUTCOME=timeout
  fi
  printf 'outcome=%s rc=%s timeout=%s duration_ms=%s out_bytes=%s err_bytes=%s\n' \
    "$R7_BOUNDED_OUTCOME" "$R7_BOUNDED_RC" "$R7_BOUNDED_TIMEOUT" \
    "$R7_BOUNDED_DURATION_MS" "$(wc -c < "$outfile" 2>/dev/null || echo 0)" \
    "$(wc -c < "$errfile" 2>/dev/null || echo 0)" > "$statusfile"
}
