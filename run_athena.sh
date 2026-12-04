#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# Security invariant: never run decoy listeners or broker/gateway as root.
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  echo "ERROR: Refusing to run ATHENA services as root. Run as an unprivileged user." >&2
  exit 1
fi

PYTHON_BIN="${ATHENA_PYTHON:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  else
    PYTHON_BIN="$(command -v python3)"
  fi
fi

LOG_DIR="$ROOT_DIR/logs"
PID_DIR="$LOG_DIR/pids"
mkdir -p "$LOG_DIR" "$PID_DIR"

load_env_file() {
  local env_file="$1"
  if [[ -f "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
  fi
}

load_env_file "$ROOT_DIR/broker/.env"
load_env_file "$ROOT_DIR/.env"

export PYTHONUNBUFFERED=1
export ATHENA_GATEWAY_URL="${ATHENA_GATEWAY_URL:-http://127.0.0.1:8000}"
export ATHENA_BACKEND_URL="${ATHENA_BACKEND_URL:-http://127.0.0.1:8001}"
export ATHENA_HOST="${ATHENA_HOST:-127.0.0.1}"
export ATHENA_PORT="${ATHENA_PORT:-8090}"

start_service() {
  local name="$1"
  shift
  local pid_file="$PID_DIR/${name}.pid"
  local log_file="$LOG_DIR/${name}.log"

  if [[ -f "$pid_file" ]]; then
    local existing_pid
    existing_pid="$(cat "$pid_file")"
    if [[ -n "$existing_pid" ]] && kill -0 "$existing_pid" 2>/dev/null; then
      echo "$name already running (PID $existing_pid)"
      return 0
    fi
    rm -f "$pid_file"
  fi

  nohup "$@" >"$log_file" 2>&1 < /dev/null &
  local pid=$!
  echo "$pid" > "$pid_file"
  echo "Started $name (PID $pid) -> $log_file"
}

stop_service() {
  local name="$1"
  local pid_file="$PID_DIR/${name}.pid"
  if [[ ! -f "$pid_file" ]]; then
    echo "$name not running"
    return 0
  fi
  local pid
  pid="$(cat "$pid_file")"
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in {1..20}; do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
    echo "Stopped $name (PID $pid)"
  else
    echo "$name was not alive"
  fi
  rm -f "$pid_file"
}

status_service() {
  local name="$1"
  local port="$2"
  local pid_file="$PID_DIR/${name}.pid"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file")"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "$name: RUNNING (PID $pid, port $port)"
      return 0
    fi
  fi
  echo "$name: STOPPED (port $port)"
}

start_target() {
  local target="$1"
  case "$target" in
    honeypot)
      start_service honeypot "$PYTHON_BIN" -m honeypot.main --config "$ROOT_DIR/honeypot/config.yaml"
      ;;
    gateway)
      GATEWAY_PYTHON="${ATHENA_GATEWAY_PYTHON:-}"
      if [[ -z "$GATEWAY_PYTHON" ]]; then
        if "$PYTHON_BIN" -c "import torch" 2>/dev/null; then
          GATEWAY_PYTHON="$PYTHON_BIN"
        elif [[ -x "$ROOT_DIR/gateway/.venv/bin/python" ]]; then
          GATEWAY_PYTHON="$ROOT_DIR/gateway/.venv/bin/python"
        else
          GATEWAY_PYTHON="$PYTHON_BIN"
        fi
      fi
      if ! "$GATEWAY_PYTHON" -c "import torch, ollama" 2>/dev/null; then
        echo "WARNING: $GATEWAY_PYTHON is missing 'torch' or 'ollama'. Install them or set ATHENA_GATEWAY_PYTHON before starting gateway (port 8000)." >&2
      fi
      if [[ -f "$ROOT_DIR/gateway/gateway_app.py" ]]; then
        start_service gateway "$GATEWAY_PYTHON" -m uvicorn --app-dir "$ROOT_DIR/gateway" gateway_app:app --host 127.0.0.1 --port 8000
      else
        start_service gateway "$GATEWAY_PYTHON" -m uvicorn gateway_app:app --host 127.0.0.1 --port 8000
      fi
      ;;
    backend)
      "$PYTHON_BIN" "$ROOT_DIR/backend/project/manage.py" migrate --noinput >/dev/null
      start_service backend "$PYTHON_BIN" "$ROOT_DIR/backend/project/manage.py" runserver 127.0.0.1:8001 --noreload
      ;;
    broker)
      start_service broker "$PYTHON_BIN" -m uvicorn broker.main:app --host 127.0.0.1 --port 8090
      ;;
    core)
      start_target honeypot
      start_target gateway
      start_target broker
      ;;
    all)
      start_target honeypot
      start_target backend
      start_target gateway
      start_target broker
      ;;
    *)
      echo "Unknown target: $target (expected: honeypot|gateway|backend|broker|core|all)" >&2
      exit 1
      ;;
  esac
}

cmd="${1:-help}"
target="${2:-all}"

case "$cmd" in
  start)
    start_target "$target"
    ;;
  stop)
    for svc in broker gateway backend honeypot; do
      stop_service "$svc"
    done
    ;;
  status)
    status_service honeypot 8088
    status_service gateway 8000
    status_service backend 8001
    status_service broker 8090
    ;;
  test)
    "$PYTHON_BIN" -m pytest broker/test_broker.py honeypot/tests honeypot/test_honeypot.py -v
    "$PYTHON_BIN" backend/project/manage.py test guard -v 2
    ;;
  *)
    cat <<EOF
Usage: ./run_athena.sh <command> [target]

Commands:
  start [all|core|honeypot|gateway|backend|broker]
      Start services on designated ports:
        gateway  -> 127.0.0.1:8000
        backend  -> 127.0.0.1:8001
        honeypot -> 127.0.0.1:8088 (HTTP decoy) + 2222/2525/2121
        broker   -> 127.0.0.1:8090
  stop    Stop all background ATHENA services
  status  Show running state of each service
  test    Run broker, honeypot, and backend test suites
EOF
    ;;
esac
