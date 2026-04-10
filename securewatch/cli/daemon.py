import subprocess
import sys
import os
import time
from datetime import datetime

PID_FILE = "data/securewatch.pid"

def start_daemon():
    if os.path.exists(PID_FILE):
        with open(PID_FILE, "r") as f:
            pid = f.read().strip()
        print(f"[Daemon] SecureWatch already running (PID {pid}).")
        print(f"[Daemon] Run 'python main.py daemon-stop' to stop it.")
        return

    log_path = "data/daemon.log"
    os.makedirs("data", exist_ok=True)

    with open(log_path, "a") as log:
        process = subprocess.Popen(
            [sys.executable, "main.py", "schedule"],
            stdout=log,
            stderr=log,
            start_new_session=True,
        )

    with open(PID_FILE, "w") as f:
        f.write(str(process.pid))

    print(f"[Daemon] SecureWatch started in background (PID {process.pid}).")
    print(f"[Daemon] Logs: {log_path}")
    print(f"[Daemon] Run 'python main.py daemon-stop' to stop.")

def stop_daemon():
    if not os.path.exists(PID_FILE):
        print("[Daemon] No running instance found.")
        return

    with open(PID_FILE, "r") as f:
        pid = int(f.read().strip())

    try:
        os.kill(pid, 15)
        os.remove(PID_FILE)
        print(f"[Daemon] SecureWatch stopped (PID {pid}).")
    except ProcessLookupError:
        os.remove(PID_FILE)
        print(f"[Daemon] Process {pid} not found — cleaned up PID file.")
    except Exception as e:
        print(f"[Daemon] Error stopping: {e}")

def daemon_status():
    if not os.path.exists(PID_FILE):
        print("[Daemon] Status: NOT RUNNING")
        return

    with open(PID_FILE, "r") as f:
        pid = f.read().strip()

    try:
        os.kill(int(pid), 0)
        print(f"[Daemon] Status: RUNNING (PID {pid})")
        if os.path.exists("data/daemon.log"):
            print(f"[Daemon] Last log lines:")
            with open("data/daemon.log", "r") as f:
                lines = f.readlines()
                for line in lines[-5:]:
                    print(f"  {line.rstrip()}")
    except ProcessLookupError:
        print(f"[Daemon] Status: DEAD (stale PID file removed)")
        os.remove(PID_FILE)