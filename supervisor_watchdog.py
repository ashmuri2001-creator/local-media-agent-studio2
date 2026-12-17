"""Local Media Agent Supervisor Watchdog v2.0 (OPS-003).

- Monitors all four services: ComfyUI (8188), Ollama (11434), Studio Bridge (8787),
  and PC Guardian (8788).
- Structured JSONL log with 10MB rotation (outputs/supervisor_watchdog.jsonl).
- Circuit breaker: after 3 consecutive failures a service enters cooldown
  (alerts stop spamming) and an optional restart command from config is attempted.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_FILE = ROOT / "outputs" / "supervisor_watchdog.jsonl"
LOG_MAX_BYTES = 10 * 1024 * 1024

SERVICES = {
    "comfyui": {
        "url": "http://127.0.0.1:8188/system_stats",
        "recover_hint": "run start_studio.bat to restore RTX 4060 rendering",
        "restart_command": None,
    },
    "ollama": {
        "url": "http://127.0.0.1:11434/api/tags",
        "recover_hint": "run ollama serve",
        "restart_command": None,
    },
    "bridge": {
        "url": "http://127.0.0.1:8787/api/health",
        "recover_hint": "run start_gemini_studio.bat to connect the web studio",
        "restart_command": None,
    },
    "guardian": {
        "url": "http://127.0.0.1:8788/api/guardian/health",
        "recover_hint": "run start_pc_guardian.bat (normal user, not Administrator)",
        "restart_command": None,
    },
}

CIRCUIT_THRESHOLD = 3
COOLDOWN_SEC = 300.0


def load_watchdog_config() -> dict:
    try:
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8-sig"))
        return cfg.get("watchdog", {})
    except Exception:
        return {}


def load_pairing_token() -> str:
    try:
        data = json.loads((ROOT / "bridge_token.json").read_text(encoding="utf-8"))
        return str(data.get("token", ""))
    except Exception:
        return ""


def probe(url: str, timeout: float = 2.5, token: str = "") -> tuple[bool, str]:
    try:
        headers = {"X-Studio-Token": token} if token else {}
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200, f"HTTP {r.status}"
    except Exception as exc:
        return False, str(exc)[:120]


def read_gpu_stats() -> str:
    try:
        out = subprocess.check_output(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            timeout=3,
        ).strip()
        return out
    except Exception:
        return "nvidia-smi unavailable"


def log_event(event: dict) -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    if LOG_FILE.exists() and LOG_FILE.stat().st_size > LOG_MAX_BYTES:
        LOG_FILE.replace(LOG_FILE.with_suffix(".jsonl.1"))
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print(json.dumps(entry, ensure_ascii=False), flush=True)


def try_restart(name: str, command: str | None) -> bool:
    if not command:
        return False
    try:
        subprocess.Popen(command, shell=True, cwd=str(ROOT))
        log_event({"event": "restart_attempted", "service": name})
        return True
    except Exception as exc:
        log_event({"event": "restart_failed", "service": name, "error": str(exc)[:200]})
        return False


def main() -> None:
    log_line_cfg = load_watchdog_config()
    for name, cfg in log_line_cfg.get("services", {}).items():
        if name in SERVICES and cfg.get("restart_command"):
            SERVICES[name]["restart_command"] = cfg["restart_command"]

    token = load_pairing_token()
    log_event({"event": "watchdog_started", "services": list(SERVICES)})
    failures: dict[str, int] = {name: 0 for name in SERVICES}
    cooldown_until: dict[str, float] = {}
    restart_attempted: dict[str, float] = {}

    while True:
        gpu = read_gpu_stats()
        now = time.time()
        for name, svc in SERVICES.items():
            ok, detail = probe(svc["url"], token=token)
            if ok:
                if failures[name] >= CIRCUIT_THRESHOLD:
                    log_event({"event": "service_recovered", "service": name})
                failures[name] = 0
                cooldown_until.pop(name, None)
                continue

            failures[name] += 1
            in_cooldown = now < cooldown_until.get(name, 0.0)
            if failures[name] >= CIRCUIT_THRESHOLD and not in_cooldown:
                cooldown_until[name] = now + COOLDOWN_SEC
                log_event({
                    "event": "circuit_breaker_open",
                    "service": name,
                    "detail": detail,
                    "recover_hint": svc["recover_hint"],
                })
                last_attempt = restart_attempted.get(name, 0.0)
                if now - last_attempt > COOLDOWN_SEC:
                    restart_attempted[name] = now
                    try_restart(name, svc["restart_command"])
            elif failures[name] < CIRCUIT_THRESHOLD:
                log_event({"event": "service_down", "service": name, "failures": failures[name], "detail": detail})

        log_event({"event": "snapshot", "gpu": gpu})
        time.sleep(15)


if __name__ == "__main__":
    main()
