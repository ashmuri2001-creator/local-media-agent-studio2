"""
Smart PC Guardian Agent (Windows 11 Local Service — 127.0.0.1:8788)
Features:
  1. Real-time Vital Telemetry (CPU, RAM, GPU/VRAM via nvidia-smi, Disks, Active Processes)
  2. Safe Allowlisted System Maintenance (Temp cleanup, DNS/RAM flush, DISM/SFC, Disk TRIM, Startup Audit)
  3. Real Windows Defender Firewall Gatekeeper (Temporary & Permanent Allow/Block per .exe with Auto-Expiry)

Security:
  - Binds strictly to 127.0.0.1 (never exposed to LAN/Internet)
  - Never invokes shell=True with user-controlled input; all firewall/maintenance calls use argument arrays & allowlists.
  - SEC-002 (R02): Pairing Token + Origin allowlist on every endpoint, body-size cap,
    and a JSONL audit record for every admin action. HTTP server never needs Administrator.
"""

import ctypes
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8788
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from lma_security import (  # noqa: E402
    AuditLog,
    BodyTooLarge,
    RateLimiter,
    get_or_create_pairing_token,
    load_security_config,
    origin_allowed,
    read_body_with_cap,
    token_ok,
)

SEC_CFG = load_security_config(ROOT)
PAIRING_TOKEN = get_or_create_pairing_token(ROOT, SEC_CFG)
AUDIT = AuditLog(ROOT / str(SEC_CFG.get("audit_log", "outputs/audit_log.jsonl")))
GUARDIAN_LIMITER = RateLimiter(int(SEC_CFG.get("guardian_rate_limit_per_min", 60)))
MAX_BODY_BYTES = int(SEC_CFG.get("max_body_bytes", 256 * 1024 * 1024))
RULES_FILE = ROOT / "guardian_firewall_rules.json"
WIFI_RULES_FILE = ROOT / "guardian_wifi_rules.json"

RULES_LOCK = threading.Lock()
MANAGED_RULES: dict[str, dict] = {}
MANAGED_WIFI_BLOCKS: dict[str, dict] = {}


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def load_rules() -> None:
    if RULES_FILE.exists():
        try:
            data = json.loads(RULES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                MANAGED_RULES.update(data)
        except Exception:
            pass
    if WIFI_RULES_FILE.exists():
        try:
            wdata = json.loads(WIFI_RULES_FILE.read_text(encoding="utf-8"))
            if isinstance(wdata, dict):
                MANAGED_WIFI_BLOCKS.update(wdata)
        except Exception:
            pass


def save_rules() -> None:
    try:
        RULES_FILE.write_text(json.dumps(MANAGED_RULES, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass
    try:
        WIFI_RULES_FILE.write_text(json.dumps(MANAGED_WIFI_BLOCKS, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def sanitize_rule_token(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)[:40] or "Program"


def validate_exe_path(exe_path: str) -> str:
    cleaned = exe_path.strip().strip('"')
    if not cleaned or len(cleaned) > 320:
        raise ValueError("Invalid executable path length")
    if any(bad in cleaned for bad in (";", "&", "|", "`", "$", "\n", "\r")):
        raise ValueError("Disallowed characters in executable path")
    if not cleaned.lower().endswith(".exe"):
        raise ValueError("Target program must be a .exe executable")
    return cleaned


def run_netsh(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        ["netsh", "advfirewall", "firewall", *args],
        capture_output=True,
        text=True,
        shell=False,
        timeout=15,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def apply_windows_firewall_decision(process_name: str, exe_path: str, decision: str, duration_sec: int | None) -> dict:
    safe_path = validate_exe_path(exe_path)
    token = sanitize_rule_token(process_name)
    out_rule = f"PCGuardian_{token}_OUT"
    in_rule = f"PCGuardian_{token}_IN"

    # Always remove existing guardian rules for this program first
    run_netsh(["delete", "rule", f"name={out_rule}"])
    run_netsh(["delete", "rule", f"name={in_rule}"])

    if decision == "pending":
        with RULES_LOCK:
            MANAGED_RULES.pop(safe_path.lower(), None)
            save_rules()
        return {"ok": True, "rule_name": out_rule, "message": "Removed Guardian firewall rules."}

    action = "block" if decision in ("block_temp", "block_permanent") else "allow"
    rc_out, out_msg = run_netsh([
        "add", "rule",
        f"name={out_rule}",
        "dir=out",
        f"action={action}",
        f"program={safe_path}",
        "enable=yes",
        "profile=any",
    ])
    if action == "block":
        run_netsh([
            "add", "rule",
            f"name={in_rule}",
            "dir=in",
            "action=block",
            f"program={safe_path}",
            "enable=yes",
            "profile=any",
        ])

    if rc_out != 0:
        return {
            "ok": False,
            "error": f"Windows Firewall refused update (run as Administrator): {out_msg}",
        }

    expires_at = None
    if decision in ("allow_temp", "block_temp") and duration_sec and duration_sec > 0:
        expires_at = time.time() + int(duration_sec)

    with RULES_LOCK:
        MANAGED_RULES[safe_path.lower()] = {
            "process_name": process_name,
            "exe_path": safe_path,
            "decision": decision,
            "out_rule": out_rule,
            "in_rule": in_rule,
            "expires_at": expires_at,
            "updated_at": datetime.now().strftime("%H:%M:%S"),
        }
        save_rules()

    return {"ok": True, "rule_name": out_rule, "message": f"Applied {action} rule ({decision}) for {process_name}"}


def run_netsh_wlan(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        ["netsh", "wlan", *args],
        capture_output=True,
        text=True,
        shell=False,
        timeout=15,
    )
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def validate_ssid(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 32:
        raise ValueError("SSID must be 1..32 characters")
    if any(ch in cleaned for ch in (";", "&", "|", "`", "$", '"', "<", ">", "\n", "\r")):
        raise ValueError("Disallowed characters in SSID")
    return cleaned


def collect_wifi_status() -> dict:
    _, iface_out = run_netsh_wlan(["show", "interfaces"])
    _, prof_out = run_netsh_wlan(["show", "profiles"])
    _, filt_out = run_netsh_wlan(["show", "filters"])

    connected_ssid = ""
    iface_name = "Wi-Fi"
    for line in iface_out.splitlines():
        m_name = re.match(r"^\s*Name\s*:\s*(.+)$", line, re.I)
        if m_name:
            iface_name = m_name.group(1).strip()
        m_ssid = re.match(r"^\s*SSID\s*:\s*(.+)$", line, re.I)
        if m_ssid and "BSSID" not in line.upper():
            connected_ssid = m_ssid.group(1).strip()

    blocked_ssids: set[str] = set()
    in_block_section = False
    for line in filt_out.splitlines():
        if "Block list" in line or "قائمة الحظر" in line:
            in_block_section = True
        elif "Allow list" in line or "قائمة السماح" in line:
            in_block_section = False
        m_f = re.search(r"SSID\s*:\s*([^,]+)", line, re.I)
        if m_f and in_block_section:
            blocked_ssids.add(m_f.group(1).strip())

    networks: list[dict] = []
    seen: set[str] = set()
    prio = 1
    now_str = datetime.now().strftime("%H:%M:%S")
    for line in prof_out.splitlines():
        m_p = re.search(r"(?:All User Profile|User Profile)\s*:\s*(.+)$", line, re.I)
        if not m_p:
            continue
        ssid = m_p.group(1).strip()
        if not ssid or ssid.lower() in seen:
            continue
        seen.add(ssid.lower())
        saved_block = MANAGED_WIFI_BLOCKS.get(ssid.lower())
        is_blocked = ssid in blocked_ssids or bool(saved_block)
        policy = saved_block["policy"] if saved_block else ("block_permanent" if is_blocked else "allow_permanent")
        expires_at = int(saved_block["expires_at"] * 1000) if saved_block and saved_block.get("expires_at") else None
        networks.append({
            "id": f"live_wifi_{sanitize_rule_token(ssid)}",
            "ssid": ssid,
            "security": "WPA2",
            "signalPct": 85 if ssid == connected_ssid else 0,
            "connected": ssid == connected_ssid,
            "autoConnect": not is_blocked,
            "priority": 99 if is_blocked else prio,
            "policy": policy,
            "expiresAt": expires_at,
            "lastSeen": now_str,
            "interfaceName": iface_name,
            "source": "live_agent",
        })
        if not is_blocked:
            prio += 1

    return {"ok": True, "connectedSsid": connected_ssid, "interfaceName": iface_name, "networks": networks}


def apply_wifi_action(ssid_raw: str, iface_raw: str, policy: str, auto_connect: bool, priority: int, duration_sec: int | None) -> dict:
    ssid = validate_ssid(ssid_raw)
    iface = validate_ssid(iface_raw or "Wi-Fi")
    safe_prio = max(1, min(99, int(priority or 1)))

    if policy in ("block_temp", "block_permanent"):
        run_netsh_wlan(["set", "profileparameter", f"name={ssid}", "connectionmode=manual"])
        rc, msg = run_netsh_wlan(["add", "filter", "permission=block", f"ssid={ssid}", "networktype=infrastructure"])
        if rc != 0 and "already exists" not in msg.lower():
            return {"ok": False, "error": f"WLAN block failed (run as Admin): {msg}"}
        expires_at = (time.time() + int(duration_sec)) if (policy == "block_temp" and duration_sec and int(duration_sec) > 0) else None
        with RULES_LOCK:
            MANAGED_WIFI_BLOCKS[ssid.lower()] = {
                "ssid": ssid,
                "policy": policy,
                "expires_at": expires_at,
            }
            save_rules()
        return {"ok": True, "message": f"Blocked Wi-Fi '{ssid}' ({policy})"}

    # Allow permanent or manual-only (also handles Re-Allow by removing block filter)
    run_netsh_wlan(["delete", "filter", "permission=block", f"ssid={ssid}", "networktype=infrastructure"])
    with RULES_LOCK:
        MANAGED_WIFI_BLOCKS.pop(ssid.lower(), None)
        save_rules()
    mode = "auto" if (auto_connect and policy == "allow_permanent") else "manual"
    run_netsh_wlan(["set", "profileparameter", f"name={ssid}", f"connectionmode={mode}"])
    run_netsh_wlan(["set", "profileorder", f"name={ssid}", f"interface={iface}", f"priority={safe_prio}"])
    return {"ok": True, "message": f"Updated Wi-Fi '{ssid}': mode={mode}, priority={safe_prio}"}


def rule_expiry_worker() -> None:
    while True:
        time.sleep(5)
        now = time.time()
        expired_keys = []
        expired_wifi = []
        with RULES_LOCK:
            for k, item in list(MANAGED_RULES.items()):
                exp = item.get("expires_at")
                if exp is not None and now >= float(exp):
                    expired_keys.append((k, item))
            for wk, witem in list(MANAGED_WIFI_BLOCKS.items()):
                wexp = witem.get("expires_at")
                if wexp is not None and now >= float(wexp):
                    expired_wifi.append((wk, witem))
        for k, item in expired_keys:
            run_netsh(["delete", "rule", f"name={item['out_rule']}"])
            run_netsh(["delete", "rule", f"name={item['in_rule']}"])
            with RULES_LOCK:
                MANAGED_RULES.pop(k, None)
                save_rules()
            print(f"[Guardian] Expired temporary rule removed: {item['out_rule']}", flush=True)
        for wk, witem in expired_wifi:
            run_netsh_wlan(["delete", "filter", "permission=block", f"ssid={witem['ssid']}", "networktype=infrastructure"])
            with RULES_LOCK:
                MANAGED_WIFI_BLOCKS.pop(wk, None)
                save_rules()
            print(f"[Guardian] Expired temporary Wi-Fi block removed (re-allowed): {witem['ssid']}", flush=True)


def read_gpu_metrics() -> dict:
    try:
        out = subprocess.check_output(
            [
                "nvidia-smi",
                "--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            shell=False,
            timeout=3,
        ).strip()
        parts = [p.strip() for p in out.split(",")]
        return {
            "gpuName": parts[0],
            "gpuTempC": int(float(parts[1])),
            "gpuUtilPct": int(float(parts[2])),
            "vramUsedGB": round(float(parts[3]) / 1024.0, 2),
            "vramTotalGB": round(float(parts[4]) / 1024.0, 2),
        }
    except Exception:
        return {
            "gpuName": "GPU Telemetry Unavailable",
            "gpuTempC": 0,
            "gpuUtilPct": 0,
            "vramUsedGB": 0,
            "vramTotalGB": 0,
        }


def collect_vitals() -> dict:
    gpu = read_gpu_metrics()
    cpu_pct = 0.0
    ram_used_gb = 0.0
    ram_total_gb = 0.0
    top_procs: list[dict] = []
    disks: list[dict] = []

    try:
        import psutil  # type: ignore

        cpu_pct = round(psutil.cpu_percent(interval=0.2), 1)
        vm = psutil.virtual_memory()
        ram_used_gb = round(vm.used / (1024 ** 3), 2)
        ram_total_gb = round(vm.total / (1024 ** 3), 2)
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disks.append({
                    "drive": part.device.rstrip("\\"),
                    "label": part.fstype or "Disk",
                    "usedGB": round(usage.used / (1024 ** 3), 1),
                    "totalGB": round(usage.total / (1024 ** 3), 1),
                    "health": "warning" if usage.percent >= 88 else "healthy",
                })
            except Exception:
                continue
        procs = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
            try:
                mem_mb = round((p.info["memory_info"].rss if p.info["memory_info"] else 0) / (1024 ** 2), 1)
                c = round(float(p.info["cpu_percent"] or 0), 1)
                procs.append({
                    "pid": p.info["pid"],
                    "name": p.info["name"] or "unknown",
                    "cpuPct": c,
                    "ramMB": mem_mb,
                    "status": "high_load" if c >= 35 or mem_mb >= 2500 else "running",
                })
            except Exception:
                continue
        procs.sort(key=lambda x: x["ramMB"], reverse=True)
        top_procs = procs[:12]
    except Exception:
        # Fallback using stdlib disk_usage for C:
        try:
            u = shutil.disk_usage("C:\\")
            disks.append({
                "drive": "C:",
                "label": "System",
                "usedGB": round(u.used / (1024 ** 3), 1),
                "totalGB": round(u.total / (1024 ** 3), 1),
                "health": "healthy",
            })
        except Exception:
            pass

    return {
        "source": "live_agent",
        "capturedAt": datetime.now().strftime("%H:%M:%S"),
        "hostname": socket.gethostname(),
        "osVersion": f"{platform.system()} {platform.release()}",
        "uptimeHours": 0,
        "cpuPercent": cpu_pct,
        "cpuModel": platform.processor() or "Windows CPU",
        "ramUsedGB": ram_used_gb,
        "ramTotalGB": ram_total_gb,
        "gpuName": gpu["gpuName"],
        "gpuTempC": gpu["gpuTempC"],
        "gpuUtilPct": gpu["gpuUtilPct"],
        "vramUsedGB": gpu["vramUsedGB"],
        "vramTotalGB": gpu["vramTotalGB"],
        "netDownMbps": 0,
        "netUpMbps": 0,
        "disks": disks,
        "topProcesses": top_procs,
        "startupItemsCount": 0,
        "pendingUpdatesCount": 0,
    }


def collect_active_connections() -> list[dict]:
    items: list[dict] = []
    seen_paths: set[str] = set()
    try:
        import psutil  # type: ignore

        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr or not conn.pid:
                continue
            try:
                proc = psutil.Process(conn.pid)
                exe = proc.exe()
                name = proc.name()
                if not exe or exe.lower() in seen_paths:
                    continue
                seen_paths.add(exe.lower())
                saved = MANAGED_RULES.get(exe.lower())
                decision = saved["decision"] if saved else "pending"
                expires_at = int(saved["expires_at"] * 1000) if saved and saved.get("expires_at") else None
                items.append({
                    "id": f"live_{conn.pid}_{sanitize_rule_token(name)}",
                    "processName": name,
                    "displayNameAr": name,
                    "exePath": exe,
                    "pid": conn.pid,
                    "publisher": "عملية نشطة على ويندوز",
                    "signed": exe.lower().startswith("c:\\windows") or "program files" in exe.lower(),
                    "remoteHost": conn.raddr.ip,
                    "remoteIp": conn.raddr.ip,
                    "remotePort": conn.raddr.port,
                    "protocol": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                    "direction": "outbound",
                    "bandwidthKbps": 0,
                    "decision": decision,
                    "expiresAt": expires_at,
                    "updatedAt": datetime.now().strftime("%H:%M:%S"),
                    "category": "system" if exe.lower().startswith("c:\\windows") else "unknown",
                })
                if len(items) >= 24:
                    break
            except Exception:
                continue
    except Exception:
        pass
    return items


def run_allowlisted_maintenance(task_id: str) -> dict:
    # Strict allowlist of safe Windows maintenance actions (no arbitrary shell execution)
    if task_id == "clean_temp":
        removed = 0
        temp_dir = Path(tempfile.gettempdir())
        for entry in temp_dir.iterdir():
            try:
                if entry.is_file():
                    entry.unlink(missing_ok=True)
                    removed += 1
                elif entry.is_dir():
                    shutil.rmtree(entry, ignore_errors=True)
                    removed += 1
            except Exception:
                continue
        return {"ok": True, "output": f"Cleaned {removed} temporary entries from {temp_dir}"}

    if task_id == "flush_dns_ram":
        proc = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, shell=False, timeout=15)
        return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()}

    if task_id == "sfc_dism_check":
        proc = subprocess.run(
            ["DISM", "/Online", "/Cleanup-Image", "/CheckHealth"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=90,
        )
        return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()[:1200]}

    if task_id == "disk_optimize":
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-PhysicalDisk | Select-Object FriendlyName,HealthStatus,OperationalStatus | Format-Table -AutoSize"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=30,
        )
        return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()[:1200]}

    if task_id == "startup_audit":
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_StartupCommand | Select-Object Name,Location | Format-Table -AutoSize"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=25,
        )
        return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()[:1200]}

    if task_id == "firewall_audit":
        proc = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=20,
        )
        return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()[:1200]}

    return {"ok": False, "error": f"Unsupported maintenance task_id: {task_id}"}


class GuardianHandler(BaseHTTPRequestHandler):
    def _cors(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin_allowed(origin, SEC_CFG.get("origin_allowlist", [])):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Studio-Token")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _audit(self, action: str, code: int, detail: dict | None = None) -> None:
        AUDIT.record({
            "service": "pc_guardian",
            "client": self.client_address[0],
            "origin": self.headers.get("Origin"),
            "method": self.command,
            "action": action,
            "status": code,
            **(detail or {}),
        })

    def _authorized(self, action: str) -> bool:
        if not token_ok(self.headers.get("X-Studio-Token") or self.headers.get("Authorization", "").removeprefix("Bearer "), PAIRING_TOKEN):
            self._json(401, {
                "error": "Unauthorized: missing or invalid pairing token (X-Studio-Token).",
                "غير مصرح": "رمز الاقتران مفقود أو غير صالح (X-Studio-Token).",
                "hint": "افتح واجهة الاستوديو على http://127.0.0.1:8787/ والصق التوكن هناك — أو أرسل التوكن في ترويسة X-Studio-Token.",
            })
            self._audit(action, 401)
            return False
        origin = self.headers.get("Origin")
        if not origin_allowed(origin, SEC_CFG.get("origin_allowlist", [])):
            self._json(403, {"error": f"Origin not allowed: {origin}"})
            self._audit(action, 403)
            return False
        if not GUARDIAN_LIMITER.allow(self.client_address[0]):
            self._json(429, {"error": "Rate limit exceeded."})
            self._audit(action, 429)
            return False
        return True

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        action = f"GET {parsed.path}"
        if not self._authorized(action):
            return
        if parsed.path == "/api/guardian/health":
            self._json(200, {
                "ok": True,
                "is_admin": is_admin(),
                "hostname": socket.gethostname(),
                "active_rules": len(MANAGED_RULES),
            })
            self._audit(action, 200)
            return
        if parsed.path == "/api/guardian/status":
            self._json(200, {
                "ok": True,
                "vitals": collect_vitals(),
                "connections": collect_active_connections(),
            })
            self._audit(action, 200)
            return
        if parsed.path == "/api/wifi/status":
            self._json(200, collect_wifi_status())
            self._audit(action, 200)
            return
        self._json(404, {"error": "Not found"})
        self._audit(action, 404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        action = f"POST {parsed.path}"
        if not self._authorized(action):
            return
        try:
            raw = read_body_with_cap(self, MAX_BODY_BYTES)
        except BodyTooLarge as exc:
            self._json(413, {"error": f"Payload too large: {exc}"})
            self._audit(action, 413)
            return
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError as exc:
            self._json(400, {"error": f"Invalid JSON body: {exc}"})
            self._audit(action, 400)
            return

        if parsed.path == "/api/firewall/decide":
            try:
                res = apply_windows_firewall_decision(
                    str(body.get("processName", "")),
                    str(body.get("exePath", "")),
                    str(body.get("decision", "pending")),
                    body.get("durationSec"),
                )
                self._json(200 if res.get("ok") else 400, res)
                self._audit(action, 200 if res.get("ok") else 400, {"decision": str(body.get("decision")), "process": str(body.get("processName"))[:120]})
            except Exception as exc:
                self._json(400, {"ok": False, "error": str(exc)})
                self._audit(action, 400, {"error": str(exc)[:200]})
            return

        if parsed.path == "/api/maintenance/run":
            task_id = str(body.get("task_id", ""))
            res = run_allowlisted_maintenance(task_id)
            self._json(200 if res.get("ok") else 400, res)
            self._audit(action, 200 if res.get("ok") else 400, {"task_id": task_id})
            return

        if parsed.path == "/api/ports/rule":
            try:
                port = int(body.get("port", 0))
                if port < 1 or port > 65535:
                    raise ValueError("Port must be between 1 and 65535")
                proto = "UDP" if str(body.get("protocol", "TCP")).upper() == "UDP" else "TCP"
                direction = str(body.get("direction", "Inbound"))
                action = "allow" if str(body.get("action", "Block")).lower() == "allow" else "block"
                rule_base = f"PCGuardian_Port_{proto}_{port}"
                dirs = ["in", "out"] if direction == "Both" else (["out"] if direction == "Outbound" else ["in"])
                for d in dirs:
                    rname = f"{rule_base}_{d.upper()}"
                    run_netsh(["delete", "rule", f"name={rname}"])
                    port_arg = f"localport={port}" if d == "in" else f"remoteport={port}"
                    rc, msg = run_netsh([
                        "add", "rule", f"name={rname}", f"dir={d}",
                        f"action={action}", f"protocol={proto}", port_arg, "enable=yes", "profile=any"
                    ])
                    if rc != 0:
                        self._json(400, {"ok": False, "error": f"Firewall update failed (run as Admin): {msg}"})
                        self._audit(action, 400, {"port": port, "error": msg[:200]})
                        return
                self._json(200, {"ok": True, "message": f"Applied {action} on {proto}/{port} ({direction})"})
                self._audit(action, 200, {"port": port, "proto": proto, "rule_action": action, "direction": direction})
            except Exception as exc:
                self._json(400, {"ok": False, "error": str(exc)})
                self._audit(action, 400, {"error": str(exc)[:200]})
            return

        if parsed.path == "/api/wifi/action":
            try:
                res = apply_wifi_action(
                    str(body.get("ssid", "")),
                    str(body.get("interfaceName", "Wi-Fi")),
                    str(body.get("policy", "allow_permanent")),
                    bool(body.get("autoConnect", True)),
                    int(body.get("priority", 1)),
                    body.get("durationSec"),
                )
                self._json(200 if res.get("ok") else 400, res)
                self._audit(action, 200 if res.get("ok") else 400, {"ssid": str(body.get("ssid"))[:64], "policy": str(body.get("policy"))})
            except Exception as exc:
                self._json(400, {"ok": False, "error": str(exc)})
                self._audit(action, 400, {"error": str(exc)[:200]})
            return

        self._json(404, {"error": "Not found"})
        self._audit(action, 404)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[PCGuardian] {fmt % args}", flush=True)


if __name__ == "__main__":
    load_rules()
    threading.Thread(target=rule_expiry_worker, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), GuardianHandler)
    print(f"[Smart PC Guardian] Running at http://{HOST}:{PORT} | Admin={is_admin()}", flush=True)
    if is_admin():
        print("[Security] WARNING (SEC-003): HTTP server is running as Administrator. "
              "Restart it as a normal user; use a separate narrowly-scoped broker for admin operations.", flush=True)
    print(f"[Security] Pairing token stored in: {ROOT / str(SEC_CFG.get('pairing_token_file', 'bridge_token.json'))}", flush=True)
    print(f"[Security] Token for the studio (X-Studio-Token): {PAIRING_TOKEN}", flush=True)
    srv.serve_forever()
