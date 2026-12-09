#!/usr/bin/env python3
"""
DJI Home Credentials Extractor - Windows Android emulator
=========================================================

Extracts DJI Home credentials from an Android emulator running on Windows
(tested with Nox; also works with BlueStacks and other ADB-reachable emulators).

Prerequisite: emulator running with root + ADB enabled, DJI Home installed
and logged in, with the ROMO visible on the main screen.

Usage:
    python windows_extractor.py [--port 62025]

The ADB port depends on the emulator (Nox is often 62001, BlueStacks 62025).
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent
OUTPUT_FILE = SCRIPT_DIR / "dji_credentials.txt"
ENV_FILE = SCRIPT_DIR / ".env"

os.system("")


class C:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARN = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'


def hdr(text):
    print(f"\n{C.HEADER}{C.BOLD}{'='*60}{C.END}")
    print(f"{C.HEADER}{C.BOLD}{text.center(60)}{C.END}")
    print(f"{C.HEADER}{C.BOLD}{'='*60}{C.END}\n")


def ok(t):   print(f"{C.GREEN}[OK]{C.END} {t}")
def err(t):  print(f"{C.FAIL}[ERR]{C.END} {t}")
def warn(t): print(f"{C.WARN}[!]{C.END} {t}")
def info(t): print(f"{C.BLUE}[i]{C.END} {t}")
def step(n, t): print(f"{C.CYAN}[{n}]{C.END} {t}")


def adb(cmd, timeout=30, check=False):
    try:
        r = subprocess.run(
            f"adb {cmd}",
            shell=True, capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="replace",
        )
        return r.stdout.strip()
    except Exception:
        return None


def adb_push_exec(script_template, pid, device, use_su=False, timeout=180):
    """Push a shell script into an invocation-private device directory and run
    it, avoiding quoting issues and cross-run temp file collisions."""
    work_dir = f"/data/local/tmp/dji_ext_{os.getpid()}_{uuid.uuid4().hex[:8]}"
    script = script_template.replace("__PID__", pid).replace("__WORK_DIR__", work_dir)
    remote_script = f"{work_dir}/extract.sh"
    with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False,
                                     encoding='utf-8', newline='\n') as f:
        f.write(script)
        local_path = f.name
    try:
        adb(f'-s {device} shell "mkdir -p {work_dir} && chmod 700 {work_dir}"', timeout=15)
        # adb push writes progress to stderr — check returncode instead of stdout
        r = subprocess.run(
            f'adb -s {device} push "{local_path}" "{remote_script}"',
            shell=True, capture_output=True, timeout=30,
        )
        if r.returncode != 0:
            return None
        if use_su:
            return adb(f'-s {device} shell su -c "sh {remote_script}"', timeout=timeout)
        return adb(f'-s {device} shell sh {remote_script}', timeout=timeout)
    finally:
        if use_su:
            adb(f'-s {device} shell su -c "rm -rf {work_dir}"', timeout=15)
        adb(f"-s {device} shell rm -rf {work_dir}", timeout=15)
        os.unlink(local_path)


def connect_emulator(port):
    step(1, f"Connecting to the emulator on 127.0.0.1:{port}...")

    out = adb(f"connect 127.0.0.1:{port}")
    info(f"adb connect: {out}")

    devices = adb("devices") or ""
    endpoint = f"127.0.0.1:{port}"
    status = None
    for line in devices.splitlines():
        line = line.strip()
        parts = line.split()
        if parts and parts[0] == endpoint:
            status = parts[1] if len(parts) > 1 else ""
            break

    if status != "device":
        err(f"Emulator not ready on port {port} (status: {status or 'not found'}).")
        if status in ("offline", "unauthorized"):
            info("The device is listed but not usable — restart ADB in the emulator and retry.")
        info("Check that ADB is enabled in the emulator (Nox: toggle ADB in Settings; "
             "BlueStacks: Settings > Advanced > Android Debug Bridge).")
        info("If the port is different, pass --port <port> (Nox is often 62001, BlueStacks 62025).")
        sys.exit(1)

    ok(f"Connected to the emulator (127.0.0.1:{port})")


def check_root(port):
    step(2, "Checking root access...")

    # On Nox/BlueStacks with root enabled, the shell often already runs as root.
    # 'adb root' may return 'adbd is already running as root' or may not work.
    whoami = adb(f"-s 127.0.0.1:{port} shell whoami", timeout=10) or ""

    if "root" in whoami:
        ok("Running as root")
        return

    # Try su
    test = adb(f'-s 127.0.0.1:{port} shell "su -c whoami"', timeout=10) or ""
    if "root" in test:
        ok("Root available via su")
        return

    warn("Root not detected. Memory extraction requires root.")
    warn("Enable root in the emulator (Nox: 'Root' toggle in the system settings menu; "
         "BlueStacks: Settings > Advanced > Root access).")


def wait_for_login(port):
    hdr("LOGIN REQUIRED")
    print(f"""{C.WARN}
The DJI Home app must be open and you must be logged in on the emulator.

- Open the emulator (Nox, BlueStacks, ...)
- Launch DJI Home
- Log in with your DJI account
- Make sure the main screen with your ROMO is visible

Once logged in, press ENTER to continue...{C.END}
""")
    input(f"{C.CYAN}>>> Press ENTER when logged in... {C.END}")
    time.sleep(2)


# On-device shell script: locate the Dalvik/app heap dynamically from
# /proc/<pid>/maps, dump the readable (rw) regions, then scan for credentials.
# This replaces the old fixed 0x12c00000 offset, which is not mapped on every
# emulator/architecture (e.g. ARM64), and skips the unreadable (---p) guard
# regions that made a single large `dd` stop early. Page offsets are computed
# in awk (IEEE-754 double, exact up to 2^53) because Android's mksh treats
# 32-bit-range hex literals >= 0x80000000 as negative in $((...)).
# __PID__ and __WORK_DIR__ are substituted in per invocation.
DUMP_EXTRACT_SCRIPT = r"""
PID=__PID__
WORK=__WORK_DIR__
OUT="$WORK/heap.bin"
STR="$WORK/heap.str"
MAPS=/proc/$PID/maps
mkdir -p "$WORK" && chmod 700 "$WORK" 2>/dev/null
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
rm -f "$OUT" "$STR"

select_regions() {
  awk -v mode="$1" '
  BEGIN {
    h["0"]=0;h["1"]=1;h["2"]=2;h["3"]=3;h["4"]=4;
    h["5"]=5;h["6"]=6;h["7"]=7;h["8"]=8;h["9"]=9;
    h["a"]=10;h["b"]=11;h["c"]=12;h["d"]=13;h["e"]=14;h["f"]=15;
    h["A"]=10;h["B"]=11;h["C"]=12;h["D"]=13;h["E"]=14;h["F"]=15;
  }
  {
    perms=$2; name=""
    for (i=6; i<=NF; i++) name = name (i>6 ? " " : "") $i
    if (perms !~ /^rw/) next
    if (name ~ /\.art/) next
    if (mode == "dalvik" && name !~ /dalvik/) next
    if (mode == "anon_only" && name ~ /dalvik/) next
    if (mode == "anon_only" && name != "" && name !~ /^\[anon/) next
    split($1, a, "-")
    s = 0; n = split(a[1], d, ""); for (i=1; i<=n; i++) s = s*16 + h[d[i]]
    e = 0; m = split(a[2], d, ""); for (i=1; i<=m; i++) e = e*16 + h[d[i]]
    if (e > s) printf "%.0f %.0f\n", s / 4096, (e - s) / 4096
  }' "$MAPS"
}

dump_mode() {
  select_regions "$1" | while read skip count; do
    [ "$count" -gt 0 ] 2>/dev/null || continue
    dd if=/proc/$PID/mem bs=4096 skip="$skip" count="$count" 2>/dev/null >> "$OUT"
  done
}

# Prefer the Dalvik (Java) heap, where SharedPreferences and tokens usually live.
# Fall back to anonymous/Dart heap regions if Dalvik is tiny or lacks the token.
dump_mode dalvik
SZ=$(wc -c < "$OUT" 2>/dev/null || echo 0)
strings "$OUT" > "$STR" 2>/dev/null
if [ "${SZ:-0}" -lt 1048576 ] || ! grep -q 'US_[A-Za-z0-9_-]\{50,\}' "$STR" 2>/dev/null; then
  : > "$OUT"
  dump_mode anon_only
  SZ2=$(wc -c < "$OUT" 2>/dev/null || echo 0)
  strings "$OUT" >> "$STR" 2>/dev/null
  SZ=$(awk "BEGIN { printf \"%.0f\", ${SZ:-0} + ${SZ2:-0} }")
fi

echo "=== DUMP_SIZE ==="
echo "${SZ:-0}"

echo "=== USER_TOKEN ==="
grep -o 'US_[A-Za-z0-9_-]\{50,\}' "$STR" | head -1
echo "=== USER_ID ==="
grep -B 1 'flutter.user_id' "$STR" | grep -o '[0-9]\{15,\}' | head -1
echo "=== USER_EMAIL ==="
grep -B 1 'flutter.user_email' "$STR" | grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | head -1
echo "=== USER_NAME ==="
grep -o 'djiuser_[A-Za-z0-9_]*' "$STR" | head -1
echo "=== DEVICE_SN ==="
grep -oE '"sn":"[A-Z0-9]+"|"device_sn":"[A-Z0-9]+"' "$STR" | head -1 | grep -oE '[A-Z0-9]{10,}'
echo "=== PAIR_UUID ==="
grep -oE 'ROMO-[A-Z0-9]+' "$STR" | head -1
echo "=== IOT_URL ==="
grep -o 'things-access[a-z0-9.-]*\.iot\.djigate\.com' "$STR" | head -1
echo "=== DEVICE_UUID ==="
grep -B 1 'flutter._deviceUUIDKey' "$STR" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1
""".strip()


def extract_credentials(port):
    hdr("EXTRACTING CREDENTIALS")
    device = f"127.0.0.1:{port}"

    step(3, "Finding DJI Home process...")
    pid = adb(f"-s {device} shell pidof com.dji.home", timeout=10) or ""
    pid = pid.strip().split()[0] if pid.strip() else None

    if not pid:
        # Fallback: try with root via su
        pid = adb(f'-s {device} shell "su -c \'pidof com.dji.home\'"', timeout=10) or ""
        pid = pid.strip().split()[0] if pid.strip() else None

    if not pid:
        err("DJI Home process not found. Is the app running?")
        return None

    ok(f"Process PID: {pid}")

    step(4, "Locating heap regions via /proc/<pid>/maps and dumping...")

    def extract_once(use_su):
        out = adb_push_exec(DUMP_EXTRACT_SCRIPT, pid, device, use_su=use_su, timeout=240) or ""
        creds = {}
        key = None
        for line in out.split("\n"):
            line = line.strip()
            if line.startswith("=== ") and line.endswith(" ==="):
                key = line[4:-4].lower()
            elif line and key:
                creds[key] = line
                key = None
        try:
            size = int(creds.pop("dump_size", "0"))
        except ValueError:
            size = 0
        return out, creds, size

    # The whole dump+scan runs in one pushed script that recreates heap.bin each
    # time, so a su retry just re-dumps as root when the unprivileged shell
    # could not read /proc/<pid>/mem (0-byte dump).
    output, credentials, dump_bytes = extract_once(use_su=False)
    if dump_bytes == 0:
        info("Retrying via su (root)...")
        out2, cred2, size2 = extract_once(use_su=True)
        if size2 > dump_bytes or (cred2.get("user_token") and not credentials.get("user_token")):
            output, credentials, dump_bytes = out2, cred2, size2

    step(5, "Parsing credentials from dump...")
    if dump_bytes == 0:
        err("Memory dump is empty (0 bytes) — no readable heap regions were captured.")
        info("Check that root works (adb shell su -c id) and that DJI Home is running.")
        return None

    ok(f"Heap dump: {dump_bytes // (1024 * 1024)} MB from dynamically located regions")

    if not credentials.get("user_token"):
        err("User token not found — make sure you are fully logged in with the ROMO visible before pressing ENTER.")
        expected = ("user_token", "user_id", "user_email", "user_name",
                    "device_sn", "pair_uuid", "iot_url", "device_uuid")
        missing = [k for k in expected if not credentials.get(k)]
        info(f"Dump size: {dump_bytes} bytes; missing fields: {', '.join(missing)}")
        return None

    ok("Credentials extracted!")
    return credentials


def test_api(credentials):
    step(6, "Testing credentials against DJI API...")

    try:
        import requests
    except ImportError:
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "--no-input", "requests"],
                stdin=subprocess.DEVNULL,
                timeout=60,
            )
        except (subprocess.SubprocessError, OSError):
            pass
        try:
            import requests
        except ImportError:
            credentials["api_working"] = False
            credentials["api_status"] = "Skipped (requests unavailable)"
            warn("Could not install 'requests'; skipping the API test.")
            info("Extracted credentials are kept; MQTT details will be fetched at runtime.")
            return credentials

    token = credentials.get("user_token")
    if not token:
        credentials["api_working"] = False
        credentials["api_status"] = "Skipped (no user token)"
        return credentials

    headers = {"x-member-token": token, "X-DJI-locale": "en_US"}

    try:
        r = requests.get(
            "https://home-api-vg.djigate.com/app/api/v1/users/auth/token",
            params={"reason": "mqtt"},
            headers=headers,
            timeout=30,
        )
        data = r.json()
        if data.get("result", {}).get("code") == 0:
            mqtt = data["data"]
            credentials["mqtt_domain"] = mqtt.get("mqtt_domain")
            credentials["mqtt_port"] = mqtt.get("mqtt_port")
            credentials["mqtt_user_uuid"] = mqtt.get("user_uuid")
            credentials["api_working"] = True
            credentials["api_status"] = "OK (verified)"
            ok("API OK — MQTT credentials retrieved")
        else:
            credentials["api_working"] = False
            credentials["api_status"] = "Failed"
            warn(f"API error: {data.get('result', {}).get('message')}")
    except Exception as e:
        credentials["api_working"] = False
        credentials["api_status"] = "Failed"
        warn(f"API call failed: {e}")

    if not credentials.get("device_sn"):
        try:
            r = requests.get(
                "https://home-api-vg.djigate.com/app/api/v1/homes",
                headers=headers,
                timeout=30,
            )
            data = r.json()
            if data.get("result", {}).get("code") == 0:
                for home in data.get("data", {}).get("homes", []):
                    for device in home.get("devices", []):
                        sn = device.get("sn") or device.get("device_sn")
                        if sn:
                            credentials["device_sn"] = sn
                            credentials["device_name"] = device.get("name", "")
                            ok(f"Device via API: {sn} ({credentials['device_name']})")
                            break
                    if credentials.get("device_sn"):
                        break
        except Exception as e:
            warn(f"Could not retrieve devices: {e}")

    return credentials


def save_credentials(credentials):
    step(7, "Saving credentials...")

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ENV_FILE.write_text(
        f"# DJI Home Credentials - {ts}\n\n"
        f"DJI_USER_TOKEN={credentials.get('user_token', '')}\n"
        f"DJI_USER_ID={credentials.get('user_id', '')}\n"
        f"DJI_DEVICE_SN={credentials.get('device_sn', '')}\n"
        f"DJI_API_URL=https://home-api-vg.djigate.com\n"
        f"DJI_LOCALE=en_US\n",
        encoding="utf-8",
    )
    ok(f".env saved: {ENV_FILE}")

    api_status = credentials.get('api_status', 'Not run')
    mqtt_broker = credentials.get('mqtt_domain') or 'crobot-mqtt-us.djigate.com (default, unverified)'
    mqtt_port = credentials.get('mqtt_port') or '8883 (default, unverified)'
    mqtt_user = credentials.get('mqtt_user_uuid') or 'Obtained via API (pending)'

    content = f"""
================================================================================
                    DJI HOME CREDENTIALS
                    Extracted on: {ts}
================================================================================

USER ACCOUNT
------------
User Token:     {credentials.get('user_token', 'Not found')}
User ID:        {credentials.get('user_id', 'Not found')}
User Email:     {credentials.get('user_email', 'Not found')}
User Name:      {credentials.get('user_name', 'Not found')}
Device UUID:    {credentials.get('device_uuid', 'Not found')}

DEVICE
------
Device SN:      {credentials.get('device_sn', 'Not found')}
Pair UUID:      {credentials.get('pair_uuid', 'Not found')}
IoT URL:        {credentials.get('iot_url', 'Not found')}

MQTT
----
API Check:      {api_status}
Broker:         {mqtt_broker}
Port:           {mqtt_port}
Username:       {mqtt_user}
Password:       Obtained dynamically via API (expires every ~4h)

API ENDPOINT
------------
URL:            https://home-api-vg.djigate.com/app/api/v1/users/auth/token?reason=mqtt
Header:         x-member-token: <USER_TOKEN>

================================================================================
"""
    OUTPUT_FILE.write_text(content, encoding="utf-8")
    ok(f"Full report saved: {OUTPUT_FILE}")

    summary = (
        f"User Token:  <saved to {ENV_FILE.name} and {OUTPUT_FILE.name}>\n"
        f"User ID:     {'Found' if credentials.get('user_id') else 'Not found'}\n"
        f"Device SN:   {credentials.get('device_sn', 'Not found')}\n"
        f"API Check:   {api_status}\n"
        f"MQTT Broker: {mqtt_broker}:{mqtt_port}\n"
        f"Files:       {ENV_FILE}, {OUTPUT_FILE}"
    )
    return summary


def main():
    parser = argparse.ArgumentParser(
        description="DJI Home credential extractor for an Android emulator on Windows (Nox, BlueStacks, ...)")
    parser.add_argument("--port", type=int, default=62025,
                        help="ADB port of the emulator (default: 62025; Nox is often 62001)")
    args = parser.parse_args()

    hdr("DJI HOME EXTRACTOR - WINDOWS EMULATOR")
    info(f"Emulator ADB port: {args.port}")
    info("Make sure the emulator is open, DJI Home is installed, and ADB + Root are enabled.")
    print()
    input(f"{C.CYAN}>>> Press ENTER to start... {C.END}")

    try:
        connect_emulator(args.port)
        check_root(args.port)
        wait_for_login(args.port)
        credentials = extract_credentials(args.port)

        if not credentials:
            err("Extraction failed.")
            sys.exit(1)

        credentials = test_api(credentials)
        content = save_credentials(credentials)

        hdr("RESULT")
        print(content)
        hdr("DONE")
        ok(f"Credentials saved to: {OUTPUT_FILE}")

    except KeyboardInterrupt:
        print()
        warn("Interrupted.")
        sys.exit(1)
    except Exception as e:
        err(f"Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
