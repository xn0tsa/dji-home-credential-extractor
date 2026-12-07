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
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent
OUTPUT_FILE = SCRIPT_DIR / "dji_credentials.txt"
ENV_FILE = SCRIPT_DIR / ".env"

os_import = __import__("os")
os_import.system("color")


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


def adb_push_exec(script, device, use_su=False, timeout=180):
    """Push a shell script to the device and execute it, avoiding quoting issues."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False,
                                     encoding='utf-8', newline='\n') as f:
        f.write(script)
        local_path = f.name
    try:
        # adb push writes progress to stderr — check returncode instead of stdout
        r = subprocess.run(
            f'adb -s {device} push "{local_path}" /data/local/tmp/extract.sh',
            shell=True, capture_output=True, timeout=30,
        )
        if r.returncode != 0:
            return None
        if use_su:
            result = adb(f'-s {device} shell su -c "sh /data/local/tmp/extract.sh"', timeout=timeout)
        else:
            result = adb(f'-s {device} shell sh /data/local/tmp/extract.sh', timeout=timeout)
        adb(f'-s {device} shell rm -f /data/local/tmp/extract.sh', timeout=10)
        return result
    finally:
        os.unlink(local_path)


def connect_emulator(port):
    step(1, f"Connecting to the emulator on 127.0.0.1:{port}...")

    out = adb(f"connect 127.0.0.1:{port}")
    info(f"adb connect: {out}")

    devices = adb("devices") or ""
    if f"127.0.0.1:{port}" not in devices or "device" not in devices:
        err(f"Could not connect to the emulator on port {port}.")
        info("Check that ADB is enabled in the emulator (Nox: toggle ADB in Settings; "
             "BlueStacks: Settings > Advanced > Android Debug Bridge).")
        info("If the port is different, pass --port <port> (Nox is often 62001, BlueStacks 62025).")
        sys.exit(1)

    ok(f"Connected to the emulator (127.0.0.1:{port})")


def check_root(port):
    step(2, "Checking root access...")

    # On Nox/BlueStacks with root enabled, the shell often already runs as root.
    # 'adb root' may return 'adbd is already running as root' or may not work.
    adb(f"-s 127.0.0.1:{port} shell su -c whoami", timeout=10)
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

    step(4, "Dumping memory (may take 30-60s)...")
    skip = 0x12C00000 // 1048576  # 300 MB offset into heap region
    dump_cmd = (
        f"dd if=/proc/{pid}/mem bs=1048576 skip={skip} "
        f"count=500 of=/data/local/tmp/heap.bin 2>/dev/null"
    )

    # Try direct shell first, then via su
    adb(f'-s {device} shell "{dump_cmd}"', timeout=180)
    size = adb(f"-s {device} shell ls -la /data/local/tmp/heap.bin", timeout=10) or ""

    if "No such file" in size or not size:
        info("Direct dump failed, trying via su...")
        adb(f'-s {device} shell "su -c \'{dump_cmd}\'"', timeout=180)
        size = adb(f"-s {device} shell ls -la /data/local/tmp/heap.bin", timeout=10) or ""

    if "No such file" in size or not size:
        err("Memory dump failed. Make sure root is enabled in the emulator.")
        return None

    ok(f"Heap dump: {size}")

    step(5, "Extracting credentials from dump...")
    extract_cmd = r"""
cd /data/local/tmp &&
echo "=== USER_TOKEN ===" &&
strings heap.bin | grep -o 'US_[A-Za-z0-9_-]\{50,\}' | head -1 &&
echo "=== USER_ID ===" &&
strings heap.bin | grep -B 1 'flutter.user_id' | grep -o '[0-9]\{15,\}' | head -1 &&
echo "=== USER_EMAIL ===" &&
strings heap.bin | grep -B 1 'flutter.user_email' | grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | head -1 &&
echo "=== USER_NAME ===" &&
strings heap.bin | grep -o 'djiuser_[A-Za-z0-9_]*' | head -1 &&
echo "=== DEVICE_SN ===" &&
(strings heap.bin | grep -oE '"sn":"[A-Z0-9]+"|"device_sn":"[A-Z0-9]+"' | head -1 | grep -oE '[A-Z0-9]{10,}' || strings heap.bin | grep -oE '[0-9][A-Z]{3,4}[A-Z0-9]{8,}' | sort | uniq -c | sort -rn | head -1 | sed 's/^[[:space:]]*[0-9]*[[:space:]]*//' ) &&
echo "=== PAIR_UUID ===" &&
strings heap.bin | grep -oE 'ROMO-[A-Z0-9]+' | head -1 &&
echo "=== IOT_URL ===" &&
strings heap.bin | grep -o 'things-access[a-z0-9.-]*\.iot\.djigate\.com' | head -1 &&
echo "=== DEVICE_UUID ===" &&
strings heap.bin | grep -B 1 'flutter._deviceUUIDKey' | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1 &&
rm -f heap.bin
""".strip()

    output = adb_push_exec(extract_cmd, device, use_su=False, timeout=120)

    # If empty, try via su
    if not output or "USER_TOKEN" not in output:
        output = adb_push_exec(extract_cmd, device, use_su=True, timeout=120)

    if not output:
        err("Extraction returned empty output.")
        return None

    credentials = {}
    current_key = None
    for line in output.split("\n"):
        line = line.strip()
        if line.startswith("=== ") and line.endswith(" ==="):
            current_key = line[4:-4].lower()
        elif line and current_key:
            credentials[current_key] = line
            current_key = None

    if not credentials.get("user_token"):
        err("User token not found — make sure you are fully logged in before pressing ENTER.")
        info(f"Raw output:\n{output[:500]}")
        return None

    ok("Credentials extracted!")
    return credentials


def test_api(credentials):
    step(6, "Testing credentials against DJI API...")

    try:
        import requests
    except ImportError:
        subprocess.run("pip install requests", shell=True)
        import requests

    token = credentials.get("user_token")
    if not token:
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
            ok("API OK — MQTT credentials retrieved")
        else:
            credentials["api_working"] = False
            warn(f"API error: {data.get('result', {}).get('message')}")
    except Exception as e:
        credentials["api_working"] = False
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
Broker:         {credentials.get('mqtt_domain', 'crobot-mqtt-us.djigate.com')}
Port:           {credentials.get('mqtt_port', 8883)}
Username:       {credentials.get('mqtt_user_uuid', 'Obtained via API')}
Password:       Obtained dynamically via API (expires every ~4h)

API ENDPOINT
------------
URL:            https://home-api-vg.djigate.com/app/api/v1/users/auth/token?reason=mqtt
Header:         x-member-token: <USER_TOKEN>

================================================================================
"""
    OUTPUT_FILE.write_text(content, encoding="utf-8")
    ok(f"Full report saved: {OUTPUT_FILE}")
    return content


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
