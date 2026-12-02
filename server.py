#!/usr/bin/env python3
"""Wi-Fi Saved Passwords — a tiny local-only viewer.

Shows the Wi-Fi networks that are already saved on THIS computer for the
current user account, together with the passwords the operating system has
stored for them.

It does not scan, crack or attack any network. It only reads the profiles
your own OS already keeps, using the tools that ship with the OS:

    Windows   netsh wlan export profile key=clear   (XML profiles)
    macOS     networksetup + security find-generic-password
    Linux     nmcli (NetworkManager)

Run:
    python server.py            # then open http://127.0.0.1:8765
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import webbrowser
import xml.etree.ElementTree as ET
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
PUBLIC_DIR = Path(__file__).resolve().parent / "public"

# Only these files are ever served; nothing else on disk is reachable.
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/fonts/Vazirmatn-VF.woff2": ("fonts/Vazirmatn-VF.woff2", "font/woff2"),
}

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

# nmcli key management values that keep the password in 802-11-wireless-security.psk
PSK_KEY_MGMT = {"wpa-psk", "wpa-psk-sha256", "sae", "wpa-none"}
ENTERPRISE_KEY_MGMT = {"wpa-eap", "ieee8021x"}


# --------------------------------------------------------------------------
# Running OS commands
# --------------------------------------------------------------------------

def _decode(raw: bytes) -> str:
    """Decode command output (Windows consoles usually use the OEM code page)."""
    candidates = ["utf-8"]
    if os.name == "nt":
        try:
            import ctypes

            candidates.append("cp%d" % ctypes.windll.kernel32.GetOEMCP())
            candidates.append("cp%d" % ctypes.windll.kernel32.GetACP())
        except Exception:
            pass
    candidates.append("latin-1")
    for encoding in candidates:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def run(cmd, timeout=30):
    """Run a command as an argument list (never through a shell).

    Returns (ok, stdout, stderr).
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return False, "", "دستور «%s» پیدا نشد." % cmd[0]
    except subprocess.TimeoutExpired:
        return False, "", "اجرای «%s» بیش از حد طول کشید." % cmd[0]
    except OSError as exc:
        return False, "", "اجرای «%s» ممکن نشد: %s" % (cmd[0], exc)
    return proc.returncode == 0, _decode(proc.stdout), _decode(proc.stderr)


def _network(ssid, password, auth=None, encryption=None, note=None):
    return {
        "ssid": ssid,
        "password": password or None,
        "auth": auth or None,
        "encryption": encryption or None,
        "note": note,
    }


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------

WLAN_NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


def _xml_text(element, path):
    node = element.find(path, WLAN_NS)
    if node is None or node.text is None:
        return ""
    return node.text


def parse_windows_profile(path):
    """Parse one exported Windows WLAN profile. Returns a network dict or None."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return None

    profile_name = _xml_text(root, "w:name")
    ssid = _xml_text(root, "w:SSIDConfig/w:SSID/w:name")
    if not ssid:
        hex_value = _xml_text(root, "w:SSIDConfig/w:SSID/w:hex").strip()
        if hex_value:
            try:
                ssid = bytes.fromhex(hex_value).decode("utf-8", "replace")
            except ValueError:
                ssid = ""
    ssid = ssid or profile_name
    if not ssid:
        return None

    auth = _xml_text(root, "w:MSM/w:security/w:authEncryption/w:authentication")
    encryption = _xml_text(root, "w:MSM/w:security/w:authEncryption/w:encryption")
    password = _xml_text(root, "w:MSM/w:security/w:sharedKey/w:keyMaterial")

    note = None
    if not password:
        upper = auth.upper()
        if "EAP" in upper or "ENTERPRISE" in upper:
            note = "شبکهٔ سازمانی (802.1X): پسورد در پروفایل وای‌فای ذخیره نشده است."
        else:
            note = "این شبکه بدون پسورد است."

    return _network(ssid, password, auth, encryption, note)


def windows_networks():
    if shutil.which("netsh") is None:
        return [], "دستور netsh پیدا نشد؛ این بخش فقط روی ویندوز کار می‌کند.", []

    ok, out, err = run(["netsh", "wlan", "show", "profiles"], timeout=30)
    if not ok:
        message = (err or out).strip()
        return [], message or "اجرای netsh با خطا روبه‌رو شد.", []

    # Export every profile (with plaintext keys) into a private temp folder
    # that is deleted again as soon as the XML files have been parsed.
    with tempfile.TemporaryDirectory(prefix="wifi-saved-") as tmp:
        ok, out, err = run(
            ["netsh", "wlan", "export", "profile", "key=clear", "folder=%s" % tmp],
            timeout=60,
        )
        if not ok:
            message = (err or out).strip()
            return [], message or "خروجی گرفتن از پروفایل‌ها با خطا روبه‌رو شد.", []

        networks = []
        for path in sorted(Path(tmp).glob("*.xml")):
            network = parse_windows_profile(path)
            if network is not None:
                networks.append(network)

    notes = [] if networks else ["هیچ پروفایل وای‌فای ذخیره‌شده‌ای پیدا نشد."]
    return networks, None, notes


# --------------------------------------------------------------------------
# macOS
# --------------------------------------------------------------------------

def _macos_wifi_device():
    ok, out, _ = run(["networksetup", "-listallhardwareports"], timeout=30)
    if not ok:
        return None
    lines = out.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"\s*Hardware Port:\s*(.+)", line)
        if not match or match.group(1).strip().lower() not in ("wi-fi", "airport"):
            continue
        for follow in lines[index + 1 : index + 4]:
            device = re.match(r"\s*Device:\s*(\S+)", follow)
            if device:
                return device.group(1)
    return None


def macos_networks():
    for tool in ("networksetup", "security"):
        if shutil.which(tool) is None:
            return [], "دستور «%s» پیدا نشد؛ این بخش فقط روی مک کار می‌کند." % tool, []

    device = _macos_wifi_device()
    if device is None:
        return [], "کارت وای‌فای فعالی روی این سیستم پیدا نشد.", []

    ok, out, err = run(
        ["networksetup", "-listpreferredwirelessnetworks", device], timeout=30
    )
    if not ok:
        message = (err or out).strip()
        return [], message or "خواندن شبکه‌های ذخیره‌شده با خطا روبه‌رو شد.", []

    # The first line is a localized header; every following line is one SSID.
    ssids = [line.strip() for line in out.splitlines()[1:] if line.strip()]

    networks = []
    for ssid in ssids:
        # This may show a Keychain prompt; the user can click "Always Allow".
        ok, out, _ = run(["security", "find-generic-password", "-wa", ssid], timeout=180)
        password = out.rstrip("\r\n") if ok else None
        note = None
        if not password:
            note = "پسورد در Keychain پیدا نشد یا اجازهٔ دسترسی داده نشد."
        networks.append(_network(ssid, password, note=note))

    notes = [] if networks else ["هیچ شبکهٔ وای‌فای ذخیره‌شده‌ای پیدا نشد."]
    return networks, None, notes


# --------------------------------------------------------------------------
# Linux (NetworkManager)
# --------------------------------------------------------------------------

def nmcli_fields(line):
    """Split a terse `nmcli -t` line on unescaped ':' and unescape the fields."""
    fields, current, index = [], [], 0
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            current.append(line[index + 1])
            index += 2
        elif char == ":":
            fields.append("".join(current))
            current = []
            index += 1
        else:
            current.append(char)
            index += 1
    fields.append("".join(current))
    return fields


def _linux_connection(name):
    ssid, key_mgmt = name, ""

    ok, out, _ = run(
        [
            "nmcli", "-t",
            "-f", "802-11-wireless.ssid,802-11-wireless-security.key-mgmt",
            "connection", "show", name,
        ],
        timeout=30,
    )
    if not ok:
        return _network(ssid, None, note="خواندن اطلاعات این شبکه ممکن نشد.")

    for line in out.splitlines():
        fields = nmcli_fields(line)
        if len(fields) < 2:
            continue
        if fields[0] == "802-11-wireless.ssid":
            ssid = fields[1] or ssid
        elif fields[0] == "802-11-wireless-security.key-mgmt":
            key_mgmt = fields[1]

    password, note = None, None
    if key_mgmt in PSK_KEY_MGMT:
        ok, out, err = run(
            ["nmcli", "-s", "-g", "802-11-wireless-security.psk", "connection", "show", name],
            timeout=30,
        )
        if ok:
            password = out.rstrip("\r\n") or None
        else:
            detail = (err or out).strip()
            if detail:
                print("nmcli: %s" % detail, file=sys.stderr)
            note = "خواندن پسورد ممکن نشد؛ برنامه را با sudo اجرا کنید."
    elif key_mgmt in ENTERPRISE_KEY_MGMT:
        ok, out, _ = run(
            ["nmcli", "-s", "-g", "802-1x.password", "connection", "show", name],
            timeout=30,
        )
        if ok:
            password = out.rstrip("\r\n") or None
        if password is None:
            note = "پسورد این شبکهٔ سازمانی در دسترس نیست."
    elif key_mgmt in ("", "none", "owe"):
        note = "این شبکه بدون پسورد است."
    else:
        note = "پسوردی برای این شبکه ذخیره نشده است."

    return _network(ssid, password, auth=key_mgmt, note=note)


def linux_networks():
    if shutil.which("nmcli") is None:
        return [], "دستور nmcli پیدا نشد؛ این بخش به NetworkManager نیاز دارد.", []

    ok, out, err = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], timeout=30)
    if not ok:
        message = (err or out).strip()
        return [], message or "اجرای nmcli با خطا روبه‌رو شد.", []

    networks = []
    for line in out.splitlines():
        fields = nmcli_fields(line)
        if len(fields) >= 2 and fields[1] == "802-11-wireless":
            networks.append(_linux_connection(fields[0]))

    notes = [] if networks else ["هیچ شبکهٔ وای‌فای ذخیره‌شده‌ای پیدا نشد."]
    return networks, None, notes


# --------------------------------------------------------------------------
# Dispatcher
# --------------------------------------------------------------------------

def get_networks():
    """Return {'os', 'networks', 'error', 'notes'} for the current machine."""
    system = platform.system()
    if system == "Windows":
        networks, error, notes = windows_networks()
    elif system == "Darwin":
        networks, error, notes = macos_networks()
    elif system == "Linux":
        networks, error, notes = linux_networks()
    else:
        networks, error, notes = [], "سیستم‌عامل «%s» پشتیبانی نمی‌شود." % system, []

    networks.sort(key=lambda item: item["ssid"].casefold())
    return {"os": system, "networks": networks, "error": error, "notes": notes}


# --------------------------------------------------------------------------
# Local web server
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "WifiSavedPasswords/1.0"
    sys_version = ""

    @property
    def port(self):
        return self.server.server_address[1]

    def _allowed_hosts(self):
        return {
            "127.0.0.1:%d" % self.port,
            "localhost:%d" % self.port,
            "[::1]:%d" % self.port,
        }

    def _is_local_request(self):
        """True when the request really comes from this machine / this page.

        Together with the required X-Wifi-Local header this keeps other
        websites (and DNS-rebinding tricks) from reading the response.
        """
        if self.headers.get("Host", "") not in self._allowed_hosts():
            return False
        origin = self.headers.get("Origin")
        if origin is not None:
            allowed_origins = {"http://%s" % host for host in self._allowed_hosts()}
            if origin not in allowed_origins:
                return False
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in ("same-origin", "none"):
            return False
        return True

    def _send(self, status, body, content_type, csp=False):
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            if csp:
                self.send_header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def do_GET(self):
        path = urlsplit(self.path).path

        if not self._is_local_request():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "دسترسی غیرمجاز."})
            return

        if path == "/api/info":
            if self.headers.get("X-Wifi-Local") != "1":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "دسترسی غیرمجاز."})
                return
            self._send_json(HTTPStatus.OK, {"os": platform.system()})
            return

        if path == "/api/networks":
            if self.headers.get("X-Wifi-Local") != "1":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "دسترسی غیرمجاز."})
                return
            try:
                payload = get_networks()
            except Exception as exc:  # never let the page hang on an error
                payload = {
                    "os": platform.system(),
                    "networks": [],
                    "notes": [],
                    "error": "خطای داخلی: %s" % exc,
                }
            self._send_json(HTTPStatus.OK, payload)
            return

        if path == "/favicon.ico":
            self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
            return

        entry = STATIC_FILES.get(path)
        if entry is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "پیدا نشد."})
            return

        name, content_type = entry
        try:
            body = (PUBLIC_DIR / name).read_bytes()
        except OSError:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "فایل «%s» پیدا نشد." % name},
            )
            return
        self._send(HTTPStatus.OK, body, content_type, csp=True)

    def _method_not_allowed(self):
        try:
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_HEAD = _method_not_allowed
    do_POST = _method_not_allowed
    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_OPTIONS = _method_not_allowed


def _make_output_safe():
    """Never crash on console encodings that cannot show Persian text."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="نمایش پسورد شبکه‌های وای‌فای ذخیره‌شده روی همین سیستم (فقط محلی)."
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="پورت (پیش‌فرض: %d)" % DEFAULT_PORT)
    parser.add_argument("--open", action="store_true", help="باز کردن خودکار صفحه در مرورگر")
    args = parser.parse_args(argv)

    _make_output_safe()

    try:
        httpd = ThreadingHTTPServer((HOST, args.port), Handler)
    except OSError as exc:
        print("نشد سرور را روی پورت %d اجرا کرد: %s" % (args.port, exc), file=sys.stderr)
        print("یک پورت دیگر امتحان کنید، مثلاً:  python server.py --port 9000", file=sys.stderr)
        return 1

    url = "http://%s:%d/" % (HOST, args.port)
    print("سرور محلی آماده است:  %s" % url)
    print("فقط شبکه‌های ذخیره‌شده روی همین سیستم خوانده می‌شوند. برای خروج Ctrl+C را بزنید.")

    if args.open:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nدر حال خروج…")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
