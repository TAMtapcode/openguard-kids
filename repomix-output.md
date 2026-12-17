This file is a merged representation of the entire codebase, combined into a single document by Repomix.

# File Summary

## Purpose
This file contains a packed representation of the entire repository's contents.
It is designed to be easily consumable by AI systems for analysis, code review,
or other automated processes.

## File Format
The content is organized as follows:
1. This summary section
2. Repository information
3. Directory structure
4. Repository files (if enabled)
5. Multiple file entries, each consisting of:
  a. A header with the file path (## File: path/to/file)
  b. The full contents of the file in a code block

## Usage Guidelines
- This file should be treated as read-only. Any changes should be made to the
  original repository files, not this packed version.
- When processing this file, use the file path to distinguish
  between different files in the repository.
- Be aware that this file may contain sensitive information. Handle it with
  the same level of security as you would the original repository.

## Notes
- Some files may have been excluded based on .gitignore rules and Repomix's configuration
- Binary files are not included in this packed representation. Please refer to the Repository Structure section for a complete list of file paths, including binary files
- Files matching patterns in .gitignore are excluded
- Files matching default ignore patterns are excluded
- Files are sorted by Git change count (files with more changes are at the bottom)

# Directory Structure
````
.github/
  workflows/
    build-windows.yml
agent/
  __init__.py
  __main__.py
  bootstrap.py
  classifier.py
  clock.py
  config.py
  dns_proxy.py
  engine.py
  ipc.py
  policy_engine.py
  process_guard.py
  service.py
  store.py
  sync_client.py
  tray_ui.py
  winapi.py
common/
  __init__.py
  installcode.py
  schema.py
  signing.py
data/
  testset/
    doh_5.txt
    edu_20.txt
    entertainment_10.txt
    games_7.txt
    inappropriate_10.txt
    simulated_10.txt
    social_8.txt
  categories.csv
docs/
  ARCHITECTURE.md
  DEMO.md
installer/
  __init__.py
  __main__.py
  core.py
  pairing.py
  system.py
  wizard.py
scripts/
  build_windows.ps1
  dev_toggle_taskmgr.ps1
  gen_cert.py
  launch_ogk.py
  restore_parent_clean.ps1
  seed_demo.py
  setup_child_pin_and_shortcut.ps1
  uninstall_ogk.py
server/
  routers/
    __init__.py
    agent_api.py
    parent_api.py
    web.py
  __init__.py
  __main__.py
  categories.py
  config.py
  db.py
  deps.py
  discovery.py
  main.py
  models.py
  runner.py
  security.py
  service.py
  services.py
  tls.py
  tray_icon.py
  ws.py
tests/
  __init__.py
  conftest.py
  fake_system.py
  helpers.py
  live.py
  test_agent_core.py
  test_e2e_demos.py
  test_engine_extra.py
  test_final_polish.py
  test_friendly_ux.py
  test_installer_core.py
  test_launch.py
  test_onboarding.py
  test_parent_tray_icon.py
  test_server.py
  test_tasks_reward.py
  test_upgrades.py
  test_wizard_gui.py
web/
  public/
    favicon.svg
  src/
    pages/
      Admin.jsx
      Auth.jsx
      Child.jsx
      Connect.jsx
      Kid.jsx
      Policy.jsx
      Privacy.jsx
    api.js
    App.jsx
    main.jsx
    styles.css
    ui.jsx
  .gitignore
  index.html
  package.json
  vite.config.js
.gitignore
.npmrc
CHANGELOG_FIXES.md
HUONG_DAN_AP_DUNG_VA.md
HUONG_DAN_CAI_DAT.md
netlify.toml
PRIVACY.md
pytest.ini
README.md
requirements-agent.txt
requirements-dev.txt
requirements-server.txt
````

# Files

## File: agent/bootstrap.py
````python
"""Ghép đôi thiết bị, lưu bí mật (DPAPI trên Windows), dựng Engine từ cấu hình đã lưu."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import logging.handlers
import socket
import uuid

from .config import VERSION, AgentConfig
from .engine import Engine
from .sync_client import ServerClient
from .winapi import get_platform


def setup_logging(cfg: AgentConfig, console=False):
    cfg.home.mkdir(parents=True, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(cfg.log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger("ogk")
    root.setLevel(logging.INFO)
    root.addHandler(h)
    if console:
        root.addHandler(logging.StreamHandler())


def device_fingerprint() -> str:
    return hashlib.sha256(f"{socket.gethostname()}|{uuid.getnode()}".encode()).hexdigest()


def save_secrets(cfg: AgentConfig, platform, refresh_token: str, policy_key: bytes):
    cfg.secrets_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps({"refresh_token": refresh_token, "policy_key": base64.b64encode(policy_key).decode()}).encode()
    cfg.secrets_path.write_bytes(platform.protect(raw))
    try:
        cfg.secrets_path.chmod(0o600)
    except OSError:
        pass
    platform.secure_dir(cfg.secrets_path.parent, users_read=False)  # chỉ SYSTEM/Administrators


def load_secrets(cfg: AgentConfig, platform) -> dict | None:
    if not cfg.secrets_path.exists():
        return None
    d = json.loads(platform.unprotect(cfg.secrets_path.read_bytes()))
    return {"refresh_token": d["refresh_token"], "policy_key": base64.b64decode(d["policy_key"])}


def enroll(cfg: AgentConfig, server_url: str, pin: str, code: str, device_name: str | None = None, platform=None) -> dict:
    platform = platform or get_platform()
    client = ServerClient(server_url, pin, "", "", allow_insecure=cfg.allow_insecure)
    res = client.enroll(code.strip().upper(), device_fingerprint(), device_name or socket.gethostname(), VERSION)
    cfg.server_url, cfg.pin_sha256, cfg.device_id, cfg.child_name = server_url, pin, res["device_id"], res["child_name"]
    cfg.save()
    save_secrets(cfg, platform, res["refresh_token"], base64.b64decode(res["policy_key"]))
    platform.secure_dir(cfg.home, users_read=True)
    return res


def build_engine(cfg: AgentConfig, platform=None, **kw) -> Engine:
    platform = platform or get_platform()
    sec = load_secrets(cfg, platform) if cfg.device_id else None
    server = None
    if sec:
        server = ServerClient(cfg.server_url, cfg.pin_sha256, cfg.device_id, sec["refresh_token"],
                              on_refresh_token=lambda t: save_secrets(cfg, platform, t, sec["policy_key"]),
                              allow_insecure=cfg.allow_insecure)
    return Engine(cfg, platform=platform, server=server, policy_key=sec["policy_key"] if sec else None, **kw)
````

## File: agent/classifier.py
````python
"""Quyết định chặn/cho phép tên miền. Thứ tự ưu tiên:
miễn chặn bất biến > luật tên miền của phụ huynh (khớp dài nhất) > DoH > fail-closed quá hạn > nhóm bị chặn > ngân sách nhóm."""
from __future__ import annotations

from dataclasses import dataclass

from common.schema import CATEGORIES, FAIL_CLOSED_CATEGORIES, is_exempt_host, match_suffix, normalize_host

SYSTEM_BY = "Hệ thống (quy tắc mặc định cho trẻ 6–11 tuổi)"


@dataclass
class Verdict:
    blocked: bool = False
    code: str = "allow"      # allow | exempt | parent_allow | parent_block | doh | stale | category | group_budget
    category: str | None = None
    rule: str = ""
    by: str = ""
    reason: str = ""


class DomainFilter:
    def __init__(self, get_policy, group_exhausted=lambda g: False, is_stale=lambda: False, extra_exempt=frozenset(), suspended=lambda: False):
        self._policy, self._exhausted, self._stale = get_policy, group_exhausted, is_stale
        self.extra_exempt, self._suspended = frozenset(extra_exempt), suspended

    def check(self, qname: str) -> Verdict:
        host = normalize_host(qname)
        p = self._policy()
        if is_exempt_host(host, self.extra_exempt):
            return Verdict(False, "exempt", rule=host)
        if p is None or self._suspended():
            return Verdict(False, "allow")
        parent_by = f"Phụ huynh ({p.set_by})"
        b, a = match_suffix(host, p.d_blocked), match_suffix(host, p.d_allowed)
        if b or a:
            if a and (not b or a.count(".") > b.count(".")):
                return Verdict(False, "parent_allow", rule=a, by=parent_by)
            return Verdict(True, "parent_block", rule=b, by=parent_by,
                           reason=f"Phụ huynh đã chặn tên miền {b}.")
        if p.block_doh and match_suffix(host, p.doh):
            return Verdict(True, "doh", rule=host, by="Hệ thống (chống vượt rào DNS-over-HTTPS)",
                           reason="Máy chủ DNS-over-HTTPS có thể dùng để né bộ lọc nên bị chặn.")
        cat = p.category_of(host)
        label = CATEGORIES.get(cat, cat)
        if self._stale() and cat in FAIL_CLOSED_CATEGORIES:
            return Verdict(True, "stale", cat, host, "Hệ thống (an toàn khi mất kết nối)",
                           f"Máy chưa kết nối máy chủ của phụ huynh quá {p.stale_days} ngày nên nhóm “{label}” tạm khóa.")
        if cat in p.blocked_cats:
            by = SYSTEM_BY if cat in p.system_cats else parent_by
            return Verdict(True, "category", cat, cat, by, f"Trang này thuộc nhóm “{label}”, nhóm này đang bị chặn.")
        if self._exhausted(cat):
            return Verdict(True, "group_budget", cat, cat, parent_by, f"Con đã dùng hết ngân sách hôm nay của nhóm “{label}”.")
        return Verdict(False, "allow", cat)
````

## File: agent/clock.py
````python
"""Đồng hồ tin cậy: neo vào giờ máy chủ, sau đó chỉ tiến theo đồng hồ phần cứng (monotonic).
Chỉnh đồng hồ Windows không ảnh hưởng hạn mức lẫn lịch tuần; độ lệch được phát hiện và ghi nhận."""
from __future__ import annotations

import time

TOLERANCE = 120.0  # giây


class TrustedClock:
    def __init__(self, store=None, wall=time.time, mono=time.monotonic):
        self._wall, self._mono = wall, mono
        last = float(store.kv_get("last_trusted", 0) or 0) if store else 0.0
        w = wall()
        # Sau khi khởi động lại, không bao giờ tin giờ lùi hơn mốc tin cậy đã lưu.
        self._anchor_epoch = max(w, last)
        self._anchor_mono = mono()
        self.rolled_back_across_reboot = last - w > TOLERANCE
        self._reported = 0.0

    def now(self) -> float:
        return self._anchor_epoch + (self._mono() - self._anchor_mono)

    def wall_delta(self) -> float:
        return self._wall() - self.now()

    def check_tamper(self) -> float | None:
        """Trả độ lệch (giây) khi đồng hồ hệ thống lệch quá ngưỡng so với giờ tin cậy; mỗi đợt chỉ báo một lần."""
        if self.rolled_back_across_reboot:
            self.rolled_back_across_reboot = False
            return self.wall_delta()
        d = self.wall_delta()
        if abs(d) <= TOLERANCE:
            self._reported = 0.0
            return None
        if abs(d - self._reported) > TOLERANCE:
            self._reported = d
            return d
        return None

    def sync_server(self, server_epoch: float) -> float:
        diff = server_epoch - self.now()
        self._anchor_epoch, self._anchor_mono = float(server_epoch), self._mono()
        return diff

    def persist(self, store):
        store.kv_set("last_trusted", f"{self.now():.0f}")
````

## File: agent/ipc.py
````python
"""IPC nội bộ Service <-> Tray UI: HTTP loopback 127.0.0.1:49152 + Local Secret Token (ACL chống giả mạo)."""
from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


def load_or_create_token(path: Path, platform) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    tok = secrets.token_urlsafe(32)
    path.write_text(tok)
    platform.secure_dir(path.parent, users_read=True)  # Users chỉ đọc; chỉ SYSTEM/Administrators ghi được -> không giả mạo được
    return tok


class IpcServer:
    def __init__(self, dispatch, token: str, host="127.0.0.1", port=49152):
        self.dispatch, self.token, self.host, self.port = dispatch, token, host, port
        self._httpd = None
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def _go(self, method):
                if not hmac.compare_digest(self.headers.get("X-OGK-Token", ""), outer.token):
                    return self._send(401, {"error": "token"})
                u = urlparse(self.path)
                body = {}
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    try:
                        body = json.loads(self.rfile.read(min(n, 65536)))
                    except ValueError:
                        return self._send(400, {"error": "json"})
                try:
                    status, data = outer.dispatch(method, u.path, {k: v[0] for k, v in parse_qs(u.query).items()}, body)
                except Exception as e:  # không để lỗi nội bộ làm sập kênh IPC
                    status, data = 500, {"error": str(e)}
                self._send(status, data)

            def _send(self, status, data):
                raw = json.dumps(data, ensure_ascii=False).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self): self._go("GET")
            def do_POST(self): self._go("POST")

        self._H = H

    def start(self):
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._H)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, name="ogk-ipc", daemon=True).start()

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
````

## File: agent/service.py
````python
"""Windows Service của máy con (LocalSystem). Chạy qua `ogk.exe agent-service`; do OGK-Setup đăng ký bằng sc.exe (kèm tự khởi động lại)."""
import sys

if sys.platform != "win32":
    raise ImportError("agent.service chỉ chạy trên Windows")

import servicemanager  # noqa: E402
import win32event  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

from .bootstrap import build_engine, setup_logging  # noqa: E402
from .config import AgentConfig  # noqa: E402


class OGKService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OpenGuardKids"
    _svc_display_name_ = "Open Guardian Kids Agent"
    _svc_description_ = ("Công cụ đồng hành giúp trẻ dùng máy lành mạnh. Minh bạch: biểu tượng khay luôn hiển thị; "
                         "chỉ ghi thời lượng, tên ứng dụng và tên miền.")

    def __init__(self, args):
        super().__init__(args)
        self.stop_evt = win32event.CreateEvent(None, 0, 0, None)
        self.engine = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_evt)

    def SvcDoRun(self):
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        cfg = AgentConfig.load()
        setup_logging(cfg)
        self.engine = build_engine(cfg)
        self.engine.start()
        win32event.WaitForSingleObject(self.stop_evt, win32event.INFINITE)
        self.engine.stop()


def run_dispatcher():
    """SCM khởi động dịch vụ: host OGKService (dùng trong ogk.exe agent-service)."""
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(OGKService)
    servicemanager.StartServiceCtrlDispatcher()


def run():
    """Dòng lệnh phát triển: không tham số -> host dịch vụ; có tham số -> install/remove/start/stop."""
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OGKService)


if __name__ == "__main__":
    run()
````

## File: common/installcode.py
````python
"""Mã cài đặt thân thiện: 8 ký tự mã ghép đôi + 8 ký tự xác thực chứng chỉ máy chủ (dạng ABCD-2345-XXXX-XXXX).

8 ký tự cuối là 40 bit đầu của SHA-256 chứng chỉ máy chủ. Nhờ đó máy con chỉ cần nhập MỘT mã, tự lấy chứng chỉ từ
máy chủ, đối chiếu rồi ghim; người nhập không phải sao chép mã ghim 64 ký tự. Kẻ chen giữa phải tạo chứng chỉ trùng
40 bit (~10^12 lần thử) trong vòng 10 phút hiệu lực của mã nên không khả thi."""
from __future__ import annotations

import re

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ I, O, 0, 1 cho khỏi nhầm


class InstallCodeError(ValueError):
    """Thông điệp luôn là tiếng Việt, hiển thị thẳng cho người dùng."""


def fingerprint_check(fp_hex: str) -> str:
    raw = bytes.fromhex(fp_hex.replace(":", "").strip())[:5]
    n = int.from_bytes(raw, "big")
    return "".join(ALPHABET[(n >> (35 - 5 * i)) & 31] for i in range(8))


def _group(s: str) -> str:
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def make_install_code(enroll_code: str, fp_hex: str | None = None) -> str:
    return _group(enroll_code + (fingerprint_check(fp_hex) if fp_hex else ""))


def parse_install_code(text: str) -> tuple[str, str | None]:
    """Trả (mã ghép đôi 8 ký tự, mã xác thực chứng chỉ hoặc None). Bỏ qua khoảng trắng, dấu gạch, chữ hoa/thường."""
    s = re.sub(r"[\s\-_.]", "", text or "").upper()
    if not s:
        raise InstallCodeError("Bạn chưa nhập mã cài đặt.")
    bad = sorted({c for c in s if c not in ALPHABET})
    if bad:
        raise InstallCodeError(f"Mã có ký tự không hợp lệ: {' '.join(bad)}. Mã chỉ gồm chữ cái (không có I, O) và số từ 2 đến 9.")
    if len(s) == 8:
        return s, None
    if len(s) == 16:
        return s[:8], s[8:]
    raise InstallCodeError(f"Mã cài đặt gồm 16 ký tự (dạng ABCD-2345-XXXX-XXXX), bạn đã nhập {len(s)} ký tự.")
````

## File: common/signing.py
````python
"""Ký/kiểm tra toàn vẹn chính sách bằng HMAC-SHA256 trên JSON chuẩn hoá."""
import hashlib
import hmac
import json


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(obj, key: bytes) -> str:
    return hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()


def verify(obj, sig: str, key: bytes) -> bool:
    return hmac.compare_digest(sign(obj, key), sig or "")
````

## File: data/testset/doh_5.txt
````
cloudflare-dns.com
mozilla.cloudflare-dns.com
dns.google
dns.quad9.net
doh.opendns.com
````

## File: data/testset/edu_20.txt
````
hanhtrangso.nxbgd.vn
hcmus.edu.vn
khanacademy.org
scratch.mit.edu
code.org
duolingo.com
wikipedia.org
britannica.com
coursera.org
nasa.gov
ted.com
desmos.com
geogebra.org
w3schools.com
mathsisfun.com
pbskids.org
starfall.com
violet.vn
olm.vn
hocmai.vn
````

## File: data/testset/entertainment_10.txt
````
youtube.com
netflix.com
spotify.com
twitch.tv
vimeo.com
dailymotion.com
zingmp3.vn
nhaccuatui.com
fptplay.vn
webtoons.com
````

## File: data/testset/games_7.txt
````
roblox.com
minecraft.net
fortnite.com
epicgames.com
steampowered.com
leagueoflegends.com
garena.vn
````

## File: data/testset/inappropriate_10.txt
````
bet365.com
pokerstars.com
888casino.com
draftkings.com
fanduel.com
betway.com
tinder.com
bumble.com
badoo.com
chatroulette.com
````

## File: data/testset/simulated_10.txt
````
blocked-test-01.example.net
blocked-test-02.example.net
blocked-test-03.example.net
blocked-test-04.example.net
blocked-test-05.example.net
blocked-test-06.example.net
blocked-test-07.example.net
blocked-test-08.example.net
blocked-test-09.example.net
blocked-test-10.example.net
````

## File: data/testset/social_8.txt
````
facebook.com
instagram.com
tiktok.com
x.com
snapchat.com
discord.com
reddit.com
telegram.org
````

## File: data/categories.csv
````
domain,category,flag
moet.gov.vn,education,
vnedu.vn,education,
violet.vn,education,
olm.vn,education,
hoc247.net,education,
hocmai.vn,education,
loigiaihay.com,education,
vietjack.com,education,
tuyensinh247.com,education,
azota.vn,education,
onluyen.vn,education,
k12online.vn,education,
tienganh123.com,education,
vndoc.com,education,
hoidap247.com,education,
toanmath.com,education,
thuvienhoclieu.com,education,
hanhtrangso.nxbgd.vn,education,
hcmus.edu.vn,education,
hcmue.edu.vn,education,
vnu.edu.vn,education,
hust.edu.vn,education,
khanacademy.org,education,
scratch.mit.edu,education,
code.org,education,
duolingo.com,education,
wikipedia.org,education,
wikimedia.org,education,
britannica.com,education,
coursera.org,education,
edx.org,education,
nationalgeographic.com,education,
kids.nationalgeographic.com,education,
nasa.gov,education,
ted.com,education,
quizlet.com,education,
wolframalpha.com,education,
desmos.com,education,
geogebra.org,education,
w3schools.com,education,
mit.edu,education,
stanford.edu,education,
harvard.edu,education,
oxfordlearnersdictionaries.com,education,
dictionary.cambridge.org,education,
merriam-webster.com,education,
vocabulary.com,education,
brainpop.com,education,
pbskids.org,education,
starfall.com,education,
mathsisfun.com,education,
ducksters.com,education,
readworks.org,education,
newsela.com,education,
tinkercad.com,education,
codecademy.com,education,
freecodecamp.org,education,
python.org,education,
developer.mozilla.org,education,
learn.microsoft.com,education,
classroom.google.com,education,
docs.google.com,education,
meet.google.com,education,
zoom.us,education,
teams.microsoft.com,education,
vdict.com,education,
tratu.coviet.vn,education,
youtube.com,entertainment,
youtu.be,entertainment,
youtubekids.com,entertainment,
netflix.com,entertainment,
spotify.com,entertainment,
twitch.tv,entertainment,
vimeo.com,entertainment,
dailymotion.com,entertainment,
zingmp3.vn,entertainment,
nhaccuatui.com,entertainment,
fptplay.vn,entertainment,
vieon.vn,entertainment,
tv360.vn,entertainment,
galaxyplay.vn,entertainment,
disneyplus.com,entertainment,
hbomax.com,entertainment,
primevideo.com,entertainment,
soundcloud.com,entertainment,
webtoons.com,entertainment,
tapas.io,entertainment,
imgur.com,entertainment,
9gag.com,entertainment,
giphy.com,entertainment,
bilibili.com,entertainment,
crunchyroll.com,entertainment,
tv.zing.vn,entertainment,
kenh14.vn,entertainment,
24h.com.vn,entertainment,
ghienphim.net,entertainment,
hulu.com,entertainment,
deezer.com,entertainment,
facebook.com,social,
fb.com,social,
fb.watch,social,
messenger.com,social,
instagram.com,social,
tiktok.com,social,
tiktokcdn.com,social,
twitter.com,social,
x.com,social,
snapchat.com,social,
discord.com,social,
discord.gg,social,
discordapp.com,social,
reddit.com,social,
telegram.org,social,
t.me,social,
whatsapp.com,social,
zalo.me,social,
chat.zalo.me,social,
pinterest.com,social,
tumblr.com,social,
linkedin.com,social,
threads.net,social,
wechat.com,social,
line.me,social,
viber.com,social,
weibo.com,social,
bigo.tv,social,
likee.video,social,
kik.com,social,
quora.com,social,
lemon8-app.com,social,
mastodon.social,social,
bsky.app,social,
vk.com,social,
roblox.com,game,
rbxcdn.com,game,
minecraft.net,game,
mojang.com,game,
fortnite.com,game,
epicgames.com,game,
steampowered.com,game,
steamcommunity.com,game,
leagueoflegends.com,game,
riotgames.com,game,
garena.vn,game,
garena.com,game,
lienquan.garena.vn,game,
ff.garena.com,game,
pubg.com,game,
krafton.com,game,
supercell.com,game,
clashofclans.com,game,
brawlstars.com,game,
miniclip.com,game,
poki.com,game,
crazygames.com,game,
y8.com,game,
friv.com,game,
itch.io,game,
battle.net,game,
blizzard.com,game,
ea.com,game,
ubisoft.com,game,
xbox.com,game,
playstation.com,game,
nintendo.com,game,
mobilelegends.com,game,
hoyoverse.com,game,
playvalorant.com,game,
agar.io,game,
slither.io,game,
krunker.io,game,
kongregate.com,game,
addictinggames.com,game,
bet365.com,inappropriate,
williamhill.com,inappropriate,
pokerstars.com,inappropriate,
888casino.com,inappropriate,
draftkings.com,inappropriate,
fanduel.com,inappropriate,
betway.com,inappropriate,
1xbet.com,inappropriate,
stake.com,inappropriate,
bovada.lv,inappropriate,
ladbrokes.com,inappropriate,
unibet.com,inappropriate,
sbobet.com,inappropriate,
fun88.com,inappropriate,
tinder.com,inappropriate,
bumble.com,inappropriate,
badoo.com,inappropriate,
okcupid.com,inappropriate,
match.com,inappropriate,
hinge.co,inappropriate,
grindr.com,inappropriate,
pof.com,inappropriate,
zoosk.com,inappropriate,
eharmony.com,inappropriate,
omegle.com,inappropriate,
chatroulette.com,inappropriate,
ome.tv,inappropriate,
4chan.org,inappropriate,
google.com,uncategorized,
bing.com,uncategorized,
duckduckgo.com,uncategorized,
vnexpress.net,uncategorized,
tuoitre.vn,uncategorized,
thanhnien.vn,uncategorized,
dantri.com.vn,uncategorized,
vietnamnet.vn,uncategorized,
shopee.vn,uncategorized,
lazada.vn,uncategorized,
tiki.vn,uncategorized,
mail.google.com,uncategorized,
outlook.com,uncategorized,
cloudflare-dns.com,uncategorized,doh
mozilla.cloudflare-dns.com,uncategorized,doh
dns.google,uncategorized,doh
dns.quad9.net,uncategorized,doh
doh.opendns.com,uncategorized,doh
dns.adguard.com,uncategorized,doh
doh.cleanbrowsing.org,uncategorized,doh
dns.nextdns.io,uncategorized,doh
doh.dns.sb,uncategorized,doh
doh.libredns.gr,uncategorized,doh
````

## File: installer/__main__.py
````python
import sys

from .wizard import main

sys.exit(main())
````

## File: scripts/dev_toggle_taskmgr.ps1
````powershell
<# Bật/tắt nhanh khóa Task Manager & dịch vụ OGK khi đang test (chạy PowerShell bằng quyền Administrator)
   Ví dụ:
     .\scripts\dev_toggle_taskmgr.ps1 -Unlock   # Mở Task Manager & tạm dừng dịch vụ để test
     .\scripts\dev_toggle_taskmgr.ps1 -Lock     # Bật lại dịch vụ & khóa Task Manager cho tài khoản con
#>
param(
    [switch]$Unlock,
    [switch]$Lock
)

if ($Unlock) {
    sc.exe stop OpenGuardKids | Out-Null
    taskkill /F /IM ogk.exe 2>$null | Out-Null
    Get-ChildItem Registry::HKEY_USERS | ForEach-Object {
        $p = "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Policies\System"
        if (Test-Path $p) {
            Remove-ItemProperty -Path $p -Name "DisableTaskMgr" -ErrorAction SilentlyContinue
        }
    }
    Write-Host "[OK] Da tam dung OpenGuardKids va mo khoa Task Manager de test." -ForegroundColor Green
} elseif ($Lock) {
    sc.exe start OpenGuardKids | Out-Null
    Write-Host "[OK] Da bat lai dich vu OpenGuardKids (tu dong khoa Task Manager voi tai khoan con)." -ForegroundColor Cyan
} else {
    Write-Host "Dung tham so -Unlock hoac -Lock."
}
````

## File: scripts/gen_cert.py
````python
"""Tạo chứng chỉ TLS tự ký (môi trường phòng lab) và in mã ghim SHA-256 để Agent ghim chứng chỉ.
   python scripts/gen_cert.py --host ogk.lan --ip 192.168.1.10 --out certs"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from server.tls import make_cert  # noqa: E402,F401  (giữ tên cũ cho test và script)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--ip", action="append", default=["127.0.0.1"])
    ap.add_argument("--out", default="certs")
    a = ap.parse_args()
    fp = make_cert(a.host or ["localhost"], a.ip, Path(a.out), days=825)
    print(f"Đã tạo {a.out}/server.pem và server.key\nMã ghim (dùng cho: python -m agent enroll --pin ...):\n{fp}")
````

## File: scripts/restore_parent_clean.ps1
````powershell
<# Khôi phục sạch mạng & hệ thống trên máy bố mẹ (chạy PowerShell với quyền Administrator) #>
Write-Host "Dang dung dich vu Agent (neu co)..." -ForegroundColor Yellow
sc.exe stop OpenGuardKids | Out-Null
sc.exe delete OpenGuardKids | Out-Null

Write-Host "Dang khoi phuc DNS ve tu dong (DHCP)..." -ForegroundColor Cyan
Get-NetAdapter | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
}
ipconfig /flushdns | Out-Null

Write-Host "Dang xoa cac luat tuong lua chan DNS cua OGK..." -ForegroundColor Cyan
Get-NetFirewallRule | Where-Object {
    $_.DisplayName -like "*OGK Block*" -or $_.Name -like "*OGK Block*" -or $_.Name -eq "OGK Allow Upstream DNS"
} | Remove-NetFirewallRule -ErrorAction SilentlyContinue

Write-Host "Dang go chinh sach DoH & mo khoa Task Manager..." -ForegroundColor Cyan
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave" -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" -Recurse -ErrorAction SilentlyContinue

Get-ChildItem Registry::HKEY_USERS | ForEach-Object {
    $p = "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Policies\System"
    if (Test-Path $p) {
        Remove-ItemProperty -Path $p -Name "DisableTaskMgr" -ErrorAction SilentlyContinue
    }
}

Write-Host "[OK] May bo me da duoc khoi phuc mang & he thong sach se!" -ForegroundColor Green
````

## File: server/categories.py
````python
import csv
from pathlib import Path


class CategoryDB:
    def __init__(self, path: Path):
        self.map: dict[str, str] = {}
        self.doh: list[str] = []
        with open(path, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                d = row["domain"].strip().lower()
                self.map[d] = row["category"].strip()
                if row.get("flag", "").strip() == "doh":
                    self.doh.append(d)
````

## File: server/db.py
````python
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


def make_engine(url: str):
    is_sqlite = url.startswith("sqlite")
    eng = create_engine(url, connect_args={"check_same_thread": False} if is_sqlite else {}, pool_pre_ping=True)
    if is_sqlite:
        @event.listens_for(eng, "connect")
        def _pragma(con, _rec):
            cur = con.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    return eng


def make_session_factory(engine):
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
````

## File: server/discovery.py
````python
"""Máy chủ tự xưng danh trong mạng LAN (UDP 48600) để máy con khỏi phải nhập địa chỉ IP.
Chỉ trả tên máy và địa chỉ; không có bí mật nào đi qua kênh này (chứng chỉ được xác thực bằng mã cài đặt)."""
import json
import socket
import threading

DISCOVERY_PORT = 48600
MAGIC = b"OGK-DISCOVER/1"


def _ip_towards(addr: str) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((addr, 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class DiscoveryResponder(threading.Thread):
    def __init__(self, https_port: int, scheme="https", port=DISCOVERY_PORT, bind=""):
        super().__init__(name="ogk-discovery", daemon=True)
        self.https_port, self.scheme, self._halt = https_port, scheme, threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, port))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.5)

    def run(self):
        while not self._halt.is_set():
            try:
                data, addr = self.sock.recvfrom(256)
            except socket.timeout:
                continue
            except OSError:
                return
            if data.startswith(MAGIC):
                msg = {"app": "ogk", "name": socket.gethostname(), "url": f"{self.scheme}://{_ip_towards(addr[0])}:{self.https_port}"}
                try:
                    self.sock.sendto(json.dumps(msg).encode(), addr)
                except OSError:
                    pass

    def stop(self):
        self._halt.set()
        self.sock.close()
````

## File: server/tls.py
````python
"""Tự tạo và quản lý chứng chỉ TLS của máy chủ (người dùng không phải biết gì về chứng chỉ)."""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def local_ips() -> list[str]:
    ips: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))  # không gửi gói nào, chỉ để hệ điều hành chọn card mạng đang dùng
            ips.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if info[4][0] not in ips and not info[4][0].startswith("127."):
                ips.append(info[4][0])
    except OSError:
        pass
    return ips


def make_cert(hosts, ips, out: Path, days=3650) -> str:
    out.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0] if hosts else "ogk-server")])
    san = [x509.DNSName(h) for h in hosts] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (out / "server.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out / "server.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    try:
        (out / "server.key").chmod(0o600)
    except OSError:
        pass
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def fingerprint_of_pem(path: Path) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(path).read_text())).hexdigest()


def ensure_cert(cert_dir: Path) -> tuple[Path, Path, str]:
    """Chỉ tạo lần đầu; giữ nguyên về sau để mã ghim của các máy con không đổi."""
    cert, key = cert_dir / "server.pem", cert_dir / "server.key"
    if not (cert.exists() and key.exists()):
        make_cert([socket.gethostname(), "localhost"], ["127.0.0.1"] + local_ips(), cert_dir)
    return cert, key, fingerprint_of_pem(cert)
````

## File: tests/test_final_polish.py
````python
from datetime import datetime
from sqlalchemy import select

from agent.config import AgentConfig
from agent.engine import Engine
from agent.policy_engine import Policy
from agent.store import AgentStore
from server.models import ChildTask
from tests.conftest import bearer
from tests.helpers import FakeClock, FakePlatform, make_doc


def test_delete_child_cleans_tasks_and_group_exchange_scoped(app, parent, device_client, tmp_path):
    cid = parent.add_child("Bé Sóc", age=9)
    d = parent.enroll(cid, device_client)
    h_dev = bearer(d["access_token"])

    r = parent.post(f"/api/parent/children/{cid}/tasks", json={"title": "Dọn bàn học", "reward_minutes": 10})
    assert r.status_code == 200
    assert device_client.get("/api/v1/tasks", headers=h_dev).status_code == 200

    assert parent.delete(f"/api/parent/children/{cid}").json() == {"ok": True}
    with app.state.SessionLocal() as db:
        assert list(db.scalars(select(ChildTask).where(ChildTask.child_id == cid))) == []

    # Kiểm tra đổi giờ học chỉ cộng bù đúng nhóm bị hết ngân sách, không cộng tràn sang nhóm khác
    clk = FakeClock(wall=datetime(2026, 11, 18, 10, 0, 0).timestamp())
    eng = Engine(AgentConfig(home=tmp_path, device_id="dev-2", require_tray=False, enable_dns=False),
                 store=AgentStore(tmp_path / "b.db"), platform=FakePlatform(), mono=clk.mono)
    eng.clock._anchor_epoch = clk.wall()
    eng.clock._anchor_mono = clk.mono()
    eng.policy = Policy(make_doc(group_budgets_min={"game": 30, "entertainment": 30}))

    day = "2026-11-18"
    eng.acc.add(day, "g:game", 1800)
    eng.acc.add(day, "g:entertainment", 1800)
    eng.acc.add(day, "g:education", 3600)
    assert eng.group_exhausted("game") is True
    assert eng.group_exhausted("entertainment") is True

    code, res = eng.exchange(10, target_group="game")
    assert code == 200 and res["groups"] == ["game"]
    assert eng.group_exhausted("game") is False
    assert eng.group_exhausted("entertainment") is True
````

## File: tests/test_parent_tray_icon.py
````python
from server.tray_icon import _make_icon
from scripts.launch_ogk import resolve


def test_parent_tray_icon_and_route():
    img = _make_icon()
    assert img.size == (64, 64)
    assert resolve(["server-tray"]) == ("server-tray", [])
````

## File: tests/test_tasks_reward.py
````python
from tests.conftest import bearer


def test_parent_task_reward_flow_end_to_end(app, parent, device_client):
    cid = parent.add_child("Bé Minh", age=10)
    d = parent.enroll(cid, device_client)
    h_dev = bearer(d["access_token"])

    # 1. Phụ huynh giao nhiệm vụ thưởng 20 phút
    r_create = parent.post(f"/api/parent/children/{cid}/tasks", json={"title": "Làm xong 2 bài toán nâng cao", "reward_minutes": 20})
    assert r_create.status_code == 200
    tid = r_create.json()["id"]
    assert r_create.json()["status"] == "assigned"

    # 2. Máy con xem danh sách nhiệm vụ và báo hoàn thành
    tasks = device_client.get("/api/v1/tasks", headers=h_dev).json()
    assert len(tasks) == 1 and tasks[0]["title"] == "Làm xong 2 bài toán nâng cao"

    r_sub = device_client.post(f"/api/v1/tasks/{tid}/submit", json={"note": "Con làm xong rồi ạ!"}, headers=h_dev)
    assert r_sub.status_code == 200 and r_sub.json()["status"] == "submitted"

    # 3. Phụ huynh duyệt nhiệm vụ -> tự động đẩy lệnh ADD_TIME +20 phút tới thiết bị
    r_dec = parent.post(f"/api/parent/tasks/{tid}/decide", json={"approve": True})
    assert r_dec.status_code == 200 and r_dec.json()["reward_minutes"] == 20

    hb = device_client.post("/api/v1/heartbeat", json={"policy_version": 0, "day": "2026-11-19", "used_today_sec": 0}, headers=h_dev).json()
    add_cmds = [c for c in hb["commands"] if c["action"] == "ADD_TIME"]
    assert len(add_cmds) == 1 and add_cmds[0]["minutes"] == 20
````

## File: web/public/favicon.svg
````xml
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#2f8f63"/><path d="M32 14 46 30 32 50 18 30z" fill="#fff"/></svg>
````

## File: web/src/pages/Admin.jsx
````javascript
import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "../App.jsx";
import { Loading, useToast } from "../ui.jsx";

export default function Admin() {
  const { user } = useAuth();
  const toast = useToast();
  const [o, setO] = useState(null);
  const load = useCallback(() => api("GET", "/api/admin/overview").then(setO).catch(() => {}), []);
  useEffect(() => { load(); }, [load]);
  if (!o) return <Loading />;
  const toggle = async u => { try { await api("POST", `/api/admin/users/${u.id}/toggle`); load(); } catch (e) { toast(e.message, true); } };
  return (
    <>
      <header className="page-head"><h1>Quản trị hệ thống</h1>
        <p className="muted">{o.stats.children} hồ sơ trẻ · {o.stats.devices} thiết bị. Quản trị viên không xem được dữ liệu hoạt động của trẻ.</p></header>
      <section className="panel"><div className="scroll"><table>
        <thead><tr><th>ID</th><th>Tài khoản</th><th>Vai trò</th><th>Trạng thái</th><th /></tr></thead>
        <tbody>{o.users.map(u => (
          <tr key={u.id}><td>{u.id}</td><td>{u.login}</td><td>{u.role}</td><td>{u.disabled ? "đã khóa" : "hoạt động"}</td>
            <td>{u.id !== user.id && <button className="btn ghost" type="button" onClick={() => toggle(u)}>{u.disabled ? "Mở" : "Khóa"}</button>}</td></tr>
        ))}</tbody>
      </table></div></section>
    </>
  );
}
````

## File: web/src/pages/Auth.jsx
````javascript
import { useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { isRemote, serverUrl } from "../api.js";
import { homeFor, useAuth } from "../App.jsx";

function AuthForm({ mode }) {
  const { user, loading, signIn } = useAuth();
  const nav = useNavigate();
  const [f, setF] = useState({ login: "", password: "", name: "" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  if (isRemote && !serverUrl()) return <Navigate to="/connect" replace />;
  if (!loading && user) return <Navigate to={homeFor(user)} replace />;
  const reg = mode === "register";
  const set = k => e => setF({ ...f, [k]: e.target.value });
  const submit = async e => {
    e.preventDefault();
    setErr(""); setBusy(true);
    try {
      const u = await signIn(reg ? "/api/auth/register" : "/api/auth/login", reg ? f : { login: f.login, password: f.password });
      nav(homeFor(u), { replace: true });
    } catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <div className="auth"><form className="auth-card" onSubmit={submit}>
      <span className="brand big"><span className="brand-mark" aria-hidden="true" />Open Guardian Kids</span>
      <h1>{reg ? "Tạo tài khoản phụ huynh" : "Đăng nhập"}</h1>
      <div className="stack">
        {err && <p className="error" role="alert">{err}</p>}
        <label>Email hoặc tên đăng nhập<input value={f.login} onChange={set("login")} required autoComplete="username" autoFocus /></label>
        {reg && <label>Tên hiển thị (không bắt buộc)<input value={f.name} onChange={set("name")} maxLength={100} /></label>}
        <label>Mật khẩu{reg && " (tối thiểu 8 ký tự)"}
          <input type="password" value={f.password} onChange={set("password")} required minLength={reg ? 8 : undefined}
            autoComplete={reg ? "new-password" : "current-password"} /></label>
        <button className="btn primary" disabled={busy}>{busy ? "Đang xử lý…" : reg ? "Tạo tài khoản" : "Đăng nhập"}</button>
      </div>
      <p className="muted">{reg ? <>Đã có tài khoản? <Link to="/login">Đăng nhập</Link></> : <>Chưa có tài khoản? <Link to="/register">Tạo tài khoản</Link></>}
        {" · "}<Link to="/privacy">Quyền riêng tư</Link>{isRemote && <> · <Link to="/connect">Đổi máy chủ</Link></>}</p>
    </form></div>
  );
}
export const Login = () => <AuthForm mode="login" />;
export const Register = () => <AuthForm mode="register" />;
````

## File: web/src/pages/Connect.jsx
````javascript
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { normalizeServer, serverUrl, setServerUrl, setToken } from "../api.js";

export default function Connect() {
  const [q] = useSearchParams();
  const nav = useNavigate();
  const [addr, setAddr] = useState(q.get("server") || serverUrl() || "");
  const [msg, setMsg] = useState({ text: "", ok: false });
  let url = "";
  try { url = normalizeServer(addr); } catch { url = ""; }
  const test = async e => {
    e.preventDefault();
    if (!url) return setMsg({ text: "Địa chỉ không hợp lệ. Ví dụ: 192.168.1.10", ok: false });
    setMsg({ text: "Đang kiểm tra…", ok: true });
    try {
      const r = await fetch(url + "/healthz", { credentials: "omit" });
      if (!r.ok) throw new Error();
      if (url !== serverUrl()) setToken(null);
      setServerUrl(url);
      window.location.assign("/login");
    } catch {
      setMsg({ text: "Chưa kết nối được. Hãy làm bước 2 (chấp nhận chứng chỉ), kiểm tra hai máy cùng Wi-Fi rồi thử lại.", ok: false });
    }
  };
  return (
    <div className="auth"><form className="auth-card" onSubmit={test}>
      <span className="brand big"><span className="brand-mark" aria-hidden="true" />Open Guardian Kids</span>
      <h1>Kết nối máy của bố mẹ</h1>
      <p className="muted">Dữ liệu nằm trên máy tính của bố mẹ trong nhà. Trang này chỉ là giao diện, không lưu dữ liệu của con.</p>
      <ol className="steps">
        <li><label>Địa chỉ hiện ở trang cuối của bộ cài “Máy của bố mẹ”
          <input value={addr} onChange={e => setAddr(e.target.value)} placeholder="192.168.1.10" required autoFocus /></label></li>
        <li>Lần đầu: <a href={url ? url + "/healthz" : undefined} target="_blank" rel="noreferrer">mở địa chỉ này</a>, chọn “Nâng cao” → “Tiếp tục”
          để trình duyệt tin chứng chỉ của máy bố mẹ, rồi quay lại đây. Nếu trình duyệt hỏi quyền truy cập mạng cục bộ, chọn Cho phép.</li>
        <li><button className="btn primary">Kết nối</button></li>
      </ol>
      {msg.text && <p className={msg.ok ? "ok" : "error"} role="status">{msg.text}</p>}
      {serverUrl() && <p><button type="button" className="btn ghost" onClick={() => nav("/")}>Quay lại</button></p>}
    </form></div>
  );
}
````

## File: web/src/pages/Privacy.jsx
````javascript
// Lời hứa minh bạch: hiển thị công khai, không cần đăng nhập.
export default function Privacy() {
  return (
    <>
<header className="page-head"><h1>Chúng tôi ghi gì và không ghi gì</h1>
<p className="muted">Open Guardian Kids là công cụ đồng hành, không phải công cụ theo dõi lén. Con cũng thấy được mọi thứ bố mẹ thấy.</p></header>
<section className="grid2">
  <div className="panel"><h2>✅ Có ghi</h2>
    <p>Thời gian dùng máy mỗi ngày.</p><p>Tên ứng dụng đang dùng và thời lượng (ví dụ “Word, 40 phút”).</p>
    <p>Tên miền cấp hai của trang web và thời lượng ước lượng (ví dụ “khanacademy.org”).</p>
    <p>Những lần bị chặn, cảnh báo, khóa máy, yêu cầu thêm giờ của con.</p><p>Ai đã đổi luật, lúc nào, từ máy nào.</p></div>
  <div className="panel"><h2>🚫 Không bao giờ ghi</h2>
    <p>Ảnh chụp màn hình hay nội dung cửa sổ.</p><p>Phím gõ, mật khẩu, nội dung sao chép.</p>
    <p>Tin nhắn, email, cuộc trò chuyện.</p><p>Địa chỉ trang đầy đủ, từ khóa tìm kiếm, tiêu đề cửa sổ.</p><p>Vị trí, camera, micro.</p></div>
</section>
<section className="panel">
  <h2>Minh bạch với con</h2>
  <p>Biểu tượng chiếc lá xanh luôn hiển thị trên máy của con. Mỗi lần chặn đều có giải thích: bị chặn cái gì, thuộc nhóm nào, do ai đặt luật. Con có thể xin thêm giờ, báo chặn nhầm và xem nhật ký đổi luật.</p>
  <p>Cổng thông tin trường học, các trang học trực tuyến quốc gia, y tế và Tổng đài quốc gia bảo vệ trẻ em <b>111</b> không bao giờ bị chặn.</p>
  <h2>Dữ liệu của bạn</h2>
  <p>Dữ liệu hoạt động tự động xóa sau 90 ngày. Bạn có thể xóa ngay mọi lúc ở cuối trang hồ sơ của con. Dữ liệu nằm trên chính máy tính của bạn trong nhà, không gửi ra ngoài internet. Gỡ ứng dụng ở Settings → Apps.</p>
</section>
    </>
  );
}
````

## File: web/src/App.jsx
````javascript
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Link, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { api, isRemote, serverUrl, setCsrf, setToken } from "./api.js";
import { Loading, ToastProvider } from "./ui.jsx";
import { Login, Register } from "./pages/Auth.jsx";
import Connect from "./pages/Connect.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Child from "./pages/Child.jsx";
import Kid from "./pages/Kid.jsx";
import Admin from "./pages/Admin.jsx";
import Privacy from "./pages/Privacy.jsx";

const AuthCtx = createContext(null);
export const useAuth = () => useContext(AuthCtx);
export const homeFor = u => ({ parent: "/", child_view: "/kid", admin: "/admin" })[u.role] || "/";

function AuthProvider({ children }) {
  const [state, setState] = useState({ loading: true, user: null });
  const refresh = useCallback(async () => {
    if (isRemote && !serverUrl()) return setState({ loading: false, user: null });
    try {
      const r = await api("GET", "/api/auth/me");
      setCsrf(r.csrf);
      setState({ loading: false, user: r.user });
    } catch {
      setState({ loading: false, user: null });
    }
  }, []);
  useEffect(() => {
    refresh();
    const on401 = () => { setToken(null); setState({ loading: false, user: null }); };
    window.addEventListener("ogk:401", on401);
    return () => window.removeEventListener("ogk:401", on401);
  }, [refresh]);
  const signIn = (path, body) => api("POST", path, { ...body, token: isRemote }).then(r => {
    if (r.token) setToken(r.token);
    setCsrf(r.csrf);
    setState({ loading: false, user: r.user });
    return r.user;
  });
  const signOut = async () => {
    try { await api("POST", "/api/auth/logout"); } catch { /* phiên đã hết hạn */ }
    setToken(null);
    setCsrf("");
    setState({ loading: false, user: null });
  };
  return <AuthCtx.Provider value={{ ...state, signIn, signOut }}>{children}</AuthCtx.Provider>;
}

function Shell({ children }) {
  const { user, signOut } = useAuth();
  const nav = useNavigate();
  return (
    <>
      <a className="skip" href="#main">Bỏ qua điều hướng</a>
      <nav className="top">
        <Link className="brand" to="/"><span className="brand-mark" aria-hidden="true" />Open Guardian Kids</Link>
        <span className="grow" />
        {isRemote && serverUrl() && (
          <button className="server-chip" type="button" title="Đổi máy chủ" onClick={() => nav("/connect")}>{new URL(serverUrl()).host}</button>
        )}
        {user && <span className="who">{user.display_name}</span>}
        {user && <button className="btn ghost" type="button" onClick={async () => { await signOut(); nav("/login"); }}>Đăng xuất</button>}
      </nav>
      <main id="main">{children}</main>
    </>
  );
}

function Private({ roles, children }) {
  const { loading, user } = useAuth();
  if (loading) return <Loading />;
  if (isRemote && !serverUrl()) return <Navigate to="/connect" replace />;
  if (!user) return <Navigate to="/login" replace />;
  if (roles && !roles.includes(user.role)) return <Navigate to={homeFor(user)} replace />;
  return <Shell>{children}</Shell>;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <Routes>
          <Route path="/connect" element={<Connect />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/privacy" element={<Shell><Privacy /></Shell>} />
          <Route path="/" element={<Private roles={["parent"]}><Dashboard /></Private>} />
          <Route path="/child/:id" element={<Private roles={["parent"]}><Child /></Private>} />
          <Route path="/kid" element={<Private roles={["child_view"]}><Kid /></Private>} />
          <Route path="/admin" element={<Private roles={["admin"]}><Admin /></Private>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </AuthProvider>
    </ToastProvider>
  );
}
````

## File: web/src/main.jsx
````javascript
import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App.jsx";
import "./styles.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode><BrowserRouter><App /></BrowserRouter></React.StrictMode>,
);
````

## File: web/.gitignore
````
node_modules/
dist/
````

## File: web/index.html
````html
<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>Open Guardian Kids</title>
</head>
<body>
<div id="root"></div>
<script type="module" src="/src/main.jsx"></script>
</body>
</html>
````

## File: web/package.json
````json
{
  "name": "openguard-kids-web",
  "private": true,
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "preview": "vite preview"
  },
  "dependencies": {
    "react": "^19.1.0",
    "react-dom": "^19.1.0",
    "react-router-dom": "^7.6.0"
  },
  "devDependencies": {
    "@vitejs/plugin-react": "^4.5.0",
    "vite": "^6.3.5"
  }
}
````

## File: web/vite.config.js
````javascript
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Khi phát triển: `npm run dev` và chuyển /api tới máy chủ OGK đang chạy (mặc định https://127.0.0.1:8443).
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": { target: process.env.OGK_API || "https://127.0.0.1:8443", secure: false, changeOrigin: true } } },
  build: { outDir: "dist", sourcemap: false },
});
````

## File: .gitignore
````
__pycache__/
*.pyc
data/*.db*
data/master.key
certs/
.pytest_cache/
````

## File: CHANGELOG_FIXES.md
````markdown
# Các lỗi đã sửa (đợt rà soát này)

1. `agent/dns_proxy.py`: `forward()` bỏ qua **mọi** upstream loopback (kể cả `127.0.0.53`, resolver cục bộ khác cổng) -> nay chỉ bỏ qua chính proxy (cùng cổng) để tránh vòng lặp.
2. `agent/config.py`: docstring chứa `\O` -> `SyntaxWarning` (sẽ thành lỗi ở Python mới); đã chuyển thành raw string.
3. `server/tray_icon.py`: `import pystray` đầu file làm sập khi import trên máy không có GUI/tray; nay import muộn trong `run_with_tray_icon`.
4. `server/routers/agent_api.py`: mã ghép đôi nay được "chiếm" nguyên tử (UPDATE ... WHERE used=0) chống 2 thiết bị cùng dùng 1 mã; so sánh refresh token bằng `hmac.compare_digest`; WebSocket không còn sập khi nhận tin nhắn sai định dạng.
5. `server/routers/web.py`: đăng ký trùng tài khoản đồng thời không còn lỗi 500; thông báo khóa tài khoản ghi đúng số phút cấu hình.
6. `tests/test_agent_core.py`: test DNS không còn phụ thuộc Internet thật (`fallback_upstreams=()`).
7. Dọn import thừa `time` trong `server/services.py`.

Kết quả: 121 passed, 1 skipped.
````

## File: HUONG_DAN_AP_DUNG_VA.md
````markdown
# Hướng dẫn áp dụng gói bản vá cho máy bố mẹ (`ogk_V3`)

## Danh sách tệp trong gói bản vá
1. `server/tray_icon.py`: Nâng cấp icon khay trên máy bố mẹ để hiển thị rõ trạng thái server, mở nhanh bảng điều khiển (`https://localhost:8443`), xem thông tin minh bạch và tắt an toàn.
2. `installer/core.py`: Cập nhật `install_server` tự động dừng/xóa dịch vụ Agent cũ (nếu máy từng cài nhầm chế độ máy con) và khôi phục DNS, DoH, Task Manager trước khi khởi động Server.
3. `scripts/restore_parent_clean.ps1`: Script PowerShell (chạy quyền Administrator) giúp khôi phục ngay mạng & hệ thống nếu máy bố mẹ đang bị kẹt DNS từ lần test trước.

## Cách áp dụng
1. Giải nén gói `.zip` này và chép đè thư mục `server/`, `installer/`, `scripts/` vào thư mục gốc dự án `ogk_V3`.
2. Nếu máy bố mẹ hiện đang bị khóa DNS/DoH, mở PowerShell bằng quyền **Administrator** và chạy:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\scripts\restore_parent_clean.ps1
   ```
3. Build lại bộ cài Windows (`.\scriptsuild_windows.ps1`) hoặc chạy trực tiếp server trên máy bố mẹ.
````

## File: netlify.toml
````toml
# Giao diện web React (thư mục web/) trên Netlify. Máy chủ OGK vẫn chạy trên máy của bố mẹ;
# trang Netlify gọi API của máy đó bằng Bearer token (không dùng cookie khác nguồn).
[build]
  base = "web"
  command = "npm run build"
  publish = "dist"

[build.environment]
  VITE_REMOTE = "1"
  NODE_VERSION = "22"

[[redirects]]
  from = "/*"
  to = "/index.html"
  status = 200

[[headers]]
  for = "/*"
  [headers.values]
    Content-Security-Policy = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' https:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    X-Content-Type-Options = "nosniff"
    X-Frame-Options = "DENY"
    Referrer-Policy = "same-origin"
````

## File: pytest.ini
````ini
[pytest]
testpaths = tests
filterwarnings =
    ignore::DeprecationWarning
````

## File: requirements-agent.txt
````
dnslib>=0.9.24
psutil>=5.9
requests>=2.31
websocket-client>=1.7
pystray>=0.19
Pillow>=10
pywin32>=306; sys_platform == "win32"
````

## File: requirements-dev.txt
````
-r requirements-server.txt
-r requirements-agent.txt
pytest>=8
httpx>=0.27
````

## File: agent/__init__.py
````python

````

## File: agent/policy_engine.py
````python
"""Bộ máy luật thuần (không phụ thuộc OS): chính sách, hạn mức/lịch/ân hạn/cảnh báo, bộ đếm sử dụng."""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from common.schema import match_suffix, normalize_host


def local_dt(epoch: float, tz_min: int) -> datetime:
    return datetime.fromtimestamp(epoch, timezone.utc) + timedelta(minutes=tz_min)


class Policy:
    def __init__(self, doc: dict):
        self.doc = doc
        self.version = int(doc["version"])
        self.tz = int(doc.get("tz_offset_min", 420))
        q = doc["quota"]
        self.weekday_sec, self.weekend_sec = q["weekday_min"] * 60, q["weekend_min"] * 60
        self.schedule = doc["schedule"]
        self.grace = int(doc.get("grace_seconds", 60))
        self.warn = sorted({int(m) * 60 for m in doc.get("warn_minutes", [10, 5, 1])}, reverse=True)
        self.idle_seconds = int(doc.get("idle_seconds", 300))
        self.group_budget = {g: int(m) * 60 for g, m in doc.get("group_budgets_min", {}).items()}
        apps = doc.get("apps", {})
        self.app_mode = apps.get("mode", "blocklist")
        self.app_blocked = apps.get("blocked", [])
        self.app_allowed = apps.get("allowed", [])
        d = doc.get("domains", {})
        self.d_blocked, self.d_allowed = set(d.get("blocked", [])), set(d.get("allowed", []))
        self.blocked_cats = set(d.get("blocked_categories", []))
        self.block_doh, self.safesearch = bool(d.get("block_doh", True)), bool(d.get("safesearch", True))
        self.doh = set(doc.get("doh_domains", []))
        self.categories: dict = doc.get("categories", {})
        self.app_groups: dict = doc.get("app_groups", {})
        self.system_cats = set(doc.get("meta", {}).get("system_categories", []))
        self.set_by = doc.get("set_by", "Phụ huynh")
        self.ltp = doc.get("learn_to_play", {"enabled": False})
        self.stale_days = int(doc.get("failsafe", {}).get("stale_after_days", 7))

    def limit_sec(self, weekday: int) -> int:
        return self.weekend_sec if weekday >= 5 else self.weekday_sec

    def slot_allowed(self, weekday: int, slot: int) -> bool:
        return bool(self.schedule[weekday][slot])

    def seconds_until_disallowed(self, dt: datetime) -> float:
        wd, minute = dt.weekday(), dt.hour * 60 + dt.minute
        slot = minute // 30
        if not self.slot_allowed(wd, slot):
            return 0.0
        into = (minute % 30) * 60 + dt.second
        for k in range(1, 7 * 48 + 1):
            idx = (wd * 48 + slot + k) % (7 * 48)
            if not self.schedule[idx // 48][idx % 48]:
                return k * 1800 - into
        return math.inf

    def category_of(self, host: str) -> str:
        k = match_suffix(host, self.categories)
        return self.categories[k] if k else "uncategorized"

    def app_group(self, name: str, entry: dict | None = None) -> str | None:
        name = (name or "").lower()
        if entry and entry.get("group"):
            return entry["group"]
        return self.app_groups.get(name)


@dataclass
class Decision:
    state: str = "ok"                # ok | grace | locked
    reason: str | None = None        # quota | schedule | manual
    remaining_sec: float = math.inf
    limit_sec: float = 0.0
    grace_left: float | None = None
    warnings: list = field(default_factory=list)


class Enforcer:
    """Trạng thái ok -> grace (60s để lưu bài) -> locked; cảnh báo còn 10/5/1 phút."""

    def __init__(self, mono=time.monotonic):
        self._mono = mono
        self._grace_start: float | None = None
        self._last_state: str | None = None
        self._armed: dict | None = None

    def reset(self, state: str = "ok"):
        self._grace_start, self._last_state, self._armed = None, state, None

    def evaluate(self, policy: Policy, dt: datetime, used_sec: float, bonus_sec: float, manual_lock: bool) -> Decision:
        limit = policy.limit_sec(dt.weekday()) + bonus_sec
        quota_left = limit - used_sec
        remaining = min(quota_left, policy.seconds_until_disallowed(dt))
        d = Decision(remaining_sec=remaining, limit_sec=limit)
        if manual_lock:
            d.state, d.reason = "locked", "manual"
            self._grace_start = None
        elif remaining <= 0:
            d.reason = "quota" if quota_left <= 0 else "schedule"
            if self._grace_start is None:
                if self._last_state == "ok" and policy.grace > 0:
                    self._grace_start = self._mono()   # chỉ cho ân hạn khi đang dùng giữa chừng
                    d.state, d.grace_left = "grace", float(policy.grace)
                else:
                    d.state = "locked"
            else:
                left = policy.grace - (self._mono() - self._grace_start)
                d.state, d.grace_left = ("grace", left) if left > 0 else ("locked", None)
        else:
            self._grace_start = None
        if d.state == "ok":
            armed_now = {t: remaining > t for t in policy.warn}
            if self._armed is not None:
                fired = [t for t in policy.warn if remaining <= t and self._armed.get(t, False)]
                if fired:
                    d.warnings = [min(fired)]
            self._armed = armed_now
        self._last_state = d.state
        return d


class UsageAccountant:
    """Đếm thời gian sử dụng thực bằng đồng hồ phần cứng. Mỗi nhịp tối đa MAX_STEP giây
    (chống đếm vọt khi máy ngủ/treo). Bộ đếm lưu bền để khởi động lại không đặt lại hạn mức."""
    MAX_STEP = 5.0

    def __init__(self, store, mono=time.monotonic):
        self.store, self._mono = store, mono
        self._last = mono()
        self._data: dict[str, dict] = {}
        self._dirty: set[str] = set()

    def _day(self, day) -> dict:
        if day not in self._data:
            self._data[day] = self.store.counters(day)
        return self._data[day]

    def get(self, day, key) -> float:
        return float(self._day(day).get(key, 0.0))

    def add(self, day, key, amount):
        d = self._day(day)
        d[key] = d.get(key, 0.0) + amount
        self._dirty.add(day)

    def tick(self, day, active: bool, groups=()) -> float:
        now = self._mono()
        dt = max(0.0, min(now - self._last, self.MAX_STEP))
        self._last = now
        if not active:
            return 0.0
        self.add(day, "total", dt)
        for g in groups:
            self.add(day, f"g:{g}", dt)
        return dt

    def counters_view(self, day):
        return list(self._day(day).items())

    def flush(self):
        for day in list(self._dirty):
            self.store.set_counters(day, self._data[day])
        self._dirty.clear()

    def reload(self):
        self._data.clear()
        self._dirty.clear()
````

## File: agent/store.py
````python
"""Cơ sở dữ liệu cục bộ SQLite (WAL): bản sao chính sách, bộ đếm sử dụng, hàng đợi sự kiện ngoại tuyến."""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from pathlib import Path

MAX_QUEUE = 20000


class AgentStore:
    def __init__(self, path: Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS counters(day TEXT, k TEXT, v REAL, PRIMARY KEY(day, k));
            CREATE TABLE IF NOT EXISTS queue(idem_key TEXT PRIMARY KEY, ts INTEGER, type TEXT, subject TEXT,
                                             duration_sec INTEGER, policy_id INTEGER, seq INTEGER);
            CREATE TABLE IF NOT EXISTS applied_cmds(id INTEGER PRIMARY KEY, ts REAL);
            """)

    # ---- kv
    def kv_get(self, k, default=None):
        with self._lock:
            r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def kv_set(self, k, v):
        with self._lock:
            self.db.execute("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    # ---- bộ đếm theo ngày
    def counters(self, day) -> dict:
        with self._lock:
            return dict(self.db.execute("SELECT k, v FROM counters WHERE day=?", (day,)).fetchall())

    def set_counters(self, day, values: dict):
        with self._lock:
            self.db.execute("BEGIN")
            self.db.executemany("INSERT INTO counters(day,k,v) VALUES(?,?,?) ON CONFLICT(day,k) DO UPDATE SET v=excluded.v",
                                [(day, k, float(v)) for k, v in values.items()])
            self.db.execute("COMMIT")

    def prune_counters(self, keep_days: set):
        with self._lock:
            days = [r[0] for r in self.db.execute("SELECT DISTINCT day FROM counters")]
            for d in days:
                if d not in keep_days:
                    self.db.execute("DELETE FROM counters WHERE day=?", (d,))

    # ---- hàng đợi sự kiện (idempotency key = UUIDv4)
    def add_event(self, type_, subject, duration_sec, policy_id, ts) -> str:
        key = str(uuid.uuid4())
        with self._lock:
            self.db.execute("INSERT INTO queue VALUES(?,?,?,?,?,?,?)",
                            (key, int(ts), type_, subject, int(duration_sec), int(policy_id), time.monotonic_ns()))
            n = self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            if n > MAX_QUEUE:
                self.db.execute("DELETE FROM queue WHERE idem_key IN (SELECT idem_key FROM queue ORDER BY ts LIMIT ?)", (n - MAX_QUEUE,))
        return key

    def pending_events(self, limit=200) -> list[dict]:
        with self._lock:
            rows = self.db.execute("SELECT idem_key, ts, type, subject, duration_sec, policy_id FROM queue ORDER BY ts, seq LIMIT ?", (limit,)).fetchall()
        return [dict(idem_key=r[0], ts=r[1], type=r[2], subject=r[3], duration_sec=r[4], policy_id=r[5]) for r in rows]

    def delete_events(self, keys):
        with self._lock:
            self.db.executemany("DELETE FROM queue WHERE idem_key=?", [(k,) for k in keys])

    def queue_size(self) -> int:
        with self._lock:
            return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    # ---- lệnh đã áp dụng (khử trùng khi lệnh đến cả qua WS lẫn heartbeat)
    def command_applied(self, cid) -> bool:
        with self._lock:
            return self.db.execute("SELECT 1 FROM applied_cmds WHERE id=?", (cid,)).fetchone() is not None

    def mark_command(self, cid):
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO applied_cmds VALUES(?,?)", (cid, time.time()))
            self.db.execute("DELETE FROM applied_cmds WHERE ts < ?", (time.time() - 7 * 86400,))

    def reset_commands(self):
        """Ghép đôi mới / gỡ thiết bị: quên id lệnh cũ để lệnh từ máy chủ mới (id bắt đầu lại) không bị coi là trùng."""
        with self._lock:
            self.db.execute("DELETE FROM applied_cmds")
            self.db.execute("DELETE FROM kv WHERE k='state_cmd_seq'")

    def wipe_activity(self, keep_day: str):
        """'Xóa dữ liệu của con': xóa hàng đợi + thống kê; GIỮ bộ đếm tổng/thưởng của hôm nay để hạn mức không bị đặt lại."""
        with self._lock:
            self.db.execute("DELETE FROM queue")
            self.db.execute("DELETE FROM counters WHERE day<>?", (keep_day,))
            self.db.execute("DELETE FROM counters WHERE day=? AND k NOT IN ('total','bonus','gbonus','ltp_spent') AND k NOT LIKE 'g:%'", (keep_day,))
````

## File: common/__init__.py
````python

````

## File: common/schema.py
````python
"""Hằng số và tiện ích dùng chung giữa Agent và Server."""
from __future__ import annotations

CATEGORIES = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "game": "Trò chơi",
    "inappropriate": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại",
}

# Lược đồ sự kiện: chỉ các loại này được phép (NT2 & F3).
EVENT_TYPES = (
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
)
REQUEST_KINDS = ("add-time", "false-block")
COMMAND_ACTIONS = ("LOCK_NOW", "UNLOCK", "ADD_TIME", "WIPE_LOCAL", "POLICY_UPDATED")

# NT6 - danh sách miễn chặn vĩnh viễn (bất biến, không policy nào ghi đè được).
EXEMPT_SUFFIXES = (".edu.vn", ".gov.vn", ".ac.vn")
EXEMPT_DOMAINS = frozenset({
    "tongdai111.vn", "111.vn", "vnedu.vn", "moet.gov.vn", "moh.gov.vn",
    "redcross.org.vn", "hanhtrangso.nxbgd.vn", "olm.vn", "vio.edu.vn",
})

# Smart Fail-Safe: nhóm nào fail-open / fail-closed khi mất kết nối quá hạn.
FAIL_OPEN_CATEGORIES = frozenset({"education"})
FAIL_CLOSED_CATEGORIES = frozenset({"entertainment", "game", "social", "inappropriate"})

# Ánh xạ tên tiến trình -> nhóm ứng dụng (để đếm ngân sách theo nhóm & phân loại tự động).
DEFAULT_APP_GROUPS = {
    # Trò chơi & Launcher
    "robloxplayerbeta.exe": "game", "robloxstudiobeta.exe": "game", "robloxplayerlauncher.exe": "game",
    "minecraftlauncher.exe": "game", "javaw.exe": "game", "tlauncher.exe": "game",
    "steam.exe": "game", "steamwebhelper.exe": "game",
    "epicgameslauncher.exe": "game", "epicwebhelper.exe": "game",
    "leagueclient.exe": "game", "leagueclientux.exe": "game", "league of legends.exe": "game",
    "riotclientservices.exe": "game", "riotclientux.exe": "game",
    "garena.exe": "game", "garenamessenger.exe": "game",
    "battle.net.exe": "game", "valorant.exe": "game", "valorant-win64-shipping.exe": "game",
    "genshinimpact.exe": "game", "starrail.exe": "game", "zenlesszonezero.exe": "game",
    "pubg.exe": "game", "tslgame.exe": "game", "cs2.exe": "game", "dota2.exe": "game",
    "fc24.exe": "game", "fifa.exe": "game", "bluestacks.exe": "game", "hd-player.exe": "game",
    "ldplayer.exe": "game", "nox.exe": "game",
    # Mạng xã hội & Nhắn tin
    "discord.exe": "social", "discordptb.exe": "social", "discordcanary.exe": "social",
    "telegram.exe": "social", "unigram.exe": "social",
    "zalo.exe": "social", "zalopc.exe": "social",
    "messenger.exe": "social", "whatsapp.exe": "social", "viber.exe": "social",
    "line.exe": "social", "skype.exe": "social", "tiktok.exe": "social",
    # Giải trí
    "spotify.exe": "entertainment", "vlc.exe": "entertainment", "netflix.exe": "entertainment",
    "potplayermini64.exe": "entertainment", "potplayermini.exe": "entertainment",
    "mpc-hc64.exe": "entertainment", "itunes.exe": "entertainment", "kodi.exe": "entertainment",
    # Giáo dục & Học tập
    "scratch 3.exe": "education", "scratch.exe": "education",
    "geogebra.exe": "education", "geogebracalculator.exe": "education",
    "anki.exe": "education", "winword.exe": "education", "excel.exe": "education",
    "powerpnt.exe": "education", "onenote.exe": "education",
    "code.exe": "education", "pycharm64.exe": "education", "idle.exe": "education",
    "zoom.exe": "education", "ms-teams.exe": "education", "teams.exe": "education",
}

# Tên hiển thị thân thiện cho tiến trình (giúp bé và phụ huynh dễ đọc trên báo cáo & hộp thoại chặn)
APP_FRIENDLY_NAMES = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Mozilla Firefox",
    "brave.exe": "Brave Browser",
    "coccoc.exe": "Trình duyệt Cốc Cốc",
    "opera.exe": "Opera Browser",
    "robloxplayerbeta.exe": "Roblox",
    "robloxstudiobeta.exe": "Roblox Studio",
    "minecraftlauncher.exe": "Minecraft Launcher",
    "javaw.exe": "Minecraft (Java)",
    "steam.exe": "Steam",
    "epicgameslauncher.exe": "Epic Games",
    "leagueclient.exe": "Liên Minh Huyền Thoại",
    "riotclientservices.exe": "Riot Client",
    "garena.exe": "Garena",
    "valorant.exe": "VALORANT",
    "discord.exe": "Discord",
    "telegram.exe": "Telegram",
    "zalo.exe": "Zalo",
    "spotify.exe": "Spotify",
    "vlc.exe": "VLC Media Player",
    "scratch 3.exe": "Scratch 3",
    "geogebra.exe": "GeoGebra",
    "anki.exe": "Anki Flashcards",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
    "code.exe": "Visual Studio Code",
    "zoom.exe": "Zoom",
    "ms-teams.exe": "Microsoft Teams",
    "notepad.exe": "Notepad",
    "calc.exe": "Máy tính (Calculator)",
}

BROWSER_PROCESSES = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "coccoc.exe", "opera.exe", "vivaldi.exe", "waterfox.exe",
})

_SLD2 = {
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "info.vn", "biz.vn", "co.uk", "org.uk",
    "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.kr", "com.sg", "com.cn", "com.tw", "com.hk",
}


def friendly_app_name(proc_name: str) -> str:
    n = (proc_name or "").strip().lower()
    if not n:
        return "Ứng dụng không xác định"
    if n in APP_FRIENDLY_NAMES:
        return APP_FRIENDLY_NAMES[n]
    stem = n[:-4] if n.endswith(".exe") else n
    return stem.replace("_", " ").replace("-", " ").title()


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def second_level_domain(host: str) -> str:
    """Tên miền cấp hai (NT2: chỉ lưu mức này, không lưu subdomain/đường dẫn)."""
    parts = normalize_host(host).split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _SLD2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def match_suffix(host: str, mapping) -> str | None:
    """Khớp tên miền đa cấp: trả khóa dài nhất trong `mapping` mà host bằng hoặc là subdomain của nó."""
    labels = normalize_host(host).split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in mapping:
            return cand
    return None


def is_exempt_host(host: str, extra: frozenset | set = frozenset()) -> bool:
    h = normalize_host(host)
    if h.endswith(EXEMPT_SUFFIXES) or h in ("edu.vn", "gov.vn", "ac.vn"):
        return True
    return match_suffix(h, EXEMPT_DOMAINS) is not None or match_suffix(h, extra) is not None


def is_valid_subject(s: str) -> bool:
    """NT2: subject chỉ là tên ứng dụng hoặc tên miền, tuyệt đối không phải URL đầy đủ."""
    if not s or len(s) > 120:
        return False
    return not any(ch in s for ch in ("/", "\\", "?", "#", "@", "=", "&")) and "://" not in s
````

## File: installer/__init__.py
````python

````

## File: installer/pairing.py
````python
"""Phía máy con: tìm máy của bố mẹ trong mạng, và xác thực nó bằng mã cài đặt (không cần ai sao chép mã ghim)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urlparse

from common.installcode import fingerprint_check
from server.discovery import DISCOVERY_PORT, MAGIC

DEFAULT_PORT = 8443


class PairingError(Exception):
    """Thông điệp tiếng Việt, đọc được bởi người không rành kỹ thuật."""


def normalize_server(text: str) -> tuple[str, str, int]:
    t = (text or "").strip()
    if not t:
        raise PairingError("Bạn chưa nhập địa chỉ máy của bố mẹ.")
    if "://" not in t:
        t = "https://" + t
    u = urlparse(t)
    if not u.hostname:
        raise PairingError(f"Địa chỉ “{text}” chưa đúng. Ví dụ đúng: 192.168.1.10 hoặc may-bo-me.")
    return u.scheme, u.hostname, u.port or DEFAULT_PORT


def broadcast_addresses() -> list[str]:
    """Địa chỉ broadcast của từng card mạng: Windows chỉ gửi 255.255.255.255 ra MỘT card (có thể là card ảo VPN/Hyper-V)."""
    try:
        import psutil
        addrs = psutil.net_if_addrs()
    except Exception:
        return []
    out = []
    for nics in addrs.values():
        for a in nics:
            if a.family != socket.AF_INET or not a.netmask:
                continue
            try:
                net = ipaddress.IPv4Network(f"{a.address}/{a.netmask}", strict=False)
            except ValueError:
                continue
            if net.prefixlen < 31 and not net.is_loopback and not net.is_link_local:
                out.append(str(net.broadcast_address))
    return list(dict.fromkeys(out))


def discover(timeout: float = 3.0, port: int = DISCOVERY_PORT, targets=None) -> list[dict]:
    """Hỏi cả mạng LAN: 'có máy chủ OGK nào không?'. Trả danh sách {name, url} (rỗng nếu không thấy)."""
    targets = targets or [(a, port) for a in ("255.255.255.255", *broadcast_addresses(), "127.0.0.1")]
    found: dict[str, dict] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(0.3)
        end, next_send = time.monotonic() + timeout, 0.0
        while time.monotonic() < end:
            if time.monotonic() >= next_send:          # gửi lại vài lần: gói UDP qua Wi-Fi dễ bị rơi
                for t in targets:
                    try:
                        s.sendto(MAGIC, t)
                    except OSError:
                        pass
                next_send = time.monotonic() + 0.8
            try:
                data, _ = s.recvfrom(1024)
                m = json.loads(data)
                if m.get("app") == "ogk" and m.get("url"):
                    found[m["url"]] = {"name": m.get("name", ""), "url": m["url"]}
            except socket.timeout:
                continue
            except (ValueError, OSError):
                continue
    return list(found.values())


def fetch_fingerprint(host: str, port: int, timeout: float = 5.0) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # chỉ để LẤY chứng chỉ; tin cậy do mã cài đặt quyết định
    with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw) as tls:
        return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def authenticate_server(scheme: str, host: str, port: int, check: str | None, allow_insecure: bool = False) -> str | None:
    """Trả mã ghim đầy đủ (SHA-256) của máy chủ nếu nó khớp mã cài đặt; ném PairingError (tiếng Việt) nếu không."""
    if scheme == "http":
        if allow_insecure and host in ("localhost", "127.0.0.1", "::1"):
            return None
        raise PairingError("Máy chủ phải dùng kết nối an toàn (https).")
    if not check:
        raise PairingError("Mã cài đặt thiếu phần xác thực. Hãy dùng đủ 16 ký tự do bảng điều khiển của bố mẹ tạo ra.")
    try:
        fp = fetch_fingerprint(host, port)
    except (OSError, ssl.SSLError):
        raise PairingError(f"Không kết nối được tới máy của bố mẹ ({host}). Hãy kiểm tra: máy bố mẹ đang bật, "
                           "cùng mạng Wi-Fi/dây mạng với máy này, và đã cài phần “Bảng điều khiển”.")
    if fingerprint_check(fp) != check:
        raise PairingError(f"Máy tại {host} không khớp với mã cài đặt này. Hãy tạo mã mới trên bảng điều khiển và nhập lại cẩn thận.")
    return fp


def find_server(check: str | None, candidates: list[dict], allow_insecure: bool = False):
    """Thử lần lượt các máy tìm thấy, chọn máy nào khớp mã. Trả (url, fingerprint); None nếu không máy nào trả lời;
    ném PairingError của máy cuối cùng nếu có máy trả lời nhưng không khớp/không kết nối được (để báo đúng nguyên nhân)."""
    last = None
    for c in candidates:
        try:
            scheme, host, port = normalize_server(c["url"])
            return c["url"], authenticate_server(scheme, host, port, check, allow_insecure)
        except PairingError as e:
            last = e
    if last:
        raise last
    return None
````

## File: installer/system.py
````python
"""Thao tác hệ thống thật của trình cài đặt (Windows). Tách riêng để test bằng hệ thống giả."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000


class System:
    def is_admin(self) -> bool:
        from agent.winapi import get_platform
        return get_platform().is_admin()

    def run(self, args: list[str], timeout: int = 90) -> tuple[int, str]:
        try:
            kw = {"creationflags": CREATE_NO_WINDOW} if sys.platform == "win32" else {}
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", **kw)
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as e:
            return 1, str(e)

    def sleep(self, seconds: float): time.sleep(seconds)

    # ---- tệp
    def makedirs(self, p: Path): Path(p).mkdir(parents=True, exist_ok=True)
    def copy_tree(self, src: Path, dst: Path): shutil.copytree(src, dst, dirs_exist_ok=True)
    def copy_file(self, src: Path, dst: Path): Path(dst).parent.mkdir(parents=True, exist_ok=True); shutil.copy2(src, dst)
    def write_text(self, p: Path, text: str): Path(p).parent.mkdir(parents=True, exist_ok=True); Path(p).write_text(text, encoding="utf-8")
    def exists(self, p: Path) -> bool: return Path(p).exists()
    def remove_tree(self, p: Path): shutil.rmtree(p, ignore_errors=True)
    def remove_file(self, p: Path): Path(p).unlink(missing_ok=True)

    def delete_later(self, p: Path):
        """Xóa thư mục chứa chính chương trình đang chạy: chờ vài giây cho tiến trình thoát rồi mới xóa."""
        subprocess.Popen(["cmd", "/c", f'ping -n 4 127.0.0.1 >nul & rmdir /s /q "{p}"'], creationflags=CREATE_NO_WINDOW)

    def secure_dir(self, p: Path, users_read: bool):
        from agent.winapi import get_platform
        get_platform().secure_dir(p, users_read=users_read)

    # ---- registry (chỉ Windows)
    def reg_set(self, key: str, name: str, value, kind: str = "SZ"):
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, getattr(winreg, "REG_" + kind), value)

    def reg_delete_value(self, key: str, name: str):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except OSError:
            pass

    def reg_delete_key(self, key: str):
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key)
        except OSError:
            pass

    # ---- ngữ cảnh
    def payload_dir(self) -> Path:
        if getattr(sys, "frozen", False):
            return Path(sys._MEIPASS) / "payload"
        return Path(__file__).resolve().parent.parent / "dist" / "ogk"

    def own_exe(self) -> Path | None:
        return Path(sys.executable) if getattr(sys, "frozen", False) else None

    def local_users(self) -> list[str]:
        from agent.winapi import get_platform
        p = get_platform()
        return p.list_local_users() if hasattr(p, "list_local_users") else []

    def current_user(self) -> str:
        return os.environ.get("USERNAME", "")

    def wait_https(self, url: str, timeout: float) -> bool:
        import requests
        import urllib3
        urllib3.disable_warnings()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                if requests.get(url, verify=False, timeout=2).status_code == 200:
                    return True
            except requests.RequestException:
                time.sleep(0.5)
        return False

    def open_url(self, url: str):
        import webbrowser
        webbrowser.open(url)


def ensure_admin_or_relaunch(args: list[str]) -> bool:
    """True nếu đã có quyền quản trị. Nếu chưa: mở lại chính chương trình với hộp thoại UAC của Windows rồi trả False (tiến trình này nên thoát)."""
    if System().is_admin():
        return True
    if sys.platform == "win32":
        import ctypes
        params = " ".join(f'"{a}"' if " " in a else a for a in args)
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return False
````

## File: scripts/seed_demo.py
````python
"""Nạp dữ liệu mẫu vào server đang chạy để xem thử dashboard (chỉ dùng miền công khai, an toàn).
   python scripts/seed_demo.py --server http://127.0.0.1:8000"""
import argparse
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests

PW = "Mat-khau-demo-123"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    a = ap.parse_args()
    s, base = requests.Session(), a.server.rstrip("/")
    r = s.post(f"{base}/api/auth/register", json={"login": "demo@example.com", "name": "Mẹ của Bin", "password": PW})
    if r.status_code == 422 and "đã được đăng ký" in r.text:
        r = s.post(f"{base}/api/auth/login", json={"login": "demo@example.com", "password": PW})
    r.raise_for_status()
    h = {"X-CSRF-Token": r.json()["csrf"]}
    cid = s.post(f"{base}/api/parent/children", json={"name": "Bin", "age": 9}, headers=h).json()["id"]
    code = s.post(f"{base}/api/parent/children/{cid}/enroll-code?consent=true", headers=h).json()["code"]
    d = requests.post(f"{base}/api/v1/enrollment", json={"code": code, "fingerprint": "demo", "device_name": "PC-phòng-học", "agent_version": "1.0.0"}).json()
    ah = {"Authorization": f"Bearer {d['access_token']}"}
    requests.post(f"{base}/api/v1/heartbeat", headers=ah, json={"policy_version": 1, "day": (datetime.now(timezone.utc) + timedelta(hours=7)).strftime("%Y-%m-%d"), "used_today_sec": 2820,
                                                                "remaining_sec": 2580, "state": "ok", "ui_ok": True})
    now = int(time.time())
    ev = []
    for i, (app, sec) in enumerate([("chrome.exe", 5400), ("scratch 3.exe", 2400), ("minecraftlauncher.exe", 1500), ("winword.exe", 900), ("spotify.exe", 600)]):
        ev.append({"idem_key": str(uuid.uuid4()), "ts": now - i * 3600, "type": "app_stop", "subject": app, "duration_sec": sec})
    for i, (dom, sec) in enumerate([("khanacademy.org", 3000), ("wikipedia.org", 1200), ("youtube.com", 1800), ("hocmai.vn", 900), ("vnexpress.net", 300)]):
        ev.append({"idem_key": str(uuid.uuid4()), "ts": now - i * 1800, "type": "domain_query", "subject": dom, "duration_sec": sec})
    ev += [{"idem_key": str(uuid.uuid4()), "ts": now - 600, "type": "blocked_domain", "subject": "tiktok.com"} for _ in range(3)]
    requests.post(f"{base}/api/v1/events/sync", headers=ah, json={"events": ev})
    requests.post(f"{base}/api/v1/requests/add-time", headers=ah, json={"minutes": 15, "message": "Con đang làm bài Scratch, cần thêm chút nữa ạ"})
    s.put(f"{base}/api/parent/children/{cid}/policy", headers=h, json={"quota": {"weekday_min": 90, "weekend_min": 120}})
    s.post(f"{base}/api/parent/children/{cid}/viewer", headers=h, json={"username": "bin", "password": PW})
    print(f"Xong. Đăng nhập phụ huynh: demo@example.com / {PW}   |   Tài khoản của con: bin / {PW}")


if __name__ == "__main__":
    main()
````

## File: scripts/setup_child_pin_and_shortcut.ps1
````powershell
<# Đặt hoặc đổi mã PIN tắt nhanh của phụ huynh & tạo shortcut "Bật Open Guardian Kids" trên Desktop máy con.
   Chạy PowerShell bằng quyền Administrator trên máy con:
     .\scripts\setup_child_pin_and_shortcut.ps1 -Pin "123456"
#>
param(
    [Parameter(Mandatory=$true)]
    [string]$Pin
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"

$exe = "C:\Program Files\OpenGuardKids\ogk.exe"
if (-not (Test-Path $exe)) {
    Write-Host "Khong tim thay $exe. Hay cai dat may con truoc." -ForegroundColor Red
    exit 1
}

& $exe set-parent-pin $Pin

$ws = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
$lnk = Join-Path $desktop "Bật Open Guardian Kids.lnk"
$sc = $ws.CreateShortcut($lnk)
$sc.TargetPath = $exe
$sc.Arguments = "child-resume"
$sc.WorkingDirectory = "C:\Program Files\OpenGuardKids"
$sc.IconLocation = "$exe,0"
$sc.Description = "Bật lại Open Guardian Kids"
$sc.Save()

Write-Host "[OK] Da dat ma PIN phu huynh va tao shortcut 'Bật Open Guardian Kids' ngoai Desktop!" -ForegroundColor Green
````

## File: scripts/uninstall_ogk.py
````python
"""Gỡ bỏ và xóa sạch dữ liệu Open Guardian Kids trên máy Windows (khôi phục DNS, gỡ dịch vụ, xóa tự khởi động và dữ liệu cục bộ)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


def _run(args: list[str]) -> None:
    try:
        kw = {"creationflags": 0x08000000} if sys.platform == "win32" else {}
        subprocess.run(args, capture_output=True, timeout=30, **kw)
    except Exception:
        pass


def clean_uninstall(silent: bool = False) -> None:
    if sys.platform == "win32":
        import winreg
        for hive, name in (
            (winreg.HKEY_CURRENT_USER, "OpenGuardKids"),
            (winreg.HKEY_CURRENT_USER, "OpenGuardKidsTray"),
            (winreg.HKEY_LOCAL_MACHINE, "OpenGuardKids"),
            (winreg.HKEY_LOCAL_MACHINE, "OpenGuardKidsTray"),
        ):
            try:
                with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
            except OSError:
                pass
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenGuardKids")
        except OSError:
            pass

    for svc in ("OpenGuardKids", "OpenGuardKidsServer"):
        _run(["sc.exe", "stop", svc])
    try:
        root = Path(__file__).resolve().parent.parent
        sys.path.insert(0, str(root))
        from agent.bootstrap import build_engine
        from agent.config import AgentConfig
        build_engine(AgentConfig.load())._restore_system()
    except Exception:
        pass
    for svc in ("OpenGuardKids", "OpenGuardKidsServer"):
        _run(["sc.exe", "delete", svc])
    _run(["ipconfig", "/flushdns"])

    shortcut_candidates = [
        Path(os.environ.get("USERPROFILE", "")) / "Desktop" / "Open Guardian Kids.lnk",
        Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop" / "Open Guardian Kids.lnk",
        Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop" / "Bảng điều khiển OGK.url",
    ]
    for p in shortcut_candidates:
        try:
            if p.is_file():
                p.unlink()
        except OSError:
            pass

    pd = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    ad = Path(os.environ.get("APPDATA", ""))
    data_dirs = [
        pd / "OpenGuardKids",
        pd / "OpenGuardKidsServer",
        pd / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Open Guardian Kids",
        Path.cwd() / "agent-home",
    ]
    if str(ad):
        data_dirs.append(ad / "OpenGuardKids")
    for d in data_dirs:
        try:
            if d.exists():
                shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass
    try:
        db = Path.cwd() / "ogk.db"
        if db.is_file():
            db.unlink()
    except OSError:
        pass

    if sys.platform == "win32":
        _run(["taskkill", "/F", "/T", "/IM", "ogk.exe"])
        if not silent:
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(
                    0,
                    "Đã xóa toàn bộ dữ liệu, khôi phục mạng và gỡ cài đặt Open Guardian Kids thành công!",
                    "Open Guardian Kids",
                    0x40,
                )
            except Exception:
                pass


if __name__ == "__main__":
    clean_uninstall(silent="--silent" in sys.argv)
````

## File: server/routers/__init__.py
````python

````

## File: server/__init__.py
````python

````

## File: server/config.py
````python
"""Cấu hình server (biến môi trường; khóa không hardcode)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    db_url: str = field(default_factory=lambda: os.getenv("OGK_DB_URL", f"sqlite:///{ROOT / 'data' / 'ogk.db'}"))
    master_key: bytes = b""                       # 32 byte - khóa AES-GCM (OGK_MASTER_KEY, base64)
    cookie_secure: bool = True                    # False chỉ khi chạy HTTP để phát triển
    session_hours: int = 12
    access_ttl_min: int = 15
    enroll_ttl_min: int = 10
    retention_days: int = 90
    audit_retention_days: int = 365
    lockout_attempts: int = 5
    lockout_minutes: int = 15
    trust_proxy: bool = False
    categories_csv: Path = ROOT / "data" / "categories.csv"
    online_window_sec: int = 150
    data_dir: Path | None = None
    cert_fingerprint: str | None = None   # để dựng mã cài đặt thân thiện
    public_url: str | None = None         # địa chỉ LAN hiển thị cho phụ huynh, ví dụ https://192.168.1.10:8443
    # Giao diện React đặt ở tên miền khác (Netlify) được gọi API bằng Bearer token; cookie không bao giờ gửi khác nguồn.
    cors_origin_regex: str = field(default_factory=lambda: os.getenv(
        "OGK_CORS_ORIGINS", r"https://[a-z0-9-]+(--[a-z0-9-]+)?\.netlify\.app|http://localhost:5173"))
    web_dist: Path = field(default_factory=lambda: Path(os.getenv("OGK_WEB_DIST") or ROOT / "web" / "dist"))

    @property
    def jwt_secret(self) -> bytes:
        return hmac.new(self.master_key, b"ogk-jwt-v1", hashlib.sha256).digest()


def _load_master_key(default_path: Path | None = None) -> bytes:
    env = os.getenv("OGK_MASTER_KEY")
    if env:
        key = base64.urlsafe_b64decode(env + "=" * (-len(env) % 4))
        if len(key) != 32:
            raise ValueError("OGK_MASTER_KEY phải là 32 byte (base64).")
        return key
    path = Path(os.getenv("OGK_KEY_FILE") or default_path or ROOT / "data" / "master.key")
    if path.exists():
        return base64.urlsafe_b64decode(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    path.write_text(base64.urlsafe_b64encode(key).decode())
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def load_settings(**overrides) -> Settings:
    data_dir = overrides.get("data_dir")
    if data_dir and "db_url" not in overrides:
        overrides["db_url"] = f"sqlite:///{Path(data_dir) / 'ogk.db'}"
    s = Settings(**overrides)
    if not s.master_key:
        s.master_key = _load_master_key(Path(data_dir) / "master.key" if data_dir else None)
    return s
````

## File: server/deps.py
````python
"""Phụ thuộc dùng chung: DB, phiên đăng nhập, CSRF, kiểm tra quyền sở hữu (chống IDOR)."""
from __future__ import annotations

import hmac

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Child, Device, User, WebSession, now
from .security import decode_access_token, sha256hex

SESSION_COOKIE = "ogk_session"


class AuthRedirect(Exception):
    pass


def get_db(request: Request):
    db = request.app.state.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def client_ip(request: Request) -> str:
    if request.app.state.settings.trust_proxy:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def _credential(request: Request) -> tuple[str | None, bool]:
    """(token, qua_bearer). Bearer dành cho giao diện ở tên miền khác (Netlify): không tự gửi kèm như cookie nên không cần CSRF."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None, True
    return request.cookies.get(SESSION_COOKIE), False


def _session(request: Request, db: Session):
    tok, bearer = _credential(request)
    if not tok:
        return None
    sess = db.get(WebSession, sha256hex(tok))
    if not sess or sess.expires_at < now():
        return None
    user = db.get(User, sess.user_id)
    if not user or user.disabled:
        return None
    return user, sess, bearer


def web_session(request: Request, db: Session = Depends(get_db)):
    s = _session(request, db)
    if not s:
        raise AuthRedirect()
    request.state.session = s[1]
    return s[0]


def csrf_check(request: Request, db: Session = Depends(get_db)):
    """Phiên cookie: mọi thao tác ghi phải mang X-CSRF-Token khớp với phiên. Phiên Bearer: không áp dụng (không có thông tin tự gửi kèm)."""
    s = _session(request, db)
    if not s:
        raise AuthRedirect()
    if s[2]:
        return
    sent = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(sent, s[1].csrf):
        raise HTTPException(403, "CSRF token không hợp lệ.")


def require_role(*roles):
    def dep(user: User = Depends(web_session)):
        if user.role not in roles:
            raise HTTPException(403, "Bạn không có quyền thực hiện thao tác này.")
        return user
    return dep


def owned_child(db: Session, user: User, child_id: int) -> Child:
    """Kiểm tra quyền sở hữu ở tầng truy vấn (không chỉ ẩn nút trên giao diện)."""
    q = select(Child).where(Child.id == child_id)
    if user.role == "parent":
        q = q.where(Child.parent_id == user.id)
    elif user.role == "child_view":
        q = q.where(Child.id == (user.child_id or -1))
    else:
        raise HTTPException(404, "Không tìm thấy.")
    child = db.scalar(q)
    if not child:
        raise HTTPException(404, "Không tìm thấy.")
    return child


def owned_device(db: Session, user: User, device_id: str) -> Device:
    dev = db.scalar(select(Device).join(Child, Child.id == Device.child_id).where(Device.id == device_id, Child.parent_id == user.id))
    if not dev:
        raise HTTPException(404, "Không tìm thấy.")
    return dev


def current_device(request: Request, db: Session = Depends(get_db)) -> Device:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Thiếu token.")
    device_id = decode_access_token(auth[7:], request.app.state.settings.jwt_secret)
    dev = db.get(Device, device_id) if device_id else None
    if not dev or dev.status != "active":  # danh sách thu hồi: thiết bị bị gỡ -> 401 ngay
        raise HTTPException(401, "Token không hợp lệ hoặc thiết bị đã bị gỡ.")
    return dev
````

## File: server/runner.py
````python
"""Chạy server 'tự lo mọi thứ': tạo thư mục dữ liệu, chứng chỉ TLS, khóa mã hóa, và phát hiện trong LAN."""
from __future__ import annotations

import sys
import threading
from pathlib import Path

import uvicorn

from .config import load_settings
from .discovery import DiscoveryResponder
from .main import create_app
from .tls import ensure_cert, local_ips


def ensure_std_streams(data_dir: Path):
    """Windows Service / bản đóng gói --windowed không có console (sys.stdout = None) làm uvicorn lỗi khi cấu hình log."""
    if sys.stdout is None or sys.stderr is None:
        log = open(Path(data_dir) / "server.log", "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stdout or log
        sys.stderr = sys.stderr or log


def run(data_dir: Path, host="0.0.0.0", port=8443, https=True, stop_event: threading.Event | None = None, discovery_port=None):
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    ensure_std_streams(data_dir)
    fp, ssl_kw = None, {}
    if https:
        cert, key, fp = ensure_cert(data_dir / "certs")
        ssl_kw = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}
    ip = (local_ips() or ["127.0.0.1"])[0]
    scheme = "https" if https else "http"
    settings = load_settings(data_dir=data_dir, cookie_secure=https, cert_fingerprint=fp, public_url=f"{scheme}://{ip}:{port}")
    app = create_app(settings)
    kw = {} if discovery_port is None else {"port": discovery_port}
    try:
        disc = DiscoveryResponder(port, scheme, **kw)
        disc.start()
    except OSError:
        disc = None  # cổng phát hiện bận: vẫn chạy bình thường, máy con nhập địa chỉ thủ công
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning", **ssl_kw))
    if stop_event is not None:
        threading.Thread(target=lambda: (stop_event.wait(), setattr(server, "should_exit", True)), daemon=True).start()
    try:
        server.run()
    finally:
        if disc:
            disc.stop()
````

## File: server/service.py
````python
"""Windows Service cho máy chủ (máy của bố mẹ). Dữ liệu tại %ProgramData%\\OpenGuardKidsServer."""
import os
import sys
import threading
from pathlib import Path

if sys.platform != "win32":
    raise ImportError("server.service chỉ chạy trên Windows")

import servicemanager  # noqa: E402
import win32event  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

SERVER_DATA = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "OpenGuardKidsServer"
PORT = 8443


class OGKServerService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OpenGuardKidsServer"
    _svc_display_name_ = "Open Guardian Kids - Bảng điều khiển phụ huynh"
    _svc_description_ = "Máy chủ bảng điều khiển của Open Guardian Kids trong mạng gia đình."

    def __init__(self, args):
        super().__init__(args)
        self.stop_evt = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.stop_evt.set()

    def SvcDoRun(self):
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        try:
            from server.runner import run
            run(SERVER_DATA, port=PORT, stop_event=self.stop_evt)
        except BaseException:
            import traceback
            msg = traceback.format_exc()
            servicemanager.LogErrorMsg(msg)
            try:
                SERVER_DATA.mkdir(parents=True, exist_ok=True)
                with open(SERVER_DATA / "server.log", "a", encoding="utf-8") as f:
                    f.write(msg)
            except OSError:
                pass
            raise


def run_dispatcher():
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(OGKServerService)
    servicemanager.StartServiceCtrlDispatcher()
````

## File: tests/test_friendly_ux.py
````python
from server.models import Event, now
from tests.conftest import bearer


def test_friendly_labels_in_report_and_recent_events(app, parent, device_client):
    cid = parent.add_child("Bé An", age=8)
    d = parent.enroll(cid, device_client)
    ev = [
        {"idem_key": "ux-event-0001", "ts": now(), "type": "app_stop", "subject": "winword.exe", "duration_sec": 1200},
        {"idem_key": "ux-event-0002", "ts": now(), "type": "domain_query", "subject": "khanacademy.org", "duration_sec": 1800},
        {"idem_key": "ux-event-0003", "ts": now(), "type": "quota_warning", "subject": "clock_tamper:-3600s"},
    ]
    assert device_client.post("/api/v1/events/sync", json={"events": ev}, headers=bearer(d["access_token"])).status_code == 200
    ov = parent.c.get(f"/api/parent/children/{cid}/overview").json()
    assert ov["report"]["apps"][0]["subject"] == "Microsoft Word"
    assert "Khan Academy" in ov["report"]["domains"][0]["subject"]
    assert any("đồng hồ máy bị chỉnh lệch" in item["text"].lower() for item in ov["recent"])
````

## File: tests/test_upgrades.py
````python
from dnslib import A, DNSRecord, QTYPE, RR

from agent.classifier import DomainFilter
from agent.config import AgentConfig
from agent.dns_proxy import DnsProxy, is_noise_domain, safesearch_target
from agent.engine import Engine
from agent.policy_engine import Policy
from agent.process_guard import ProcessGuard, ProcInfo
from agent.store import AgentStore
from common.schema import friendly_app_name
from server import services
from server.models import Event, now
from server.security import PW_MIN, password_problem
from tests.conftest import bearer
from tests.helpers import FakeClock, FakePlatform, make_doc


def test_password_policy_min_10_chars_f5():
    assert PW_MIN == 10
    assert password_problem("Abc123456") is not None
    assert password_problem("1234567890") is not None
    assert password_problem("MatKhauAnToan2026") is None


def test_friendly_app_names_and_noise_domains():
    assert friendly_app_name("robloxplayerbeta.exe") == "Roblox"
    assert friendly_app_name("chrome.exe") == "Google Chrome"
    assert friendly_app_name("custom_game_client.exe") == "Custom Game Client"
    assert is_noise_domain("ocsp.pki.goog")
    assert is_noise_domain("www.msftconnecttest.com")
    assert not is_noise_domain("khanacademy.org")


def test_dns_blocks_https_svcb_and_uses_cache():
    pol = Policy(make_doc())
    calls = []

    class DummyProxy(DnsProxy):
        def forward(self, data: bytes) -> bytes:
            calls.append(data)
            req = DNSRecord.parse(data)
            r = req.reply()
            r.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
            return r.pack()

    px = DummyProxy(DomainFilter(lambda: pol), ["127.0.0.1:53"], get_policy=lambda: pol)
    q_https = DNSRecord.question("www.tiktok.com", "HTTPS").pack()
    ans_https = DNSRecord.parse(px.handle(q_https))
    assert ans_https.header.rcode == 0 and len(ans_https.rr) == 0
    assert len(calls) == 0

    q1 = DNSRecord.question("khanacademy.org", "A").pack()
    q2 = DNSRecord.question("khanacademy.org", "A").pack()
    px.handle(q1)
    px.handle(q2)
    assert len(calls) == 1

    px.flush_cache()
    px.handle(q2)
    assert len(calls) == 2
    assert safesearch_target("search.brave.com") == "safesearch.brave.com"


def test_process_guard_sets_friendly_display_name():
    pol = Policy(make_doc(apps={"blocked": [{"name": "robloxplayerbeta.exe", "group": "game"}]}))
    g = ProcessGuard(
        lambda: pol,
        source=lambda: iter([ProcInfo(4321, "robloxplayerbeta.exe", None, 1.0)]),
        killer=lambda pid: True,
    )
    vs = g.scan()
    assert len(vs) == 1
    assert vs[0].display_name == "Roblox"


def test_browser_context_tracks_domain_duration_and_friendly_today_view(tmp_path):
    clk = FakeClock()
    plat = FakePlatform()
    plat.fg = "chrome.exe"
    cfg = AgentConfig(home=tmp_path, require_tray=False, enable_dns=False)
    eng = Engine(cfg, store=AgentStore(tmp_path / "a.db"), platform=plat, mono=clk.mono)
    eng.policy = Policy(make_doc())

    eng.tick()
    eng._on_dns_query("www.khanacademy.org")
    for _ in range(30):
        clk.advance(1.0)
        eng.tick()

    today = eng.today_view()
    assert dict(today["apps"]).get("Google Chrome", 0) >= 30
    assert dict(today["domains"]).get("khanacademy.org", 0) >= 30


def test_server_reports_use_friendly_app_names_without_exe(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    ev = [
        {"idem_key": "friendly-1", "ts": now(), "type": "app_stop", "subject": "robloxplayerbeta.exe", "duration_sec": 600},
        {"idem_key": "friendly-2", "ts": now(), "type": "blocked_app", "subject": "discord.exe"},
    ]
    assert device_client.post("/api/v1/events/sync", json={"events": ev}, headers=bearer(d["access_token"])).status_code == 200
    rep = parent.c.get(f"/api/parent/children/{cid}/report").json()
    assert rep["apps"][0]["subject"] == "Roblox"
    assert rep["blocked"]["top"][0]["subject"] == "Discord"
````

## File: web/src/pages/Kid.jsx
````javascript
import { useCallback, useState } from "react";
import { api } from "../api.js";
import { AuditTable, dt, dur, LiveBadge, Loading, Meters, UsageChart, usePoll, useRealtime } from "../ui.jsx";

const ST = { pending: "đang chờ bố mẹ", approved: "bố mẹ đồng ý 🎉", denied: "bố mẹ chưa đồng ý" };

export default function Kid() {
  const [o, setO] = useState(null);
  const load = useCallback(() => api("GET", "/api/kid/overview").then(setO).catch(() => {}), []);
  const live = useRealtime(() => load());
  usePoll(load, live ? 15000 : 8000, [load, live]);
  if (!o) return <Loading />;
  const today = o.report.usage[o.report.usage.length - 1].seconds;
  const edu = o.report.garden?.education_sec || 0;
  const play = o.report.garden?.play_sec || 0;
  const mood = today >= 3 * 3600 ? "tired" : edu > play && edu > 300 ? "lush" : "ok";
  const icon = mood === "tired" ? "😴" : mood === "lush" ? "🌳" : today >= 1800 ? "🌿" : "🌱";
  const msg = mood === "tired"
    ? "Bé dùng máy hơi lâu rồi. Đứng dậy vươn vai nghỉ mắt một chút nhé!"
    : mood === "lush"
      ? "Cây của bé xanh mướt vì hôm nay bé học tập chăm quá!"
      : today >= 1800 ? "Cây của bé đang lớn lên rất tốt nè." : "Hôm nay mới bắt đầu, cùng chăm cây xanh nhé!";
  return (
    <>
      <header className="page-head">
        <div className="head-row">
          <div>
            <h1>Chào {o.child.name}! Hôm nay bé dùng máy thế nào?</h1>
            <p className="lede">Đây là đúng bộ báo cáo mà bố mẹ xem — không có gì bị giấu đâu nhé.</p>
          </div>
          <LiveBadge live={live} />
        </div>
      </header>
      <section className={"panel garden " + mood}>
        <div className="garden-icon" aria-hidden="true">{icon}</div>
        <div className="garden-body">
          <p className="big-num">{dur(today)}</p>
          <p>{msg}</p>
          <div className="garden-stats">
            <span>📚 Học tập: <b>{Math.round(edu / 60)} phút</b></span>
            <span>🎮 Giải trí: <b>{Math.round(play / 60)} phút</b></span>
          </div>
        </div>
      </section>
      <section className="panel"><h2>7 ngày vừa qua</h2><UsageChart points={o.report.usage} /></section>
      <section className="grid2">
        <div className="panel"><h2>Ứng dụng bé hay dùng</h2><Meters items={o.report.apps} /></div>
        <div className="panel"><h2>Trang web bé hay vào</h2><Meters items={o.report.domains} /></div>
      </section>
      <section className="panel"><h2>Yêu cầu bé đã gửi cho bố mẹ</h2>
        {o.requests.length ? o.requests.map(r => (
          <div className="req" key={r.id}>
            <div><b>{r.kind === "add-time" ? `⏰ Xin thêm ${r.minutes} phút` : `🔓 Báo chặn nhầm: ${r.subject}`}</b>
              <span className="muted"> · {dt(r.created_at)}</span></div>
            <span className={"chip " + r.status}>{ST[r.status] || r.status}</span>
          </div>
        )) : <p className="muted">Bé chưa gửi yêu cầu nào.</p>}
      </section>
      <section className="panel"><h2>Ai đã đổi quy định, lúc nào?</h2><AuditTable rows={o.audit} /></section>
    </>
  );
}
````

## File: web/src/api.js
````javascript
// Gọi API máy chủ OGK. Hai chế độ:
// - Cùng máy chủ (FastAPI phục vụ giao diện): cookie HttpOnly + X-CSRF-Token.
// - Netlify (VITE_REMOTE=1): địa chỉ máy chủ do bố mẹ nhập, phiên bằng Bearer token, không gửi cookie khác nguồn.
export const isRemote = import.meta.env.VITE_REMOTE === "1";
const LS = window.localStorage;
let csrf = "";

export const serverUrl = () => (isRemote ? LS.getItem("ogk_server") || "" : "");
export const setServerUrl = u => LS.setItem("ogk_server", u.trim().replace(/\/+$/, ""));
export const setCsrf = c => { csrf = c || ""; };
export const getToken = () => (isRemote ? LS.getItem("ogk_token") : null);
export const setToken = t => (t ? LS.setItem("ogk_token", t) : LS.removeItem("ogk_token"));

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export function normalizeServer(input) {
  let u = input.trim();
  if (!u) return "";
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  const url = new URL(u);
  const explicitPort = /^https?:\/\/(\[[^\]]+\]|[^/:]+):\d+/i.test(u);
  if (!explicitPort && url.protocol === "https:") url.port = "8443";
  return url.origin;
}

export function wsEventsUrl() {
  const base = serverUrl() || window.location.origin;
  const wsBase = base.replace(/^http:/i, "ws:").replace(/^https:/i, "wss:");
  const t = getToken();
  return `${wsBase}/ws/events${t ? `?token=${encodeURIComponent(t)}` : ""}`;
}

export async function api(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const t = getToken();
  if (t) headers.Authorization = `Bearer ${t}`;
  else if (!isRemote && csrf && method !== "GET") headers["X-CSRF-Token"] = csrf;
  let r;
  try {
    r = await fetch(serverUrl() + path, { method, headers, credentials: isRemote ? "omit" : "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, isRemote
      ? "Không kết nối được máy của bố mẹ. Kiểm tra máy đang bật, cùng mạng Wi-Fi và bạn đã chấp nhận chứng chỉ."
      : "Mất kết nối tới máy chủ.");
  }
  let data = null;
  try { data = await r.json(); } catch { /* không phải JSON */ }
  if (!r.ok) {
    const d = data && data.detail;
    const msg = Array.isArray(d) ? d.map(x => x.msg).join("; ") : d || "Có lỗi xảy ra.";
    if (r.status === 401 && path !== "/api/auth/login") window.dispatchEvent(new Event("ogk:401"));
    throw new ApiError(r.status, msg);
  }
  return data;
}
````

## File: web/src/ui.jsx
````javascript
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { wsEventsUrl } from "./api.js";

const ToastCtx = createContext(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }) {
  const [t, setT] = useState({ msg: "", err: false, show: false });
  const h = useRef();
  const show = useCallback((msg, err = false) => {
    setT({ msg, err, show: true });
    clearTimeout(h.current);
    h.current = setTimeout(() => setT(x => ({ ...x, show: false })), 4200);
  }, []);
  return (
    <ToastCtx.Provider value={show}>
      {children}
      <div id="toast" role="status" aria-live="polite" className={(t.show ? "show" : "") + (t.err ? " err" : "")}>{t.msg}</div>
    </ToastCtx.Provider>
  );
}

export const mins = s => Math.max(0, Math.round(s / 60));
export function dur(s) {
  const m = mins(s), h = Math.floor(m / 60);
  return h ? `${h} giờ ${String(m % 60).padStart(2, "0")} phút` : `${m} phút`;
}
export const dt = ts => (ts ? new Date(ts * 1000).toLocaleString("vi-VN", { dateStyle: "short", timeStyle: "short" }) : "—");

export function usePoll(fn, ms, deps = []) {
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    let alive = true;
    const run = () => { if (alive && document.visibilityState !== "hidden") fnRef.current(); };
    fnRef.current();
    const id = setInterval(run, ms);
    const onFocus = () => { if (alive) fnRef.current(); };
    const onVis = () => { if (alive && document.visibilityState === "visible") fnRef.current(); };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      alive = false;
      clearInterval(id);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVis);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ms, ...deps]);
}

export function useRealtime(onEvent, enabled = true) {
  const [live, setLive] = useState(false);
  const cbRef = useRef(onEvent);
  cbRef.current = onEvent;

  useEffect(() => {
    if (!enabled) return undefined;
    let alive = true;
    let ws = null;
    let retryTimer = null;
    let pingTimer = null;
    let delay = 1500;

    const connect = () => {
      if (!alive) return;
      try {
        ws = new WebSocket(wsEventsUrl());
      } catch {
        setLive(false);
        retryTimer = setTimeout(connect, delay);
        delay = Math.min(delay * 1.5, 10000);
        return;
      }
      ws.onopen = () => {
        if (!alive) return;
        setLive(true);
        delay = 1500;
        clearInterval(pingTimer);
        pingTimer = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            try { ws.send(JSON.stringify({ ping: Date.now() })); } catch { /* ignore */ }
          }
        }, 25000);
      };
      ws.onmessage = e => {
        if (!alive) return;
        try {
          const ev = JSON.parse(e.data);
          if (ev && ev.type && ev.type !== "pong" && ev.type !== "connected") {
            cbRef.current && cbRef.current(ev);
          }
        } catch { /* ignore */ }
      };
      ws.onclose = () => {
        if (!alive) return;
        setLive(false);
        clearInterval(pingTimer);
        retryTimer = setTimeout(connect, delay);
        delay = Math.min(delay * 1.5, 10000);
      };
      ws.onerror = () => {
        try { ws && ws.close(); } catch { /* ignore */ }
      };
    };

    connect();
    const onOnline = () => {
      if (alive && (!ws || ws.readyState !== WebSocket.OPEN)) {
        clearTimeout(retryTimer);
        connect();
      }
      cbRef.current && cbRef.current({ type: "reconnect" });
    };
    window.addEventListener("online", onOnline);
    return () => {
      alive = false;
      clearTimeout(retryTimer);
      clearInterval(pingTimer);
      window.removeEventListener("online", onOnline);
      try { ws && ws.close(); } catch { /* ignore */ }
    };
  }, [enabled]);

  return live;
}

export function LiveBadge({ live }) {
  return (
    <span className={"live-pill " + (live ? "on" : "off")} title={live ? "Đang đồng bộ trực tiếp, không cần bấm F5" : "Đang kết nối lại đồng bộ trực tiếp…"}>
      <i aria-hidden="true" />{live ? "Đồng bộ trực tiếp" : "Đang nối lại…"}
    </span>
  );
}

export function Loading({ text = "Đang tải…" }) {
  return <div className="center"><div className="spinner" aria-hidden="true" /><p className="muted">{text}</p></div>;
}

export function UsageChart({ points }) {
  const w = 560, H = 180, pb = 30, pt = 24, mx = Math.max(1800, ...points.map(p => p.seconds)), slot = w / points.length;
  return (
    <svg className="chart" viewBox={`0 0 ${w} ${H}`} role="img" aria-label="Thời lượng sử dụng máy theo ngày">
      <line className="grid-line" x1="8" y1={H - pb} x2={w - 8} y2={H - pb} />
      <line className="grid-line" x1="8" y1={pt + (H - pb - pt) / 2} x2={w - 8} y2={pt + (H - pb - pt) / 2} strokeDasharray="3 4" />
      {points.map((p, i) => {
        const h = ((H - pb - pt) * p.seconds) / mx, x = i * slot + slot * 0.22, y = H - pb - h;
        return (
          <g key={p.day}>
            <rect className={i === points.length - 1 ? "bar-today" : "bar"} x={x} y={y} width={slot * 0.56} height={Math.max(h, 3)} rx="6" />
            <text className="bar-val" x={x + slot * 0.28} y={y - 7} textAnchor="middle">{p.seconds ? `${mins(p.seconds)}′` : ""}</text>
            <text className="bar-lbl" x={x + slot * 0.28} y={H - 9} textAnchor="middle">{p.label}</text>
          </g>
        );
      })}
    </svg>
  );
}

export function Meters({ items }) {
  if (!items.length) return <p className="muted">Chưa có dữ liệu.</p>;
  const mx = Math.max(...items.map(a => a.seconds), 1);
  return items.map(a => (
    <div className="meter" key={a.subject}>
      <span title={a.subject}>{a.subject}</span>
      <div className="meter-track"><i style={{ width: `${Math.max(4, Math.round((100 * a.seconds) / mx))}%` }} /></div>
      <b>{dur(a.seconds)}</b>
    </div>
  ));
}

export function AuditTable({ rows, withIp }) {
  return (
    <div className="scroll"><table>
      <thead><tr><th>Lúc</th><th>Ai</th>{withIp && <th>IP</th>}<th>Việc</th><th>Trước</th><th>Sau</th></tr></thead>
      <tbody>
        {rows.length ? rows.map(a => (
          <tr key={a.id}><td>{dt(a.ts)}</td><td>{a.actor}</td>{withIp && <td>{a.ip}</td>}
            <td>{a.action}{a.field && ` · ${a.field}`}</td><td className="clip" title={a.old}>{a.old}</td><td className="clip" title={a.new}>{a.new}</td></tr>
        )) : <tr><td colSpan={withIp ? 6 : 5} className="muted">Chưa có thay đổi nào.</td></tr>}
      </tbody>
    </table></div>
  );
}
````

## File: .npmrc
````
# Cấu hình npm dùng chung cho dự án (cố ý để trống).
# Không đặt `prefix=` hay đường dẫn riêng của máy/Linux ở đây: npm trên Windows runner
# từ chối "prefix" trong cấu hình dự án và làm hỏng actions/setup-node.
````

## File: requirements-server.txt
````
fastapi>=0.110
starlette>=0.49   # CORSMiddleware(allow_private_network=...)
uvicorn[standard]>=0.29
sqlalchemy>=2.0
python-multipart>=0.0.9
argon2-cffi>=23.1
PyJWT>=2.8
cryptography>=42
````

## File: agent/sync_client.py
````python
"""Kết nối tới OGK-Server: HTTPS (TLS 1.2+) có ghim chứng chỉ, tự làm mới token, WebSocket lệnh khẩn."""
from __future__ import annotations

import hashlib
import json
import ssl
import threading
import time
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter


class Offline(Exception):
    """Không liên lạc được máy chủ (mất mạng, hết giờ chờ, hoặc chứng chỉ không khớp)."""


class PinMismatch(Offline):
    """Chứng chỉ của máy chủ không khớp mã ghim -> từ chối kết nối (chống Man-In-The-Middle)."""


class AuthLost(Exception):
    """Refresh token bị từ chối: thiết bị đã bị gỡ khỏi quản lý."""


class _PinAdapter(HTTPAdapter):
    def __init__(self, fingerprint: str, **kw):
        self._fp = fingerprint
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["assert_fingerprint"] = self._fp
        super().init_poolmanager(*a, **kw)


def _norm_fp(fp: str) -> str:
    return fp.replace(":", "").strip().lower()


class ServerClient:
    def __init__(self, base_url, pin_sha256, device_id, refresh_token, on_refresh_token=lambda t: None, timeout=8.0, allow_insecure=False):
        u = urlparse(base_url)
        self.base, self.device_id, self.timeout = base_url.rstrip("/"), device_id, timeout
        self.pin = _norm_fp(pin_sha256 or "")
        self.scheme = u.scheme
        if u.scheme == "https":
            if not self.pin:
                raise ValueError("Thiếu mã ghim chứng chỉ (pin_sha256). Từ chối kết nối HTTPS không ghim.")
        elif not (allow_insecure and u.hostname in ("localhost", "127.0.0.1", "::1")):
            raise ValueError("Chỉ cho phép http:// khi phát triển trên localhost.")
        self.refresh_token, self._on_refresh = refresh_token, on_refresh_token
        self.access_token, self._exp = None, 0.0
        self._lock = threading.Lock()
        self.http = requests.Session()
        self.http.trust_env = False
        if u.scheme == "https":
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            self.http.verify = False
            self.http.mount("https://", _PinAdapter(self.pin))

    def _refresh(self):
        r = self._send("POST", "/api/v1/token/refresh", json={"device_id": self.device_id, "refresh_token": self.refresh_token}, auth=False)
        if r.status_code == 401:
            raise AuthLost()
        r.raise_for_status()
        d = r.json()
        self.access_token, self._exp = d["access_token"], time.monotonic() + d["expires_in"] - 30
        self.refresh_token = d["refresh_token"]
        self._on_refresh(self.refresh_token)

    def token(self) -> str:
        with self._lock:
            if not self.access_token or time.monotonic() >= self._exp:
                self._refresh()
            return self.access_token

    def _send(self, method, path, auth=True, **kw):
        headers = kw.pop("headers", {})
        if auth:
            headers["Authorization"] = f"Bearer {self.token()}"
        if self.scheme == "https":
            kw["verify"] = False
        try:
            return self.http.request(method, self.base + path, headers=headers, timeout=self.timeout, **kw)
        except requests.exceptions.SSLError as e:
            raise PinMismatch(str(e))
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            raise Offline(str(e))

    def call(self, method, path, **kw):
        r = self._send(method, path, **kw)
        if r.status_code == 401:
            with self._lock:
                self.access_token = None
            r = self._send(method, path, **kw)
            if r.status_code == 401:
                raise AuthLost()
        return r

    def heartbeat(self, payload):
        r = self.call("POST", "/api/v1/heartbeat", json=payload); r.raise_for_status(); return r.json()

    def get_policy(self):
        r = self.call("GET", "/api/v1/policy"); r.raise_for_status(); return r.json()

    def post_events(self, events):
        r = self.call("POST", "/api/v1/events/sync", json={"events": events}); r.raise_for_status(); return r.json()

    def post_request(self, kind, body):
        r = self.call("POST", f"/api/v1/requests/{kind}", json=body)
        if r.status_code >= 400:
            try:
                msg = r.json().get("detail")
            except ValueError:
                msg = None
            raise RuntimeError(msg if isinstance(msg, str) else "Không gửi được yêu cầu.")
        return r.json()

    def list_requests(self):
        r = self.call("GET", "/api/v1/requests"); r.raise_for_status(); return r.json()

    def list_tasks(self):
        r = self.call("GET", "/api/v1/tasks"); r.raise_for_status(); return r.json()

    def submit_task(self, tid: int, note: str = ""):
        r = self.call("POST", f"/api/v1/tasks/{tid}/submit", json={"note": note})
        if r.status_code >= 400:
            try:
                msg = r.json().get("detail")
            except ValueError:
                msg = None
            raise RuntimeError(msg if isinstance(msg, str) else "Không gửi được báo cáo nhiệm vụ.")
        return r.json()

    def audit(self):
        r = self.call("GET", "/api/v1/audit"); r.raise_for_status(); return r.json()

    def ack(self, cid):
        self.call("POST", f"/api/v1/commands/{cid}/ack")

    def enroll(self, code, fingerprint, device_name, version):
        r = self._send("POST", "/api/v1/enrollment", auth=False, json={"code": code, "fingerprint": fingerprint, "device_name": device_name, "agent_version": version})
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail")
            except ValueError:
                detail = r.text
            raise RuntimeError(detail if isinstance(detail, str) else str(detail))
        return r.json()


class CommandChannel(threading.Thread):
    """WebSocket thường trực /ws/agent/{device_id}: nhận lệnh khẩn, gửi ack. Tự kết nối lại với backoff."""

    DEAD_AFTER = 55.0

    def __init__(self, client: ServerClient, on_command, on_state=lambda up: None):
        super().__init__(name="ogk-ws", daemon=True)
        self.client, self.on_command, self.on_state = client, on_command, on_state
        self._halt = threading.Event()
        self.connected = False

    def stop(self):
        self._halt.set()

    def run(self):
        import websocket
        backoff = 1.0
        while not self._halt.is_set():
            ws = None
            try:
                url = self.client.base.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + f"/ws/agent/{self.client.device_id}"
                opts = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False} if url.startswith("wss") else {}
                ws = websocket.create_connection(url, header=[f"Authorization: Bearer {self.client.token()}"], sslopt=opts, timeout=10)
                if url.startswith("wss"):
                    der = ws.sock.getpeercert(binary_form=True)
                    if hashlib.sha256(der).hexdigest() != self.client.pin:
                        raise PinMismatch("pin")
                ws.settimeout(20)
                self.connected, backoff = True, 1.0
                last_rx = time.monotonic()
                self.on_state(True)
                while not self._halt.is_set():
                    try:
                        raw = ws.recv()
                    except websocket.WebSocketTimeoutException:
                        if time.monotonic() - last_rx > self.DEAD_AFTER:
                            raise ConnectionError("ws dead")
                        ws.send(json.dumps({"ping": 1}))
                        continue
                    if not raw:
                        raise ConnectionError("ws closed")
                    last_rx = time.monotonic()
                    msg = json.loads(raw)
                    if "action" in msg:
                        ok = False
                        try:
                            ok = bool(self.on_command(msg))
                        except Exception:
                            ok = False
                        if ok and msg.get("id") is not None:
                            ws.send(json.dumps({"ack": msg["id"]}))
            except Exception:
                pass
            finally:
                if self.connected:
                    self.on_state(False)
                self.connected = False
                try:
                    ws and ws.close()
                except Exception:
                    pass
            if self._halt.wait(backoff):
                break
            backoff = min(backoff * 2, 30.0)
````

## File: scripts/build_windows.ps1
````powershell
<# Build ra MỘT tệp: dist\OGK-Setup.exe (bấm đôi là cài). Chạy trên Windows 10/11 có Python 3.11+:
       .\scripts\build_windows.ps1
   Hoặc để GitHub tự build: tab Actions -> "Build Windows installer" -> Run workflow (không cần cài gì). #>
param([string]$Python = "python")
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
& $Python -m pip install --upgrade pip
& $Python -m pip install -r requirements-server.txt -r requirements-agent.txt pyinstaller
Remove-Item -Recurse -Force dist, build -ErrorAction SilentlyContinue

# 0) Giao diện web React (cần Node.js 20+): web\dist được nhúng vào máy chủ
Push-Location web
if (Test-Path package-lock.json) {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci thất bại." }
} else {
    npm install
    if ($LASTEXITCODE -ne 0) { throw "npm install thất bại." }
}
npm run build
if ($LASTEXITCODE -ne 0) { throw "Build giao diện web thất bại." }
Pop-Location

# 1) Chương trình chính (dịch vụ + khay + máy chủ + công cụ): một thư mục
& $Python -m PyInstaller --noconfirm --clean --onedir --windowed --name ogk --paths . `
  --add-data "data\categories.csv;data" --add-data "web\dist;web\dist" `
  --hidden-import win32timezone --hidden-import servicemanager --hidden-import pystray._win32 `
  --collect-submodules uvicorn --collect-submodules websockets --collect-submodules sqlalchemy.dialects `
  scripts\launch_ogk.py
if ($LASTEXITCODE -ne 0) { throw "Build chương trình chính thất bại." }

# 2) Bộ cài một tệp, nhúng chương trình chính, tự xin quyền quản trị (UAC)
& $Python -m PyInstaller --noconfirm --onefile --windowed --uac-admin --name OGK-Setup --paths . `
  --add-data "dist\ogk;payload" --hidden-import tkinter `
  scripts\launch_ogk.py
if ($LASTEXITCODE -ne 0) { throw "Build bộ cài thất bại." }
Write-Host "`nXong: $(Resolve-Path dist\OGK-Setup.exe)"
````

## File: server/main.py
````python
"""Điểm vào FastAPI: create_app(), nhiệm vụ nền xóa dữ liệu quá hạn 90 ngày."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import services
from .categories import CategoryDB
from .config import Settings, load_settings
from .db import make_engine, make_session_factory
from .deps import AuthRedirect
from .models import Base
from .routers import agent_api, parent_api, web
from .security import RateLimiter, Vault
from .ws import ConnectionManager, ParentHub

HERE = Path(__file__).resolve().parent
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
       "connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
NO_UI = ("<!doctype html><meta charset='utf-8'><title>Open Guardian Kids</title>"
         "<p>Giao diện web chưa được build. Chạy <code>cd web &amp;&amp; npm ci &amp;&amp; npm run build</code> rồi khởi động lại máy chủ.</p>")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    Vault.set_key(settings.master_key)
    engine = make_engine(settings.db_url)
    Base.metadata.create_all(engine)
    SessionLocal = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async def retention_loop():
            while True:
                try:
                    with SessionLocal() as db:
                        await asyncio.to_thread(services.purge_old, db, settings)
                except Exception:  # không để tác vụ nền làm sập server
                    pass
                await asyncio.sleep(6 * 3600)
        task = asyncio.create_task(retention_loop())
        yield
        task.cancel()

    app = FastAPI(title="Open Guardian Kids - Server", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings, app.state.SessionLocal, app.state.engine = settings, SessionLocal, engine
    app.state.categories = CategoryDB(settings.categories_csv)
    app.state.manager = ConnectionManager()
    app.state.parent_hub = ParentHub()
    app.state.rl_login = RateLimiter(20, 60)
    app.state.rl_enroll = RateLimiter(10, 60)

    @app.exception_handler(AuthRedirect)
    async def _auth(request: Request, exc: AuthRedirect):
        return JSONResponse({"detail": "Cần đăng nhập."}, status_code=401)

    app.add_middleware(CORSMiddleware, allow_origin_regex=settings.cors_origin_regex, allow_credentials=False,
                       allow_private_network=True,   # Chrome: trang Netlify (Internet) gọi máy chủ trong mạng nhà
                       allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Authorization", "Content-Type"], max_age=600)

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        resp = await call_next(request)
        cache = "public, max-age=31536000, immutable" if request.url.path.startswith("/assets/") else "no-store"
        resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Content-Security-Policy": CSP,
                             "Referrer-Policy": "same-origin", "Cache-Control": cache})
        return resp

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    app.include_router(agent_api.router)
    app.include_router(parent_api.router)
    app.include_router(web.router)
    dist = Path(settings.web_dist)
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(dist / "assets")), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        """Giao diện React (một trang): mọi đường dẫn không phải API trả về index.html để React Router xử lý."""
        if path.startswith(("api/", "assets/")):
            raise HTTPException(404, "Không tìm thấy.")
        f = dist / path
        if path and f.is_file() and f.resolve().is_relative_to(dist.resolve()):
            return FileResponse(f)
        index = dist / "index.html"
        return FileResponse(index) if index.exists() else HTMLResponse(NO_UI)
    return app
````

## File: server/models.py
````python
"""Mô hình dữ liệu: 1 phụ huynh : n trẻ : m thiết bị. Mọi mốc thời gian là epoch (giây, UTC)."""
from __future__ import annotations

import time
from typing import Optional

from sqlalchemy import BigInteger, ForeignKey, Index, Integer, LargeBinary, String, Text, TypeDecorator
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .security import Vault


def now() -> int:
    return int(time.time())


class EncText(TypeDecorator):
    """Chuỗi được mã hoá AES-GCM khi lưu."""
    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else Vault.seal(value.encode())

    def process_result_value(self, value, dialect):
        return None if value is None else Vault.open(value).decode()


class EncBytes(TypeDecorator):
    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else Vault.seal(value)

    def process_result_value(self, value, dialect):
        return None if value is None else Vault.open(value)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(100), default="")
    pw_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="parent")  # parent | child_view | admin
    child_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # chỉ với child_view
    owner_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # phụ huynh tạo tài khoản child_view
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[int] = mapped_column(BigInteger, default=0)
    disabled: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Child(Base):
    __tablename__ = "children"
    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    age: Mapped[int] = mapped_column(Integer, default=9)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), index=True)
    name: Mapped[str] = mapped_column(String(100), default="")
    fingerprint_hash: Mapped[str] = mapped_column(String(64), default="")
    refresh_hash: Mapped[str] = mapped_column(String(64), default="")      # chỉ lưu băm refresh token
    policy_key: Mapped[bytes] = mapped_column(EncBytes)                    # khóa HMAC chính sách (AES-GCM)
    status: Mapped[str] = mapped_column(String(12), default="active")      # active | revoked
    enrolled_at: Mapped[int] = mapped_column(BigInteger, default=now)
    consent_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    consent_at: Mapped[int] = mapped_column(BigInteger, default=0)
    last_seen: Mapped[int] = mapped_column(BigInteger, default=0)
    state: Mapped[str] = mapped_column(String(12), default="ok")            # ok | grace | locked | suspended
    ui_ok: Mapped[bool] = mapped_column(default=True)
    agent_version: Mapped[str] = mapped_column(String(20), default="")
    used_today_sec: Mapped[int] = mapped_column(Integer, default=0)
    remaining_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_applied: Mapped[int] = mapped_column(Integer, default=0)


class EnrollCode(Base):
    __tablename__ = "enroll_codes"
    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer)
    child_id: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[int] = mapped_column(BigInteger)
    consent_at: Mapped[int] = mapped_column(BigInteger)
    used: Mapped[bool] = mapped_column(default=False)


class PolicyRow(Base):
    __tablename__ = "policies"
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    doc: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now)
    updated_by: Mapped[str] = mapped_column(String(255), default="system")


class Command(Base):
    __tablename__ = "commands"
    __table_args__ = {"sqlite_autoincrement": True}   # id lệnh không bao giờ tái sử dụng (Agent khử trùng theo id)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    action: Mapped[str] = mapped_column(String(20))
    minutes: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(10), default="pending")      # pending | sent | acked
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    acked_at: Mapped[int] = mapped_column(BigInteger, default=0)


class ChildRequest(Base):
    __tablename__ = "child_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(Integer, index=True)
    device_id: Mapped[str] = mapped_column(String(36))
    kind: Mapped[str] = mapped_column(String(12))                           # add-time | false-block
    subject: Mapped[str] = mapped_column(String(120), default="")
    minutes: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[Optional[str]] = mapped_column(EncText, nullable=True)
    status: Mapped[str] = mapped_column(String(10), default="pending")      # pending | approved | denied
    response: Mapped[Optional[str]] = mapped_column(EncText, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    decided_at: Mapped[int] = mapped_column(BigInteger, default=0)
    decided_by: Mapped[str] = mapped_column(String(255), default="")


class ChildTask(Base):
    """F1 (CÓ THÌ TỐT): Nhiệm vụ phụ huynh giao -> con báo hoàn thành -> phụ huynh duyệt thưởng giờ."""
    __tablename__ = "child_tasks"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(Integer, index=True)
    title: Mapped[str] = mapped_column(String(160))
    reward_minutes: Mapped[int] = mapped_column(Integer, default=15)
    status: Mapped[str] = mapped_column(String(16), default="assigned")     # assigned | submitted | approved | rejected
    child_note: Mapped[str] = mapped_column(String(300), default="")
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    submitted_at: Mapped[int] = mapped_column(BigInteger, default=0)
    decided_at: Mapped[int] = mapped_column(BigInteger, default=0)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    idem_key: Mapped[str] = mapped_column(String(36), unique=True)
    ts: Mapped[int] = mapped_column(BigInteger)
    device_id: Mapped[str] = mapped_column(String(36))
    child_id: Mapped[int] = mapped_column(Integer)
    type: Mapped[str] = mapped_column(String(20))
    subject: Mapped[str] = mapped_column(String(120), default="")
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_events_child_ts", "child_id", "ts"),)


class DailyUsage(Base):
    __tablename__ = "daily_usage"
    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    child_id: Mapped[int] = mapped_column(Integer, index=True)
    seconds: Mapped[int] = mapped_column(Integer, default=0)
    groups: Mapped[str] = mapped_column(Text, default="{}")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[int] = mapped_column(BigInteger, default=now)
    actor: Mapped[str] = mapped_column(String(255))
    actor_ip: Mapped[str] = mapped_column(String(64), default="")
    child_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(40))
    field: Mapped[str] = mapped_column(String(60), default="")
    old_value: Mapped[str] = mapped_column(Text, default="")
    new_value: Mapped[str] = mapped_column(Text, default="")


class WebSession(Base):
    __tablename__ = "web_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, index=True)
    csrf: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[int] = mapped_column(BigInteger, default=now)
    expires_at: Mapped[int] = mapped_column(BigInteger)
````

## File: server/security.py
````python
"""Băm mật khẩu Argon2id, mã hoá AES-GCM, JWT, giới hạn tần suất (F5: mật khẩu tối thiểu 10 ký tự)."""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from collections import defaultdict, deque

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ph = PasswordHasher()  # Argon2id mặc định
_DUMMY = _ph.hash("dummy-password-for-timing")


def hash_password(p: str) -> str:
    return _ph.hash(p)


def verify_password(h: str | None, p: str) -> bool:
    try:
        return _ph.verify(h or _DUMMY, p) and h is not None
    except (VerificationError, InvalidHashError):
        return False


PW_MIN = 10  # F5: Bắt buộc tối thiểu 10 ký tự
_COMMON_PW = {
    "1234567890", "0987654321", "1111111111", "0000000000", "password12", "password123",
    "qwertyuiop", "qwerty1234", "abc1234567", "abcd123456", "1qaz2wsx3e", "iloveyou12",
    "matkhau123", "matkhau1234", "admin12345", "1231231231", "8888888888", "6666666666",
}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,59}$")


def password_problem(p: str) -> str | None:
    if len(p) < PW_MIN:
        return f"Mật khẩu cần tối thiểu {PW_MIN} ký tự."
    if len(p) > 200:
        return "Mật khẩu quá dài (tối đa 200 ký tự)."
    if len(set(p)) < 4 or p.lower() in _COMMON_PW:
        return "Mật khẩu quá dễ đoán, hãy chọn mật khẩu khác."
    return None


def login_problem(login: str) -> str | None:
    """Tên đăng nhập là email hoặc tên ngắn (chữ thường, số, . _ -), đã chuẩn hóa strip().lower()."""
    if _EMAIL_RE.match(login) or _USERNAME_RE.match(login):
        return None
    return "Email hoặc tên đăng nhập không hợp lệ (tên đăng nhập: 3–60 ký tự chữ, số, dấu . _ -)."


class Vault:
    """AES-GCM cho trường nhạy cảm. Khóa nạp lúc khởi động từ biến môi trường/tệp khóa."""
    _aes: AESGCM | None = None

    @classmethod
    def set_key(cls, key: bytes):
        cls._aes = AESGCM(key)

    @classmethod
    def seal(cls, data: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + cls._aes.encrypt(nonce, data, b"ogk")

    @classmethod
    def open(cls, blob: bytes) -> bytes:
        return cls._aes.decrypt(blob[:12], blob[12:], b"ogk")


def sha256hex(s: str | bytes) -> str:
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()


def new_token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)


ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ ký tự dễ nhầm (I,O,0,1)


def new_enroll_code() -> str:
    return "".join(secrets.choice(ENROLL_ALPHABET) for _ in range(8))


def make_access_token(device_id: str, secret: bytes, ttl_min: int) -> str:
    now = int(time.time())
    return jwt.encode({"sub": device_id, "typ": "access", "iat": now, "exp": now + ttl_min * 60}, secret, algorithm="HS256")


def decode_access_token(token: str, secret: bytes) -> str | None:
    try:
        claims = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    return claims.get("sub") if claims.get("typ") == "access" else None


class RateLimiter:
    def __init__(self, limit: int, window_sec: int):
        self.limit, self.window = limit, window_sec
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 10000:
                self._hits = defaultdict(deque, {k: v for k, v in self._hits.items() if v})
            return True
````

## File: server/tray_icon.py
````python
"""Icon khay cho máy chủ trên máy bố mẹ: chạy server và hiển thị rõ trạng thái minh bạch."""
from __future__ import annotations

import threading
import webbrowser
from pathlib import Path

from PIL import Image, ImageDraw

from .runner import run

TRANSPARENCY_NOTE = (
    "Máy này đang chạy Open Guardian Kids Server (bảng điều khiển phụ huynh).\n"
    "• Không áp dụng bộ lọc DNS, khóa ứng dụng hay khóa màn hình trên máy bố mẹ.\n"
    "• Chỉ quản lý các thiết bị của trẻ đã được ghép đôi hợp lệ."
)


def _make_icon() -> Image.Image:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((4, 4, 60, 60), fill="#25855a")
    draw.polygon([(32, 14), (46, 30), (32, 50), (18, 30)], fill="white")
    return img


def _show_transparency_info(icon):
    try:
        icon.notify(TRANSPARENCY_NOTE, "Minh bạch — Máy chủ OGK")
    except Exception:
        pass


def run_with_tray_icon(data_dir: Path, host: str = "0.0.0.0", port: int = 8443, https: bool = True):
    import pystray  # import muộn: tránh sập khi môi trường không có GUI/tray

    stop_evt = threading.Event()
    srv_thread = threading.Thread(
        target=run,
        args=(data_dir,),
        kwargs={"host": host, "port": port, "https": https, "stop_event": stop_evt},
        daemon=True,
    )
    srv_thread.start()

    scheme = "https" if https else "http"
    dashboard_url = f"{scheme}://localhost:{port}"
    icon = None

    def _open_dashboard(_icon=None, _item=None):
        try:
            webbrowser.open(dashboard_url)
        except Exception:
            pass

    def _on_info(_icon=None, _item=None):
        if icon is not None:
            _show_transparency_info(icon)

    def _on_exit(_icon=None, _item=None):
        stop_evt.set()
        if icon is not None:
            icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Mở bảng điều khiển", _open_dashboard, default=True),
        pystray.MenuItem("Thông tin minh bạch", _on_info),
        pystray.MenuItem("Tắt", _on_exit),
    )
    icon = pystray.Icon("OGKServer", _make_icon(), f"Open Guardian Kids Server ({scheme.upper()} :{port})", menu)
    try:
        icon.run()
    finally:
        stop_evt.set()
        srv_thread.join(timeout=5)
````

## File: server/ws.py
````python
"""Quản lý kết nối WebSocket thường trực tới Agent (lệnh khẩn < 5 giây)
và kênh đẩy sự kiện thời gian thực tới trình duyệt Phụ huynh / Trẻ (không cần bấm F5).

Đảm bảo thứ tự: mọi khung gửi tới một thiết bị đi qua MỘT khóa asyncio riêng của thiết bị đó,
nên hai lệnh bấm liên tiếp (Khóa → Mở khóa) không bao giờ bị gửi chồng chéo hay đảo thứ tự
vì chúng được tạo ở hai luồng threadpool khác nhau.
"""
from __future__ import annotations

import asyncio

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self):
        self.conns: dict[str, WebSocket] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.loop: asyncio.AbstractEventLoop | None = None

    def _lock(self, device_id: str) -> asyncio.Lock:
        lk = self.locks.get(device_id)
        if lk is None:
            lk = self.locks[device_id] = asyncio.Lock()
        return lk

    async def connect(self, device_id: str, ws: WebSocket):
        self.loop = asyncio.get_running_loop()
        old = self.conns.get(device_id)
        self.conns[device_id] = ws
        if old is not None and old is not ws:
            try:
                await old.close(code=4000)
            except Exception:
                pass

    def disconnect(self, device_id: str, ws: WebSocket):
        if self.conns.get(device_id) is ws:
            self.conns.pop(device_id, None)
            self.locks.pop(device_id, None)

    def is_connected(self, device_id: str) -> bool:
        return device_id in self.conns

    async def send(self, device_id: str, frame: dict) -> bool:
        """Gửi tuần tự, có hạn chót; thất bại thì coi như kết nối đã chết để lệnh đi đường heartbeat."""
        ws = self.conns.get(device_id)
        if ws is None:
            return False
        async with self._lock(device_id):
            if self.conns.get(device_id) is not ws:
                return False
            try:
                await asyncio.wait_for(ws.send_json(frame), timeout=3)
                return True
            except Exception:
                if self.conns.get(device_id) is ws:
                    self.conns.pop(device_id, None)
                return False

    def push(self, device_id: str, frame: dict) -> bool:
        """Gọi từ luồng đồng bộ (threadpool). Trả True nếu đã gửi tới Agent."""
        loop = self.loop
        if loop is None or device_id not in self.conns:
            return False
        try:
            return asyncio.run_coroutine_threadsafe(self.send(device_id, frame), loop).result(timeout=5)
        except Exception:
            return False

    def kick(self, device_id: str, frames: list[dict] | None = None) -> None:
        """Gửi nốt các khung cuối (nếu có) rồi đóng kết nối (dùng khi xóa hồ sơ/thiết bị)."""
        loop, ws = self.loop, self.conns.get(device_id)
        if loop is None or ws is None:
            return

        async def _do():
            for f in frames or []:
                await self.send(device_id, f)
            try:
                await ws.close(code=4401)
            except Exception:
                pass
            self.disconnect(device_id, ws)
        try:
            asyncio.run_coroutine_threadsafe(_do(), loop).result(timeout=5)
        except Exception:
            pass


class ParentHub:
    """Kênh WebSocket thời gian thực đẩy sự kiện tới trình duyệt phụ huynh & tài khoản xem của con."""

    def __init__(self):
        self.by_parent: dict[int, set[WebSocket]] = {}
        self.by_child: dict[int, set[WebSocket]] = {}
        self.loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, ws: WebSocket, parent_id: int | None = None, child_id: int | None = None):
        self.loop = asyncio.get_running_loop()
        if parent_id is not None:
            self.by_parent.setdefault(parent_id, set()).add(ws)
        if child_id is not None:
            self.by_child.setdefault(child_id, set()).add(ws)

    def disconnect(self, ws: WebSocket, parent_id: int | None = None, child_id: int | None = None):
        if parent_id is not None:
            s = self.by_parent.get(parent_id)
            if s:
                s.discard(ws)
                if not s:
                    self.by_parent.pop(parent_id, None)
        if child_id is not None:
            s = self.by_child.get(child_id)
            if s:
                s.discard(ws)
                if not s:
                    self.by_child.pop(child_id, None)

    async def _send_many(self, sockets: list[WebSocket], payload: dict):
        dead = []
        for ws in sockets:
            try:
                await asyncio.wait_for(ws.send_json(payload), timeout=2)
            except Exception:
                dead.append(ws)
        for ws in dead:
            for d in (self.by_parent, self.by_child):
                for k in list(d):
                    d[k].discard(ws)
                    if not d[k]:
                        d.pop(k, None)

    def notify(self, payload: dict, parent_id: int | None = None, child_id: int | None = None) -> None:
        """Gửi sự kiện không chặn tới mọi trình duyệt đang mở (an toàn khi gọi từ luồng đồng bộ)."""
        loop = self.loop
        if loop is None or loop.is_closed():
            return
        targets: set[WebSocket] = set()
        if parent_id is not None:
            targets.update(self.by_parent.get(parent_id, ()))
        if child_id is not None:
            targets.update(self.by_child.get(child_id, ()))
        if not targets:
            return
        try:
            asyncio.run_coroutine_threadsafe(self._send_many(list(targets), payload), loop)
        except Exception:
            pass
````

## File: tests/helpers.py
````python
import json
from pathlib import Path
from types import SimpleNamespace

from common.schema import DEFAULT_APP_GROUPS
from server.categories import CategoryDB
from server.services import default_policy, validate_policy_update

ROOT = Path(__file__).resolve().parent.parent
CDB = CategoryDB(ROOT / "data" / "categories.csv")


def make_doc(age=9, version=1, device_id="dev-1", **updates):
    """Chính sách mặc định của server (cho trẻ 6–11) + cập nhật đã qua kiểm tra, dạng Agent nhận."""
    base = default_policy(SimpleNamespace(age=age))
    doc = validate_policy_update(base, updates) if updates else base
    doc.update(version=version, child_id=1, device_id=device_id, issued_at=0, set_by="Mẹ Bin",
               categories=CDB.map, doh_domains=CDB.doh, app_groups=DEFAULT_APP_GROUPS)
    return doc


def lines(name):
    return (ROOT / "data" / "testset" / name).read_text().split()


class FakeClock:
    """Đồng hồ giả: wall (đồng hồ Windows) và mono (đồng hồ phần cứng) độc lập để mô phỏng chỉnh giờ."""
    def __init__(self, wall=1_800_000_000.0, mono=1000.0):
        self.w, self.m = wall, mono

    def wall(self): return self.w
    def mono(self): return self.m

    def advance(self, s):
        self.w += s
        self.m += s


from agent.winapi import Platform  # noqa: E402


class FakePlatform(Platform):
    def __init__(self):
        self.locks, self.flushes, self.restored, self.fg, self.idle, self.launched = 0, 0, 0, None, 0.0, 0
        self.session = True
        self.user = "child"

    def has_user_session(self): return self.session
    def active_user(self): return self.user if self.session else ""
    def lock_session(self): self.locks += 1
    def flush_dns(self): self.flushes += 1
    def restore_dns(self, f): self.restored += 1
    def foreground_process(self): return self.fg
    def idle_seconds(self): return self.idle
    def launch_tray(self): self.launched += 1; return True
````

## File: tests/live.py
````python
import socket
import threading
import time

import uvicorn

from server.main import create_app


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveServer:
    """Chạy server FastAPI thật bằng uvicorn trong một luồng (HTTP hoặc HTTPS)."""

    def __init__(self, settings, ssl=None, port=None):
        self.settings, self.ssl, self.port = settings, ssl or {}, port or free_port()
        self.app = self.srv = self.thread = None

    @property
    def url(self):
        return f"{'https' if self.ssl else 'http'}://127.0.0.1:{self.port}"

    def start(self):
        self.app = create_app(self.settings)
        self.srv = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error", **self.ssl))
        self.thread = threading.Thread(target=self.srv.run, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.srv.started:
                return self
            time.sleep(0.1)
        raise RuntimeError("server did not start")

    def stop(self):
        self.srv.should_exit = True
        self.thread.join(10)
````

## File: web/src/pages/Child.jsx
````javascript
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api.js";
import { AuditTable, dt, LiveBadge, Loading, Meters, UsageChart, usePoll, useToast } from "../ui.jsx";
import { ChildCard, useStatus } from "./Dashboard.jsx";
import PolicyEditor from "./Policy.jsx";

const TABS = [["live", "Trực tiếp"], ["inbox", "Yêu cầu"], ["report", "Báo cáo"], ["policy", "Luật & lịch"], ["devices", "Thiết bị"], ["audit", "Nhật ký"], ["data", "Dữ liệu"]];

function Inbox({ items, reload, compact = false }) {
  const toast = useToast();
  const [busyId, setBusyId] = useState(null);
  const shown = compact ? items.filter(r => r.status === "pending") : items;
  if (compact && !shown.length) return null;
  const decide = async (r, approve) => {
    setBusyId(r.id);
    try {
      await api("POST", `/api/parent/requests/${r.id}/decide`, { approve, minutes: approve ? r.minutes || null : null });
      toast(approve ? "Đã đồng ý yêu cầu của con." : "Đã từ chối yêu cầu của con.");
      reload();
    } catch (e) { toast(e.message, true); }
    finally { setBusyId(null); }
  };
  return (
    <section className={"panel" + (compact ? " highlight-inbox" : "")}>
      <div className="panel-head">
        <h2>{compact ? `🔔 Yêu cầu đang chờ (${shown.length})` : "Hộp thư yêu cầu của con"}</h2>
        {!compact && <span className="muted" style={{ fontSize: ".85rem" }}>Tự cập nhật khi có yêu cầu mới</span>}
      </div>
      {!shown.length && <p className="muted">Con chưa gửi yêu cầu nào.</p>}
      {shown.map(r => (
        <div className={"req " + r.status} key={r.id}>
          <div>
            <b>{r.kind === "add-time" ? `⏰ Xin thêm ${r.minutes} phút` : `🔓 Báo chặn nhầm: ${r.subject}`}</b>
            <span className="muted"> · {dt(r.created_at)}</span>
            {r.message && <p>“{r.message}”</p>}
          </div>
          {r.status === "pending" ? (
            <div className="row">
              <button className="btn primary sm" type="button" disabled={busyId === r.id} onClick={() => decide(r, true)}>✓ Đồng ý</button>
              <button className="btn ghost sm" type="button" disabled={busyId === r.id} onClick={() => decide(r, false)}>Từ chối</button>
            </div>
          ) : <span className={"chip " + r.status}>{r.status === "approved" ? "Đã đồng ý" : "Đã từ chối"}</span>}
        </div>
      ))}
    </section>
  );
}

function Devices({ o, reload }) {
  const toast = useToast();
  const [consent, setConsent] = useState(false);
  const [code, setCode] = useState("");
  const [viewer, setViewer] = useState({ username: "", password: "" });
  const cid = o.child.id;
  const revoke = async d => {
    if (!window.confirm("Gỡ thiết bị này khỏi quản lý? Agent sẽ ngừng áp dụng luật.")) return;
    try { await api("POST", `/api/parent/devices/${d.id}/revoke`); reload(); } catch (e) { toast(e.message, true); }
  };
  const makeCode = async () => {
    try { const r = await api("POST", `/api/parent/children/${cid}/enroll-code?consent=${consent}`); setCode(r.install_code || r.code); toast("Mã có hiệu lực 10 phút."); }
    catch (e) { toast(e.message, true); }
  };
  const copy = async () => {
    try { await navigator.clipboard.writeText(code); toast("Đã sao chép mã. Dán vào trình cài đặt trên máy của con."); }
    catch { toast("Hãy bôi đen mã và nhấn Ctrl+C.", true); }
  };
  const addViewer = async e => {
    e.preventDefault();
    try { await api("POST", `/api/parent/children/${cid}/viewer`, viewer); toast("Đã tạo tài khoản xem cho con."); setViewer({ username: "", password: "" }); }
    catch (x) { toast(x.message, true); }
  };
  const dl = `${o.lan_url}/download/OGK-Setup.exe`;
  return (
    <section className="panel"><h2>Thiết bị của con</h2>
      {!o.devices.length && <p className="muted">Chưa có thiết bị nào.</p>}
      {o.devices.map(d => (
        <div className="row between" key={d.id}>
          <span><b>{d.name}</b> <span className="muted">· ghép đôi {dt(d.enrolled_at)} · {d.status === "active" ? "đang quản lý" : "đã gỡ"}</span></span>
          {d.status === "active" && <button className="btn ghost sm" type="button" onClick={() => revoke(d)}>Gỡ thiết bị</button>}
        </div>
      ))}
      <h3>Thêm máy tính của con</h3>
      <ol className="steps">
        <li><b>Tải bộ cài</b> về máy của con: <a href={dl}>{dl}</a> <span className="muted">(hoặc chép <code>OGK-Setup.exe</code> bằng USB).
          Trình duyệt có thể cảnh báo chứng chỉ: chọn “Nâng cao” rồi “Tiếp tục”.</span></li>
        <li><b>Tạo mã cài đặt</b> ở đây:
          <label className="check"><input type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} /> Tôi là cha/mẹ hoặc người giám hộ hợp pháp
            của {o.child.name}, đã giải thích cho con và đồng ý cho ứng dụng ghi nhận thời lượng sử dụng như mô tả ở <Link to="/privacy" target="_blank">trang Quyền riêng tư</Link>.</label>
          <div className="row wrap"><button className="btn primary" type="button" onClick={makeCode}>Tạo mã cài đặt</button>
            {code && <><code className="code">{code}</code><button className="btn ghost" type="button" onClick={copy}>Sao chép</button></>}</div></li>
        <li><b>Mở OGK-Setup.exe</b> trên máy của con, chọn “Máy của con”, dán mã vào rồi bấm Cài đặt. Mã dùng một lần, hiệu lực 10 phút.</li>
      </ol>
      <h3>Tài khoản để con xem báo cáo</h3>
      <form className="row wrap" onSubmit={addViewer}>
        <label>Tên đăng nhập<input value={viewer.username} onChange={e => setViewer({ ...viewer, username: e.target.value })} required minLength={3} /></label>
        <label>Mật khẩu (≥8 ký tự)<input type="password" value={viewer.password} onChange={e => setViewer({ ...viewer, password: e.target.value })}
          required minLength={8} autoComplete="new-password" /></label>
        <button className="btn ghost">Tạo tài khoản xem</button>
      </form>
    </section>
  );
}

function DigitalGarden({ report }) {
  const g = report?.garden;
  if (!g) return null;
  const eduTime = g.education_sec || 0, gameTime = g.play_sec || 0, totalTime = g.total_sec || 0;
  let icon = "🌱", message = "Cây đang lớn lên cùng bé.", tone = "ok";
  if (totalTime > 3 * 3600) {
    icon = "🥀"; message = "Cây đang hơi mệt vì bé ngồi máy lâu rồi. Nhắc bé đứng dậy nghỉ mắt nhé!"; tone = "tired";
  } else if (eduTime > gameTime && eduTime > 300) {
    icon = "🌳"; message = "Cây xanh mướt vì hôm nay bé học tập rất chăm chỉ!"; tone = "lush";
  }
  return (
    <section className={"panel garden " + tone}>
      <div className="garden-icon" aria-hidden="true">{icon}</div>
      <div className="garden-body">
        <h3>Khu vườn số <small className="muted">hôm nay</small></h3>
        <p>{message}</p>
        <div className="garden-stats">
          <span>📚 Học tập: <b>{Math.round(eduTime / 60)} phút</b></span>
          <span>🎮 Giải trí: <b>{Math.round(gameTime / 60)} phút</b></span>
          <span>⏱️ Tổng: <b>{Math.round(totalTime / 60)} phút</b></span>
        </div>
      </div>
    </section>
  );
}

export default function Child() {
  const { id } = useParams();
  const nav = useNavigate();
  const toast = useToast();
  const [o, setO] = useState(null);
  const [err, setErr] = useState("");
  const [tab, setTab] = useState(() => window.location.hash.slice(1) || "live");
  const load = useCallback(() => api("GET", `/api/parent/children/${id}/overview`).then(setO).catch(e => setErr(e.message)), [id]);
  const [kids, loadStatus, live] = useStatus(ev => {
    if (!ev || !ev.child_id || String(ev.child_id) === String(id)) load();
  });
  usePoll(load, live ? 15000 : 6000, [load, live]);
  useEffect(() => { window.history.replaceState(null, "", `#${tab}`); }, [tab]);
  if (err) return <p className="error">{err}</p>;
  if (!o) return <Loading />;
  const liveChild = kids && kids.find(c => c.id === o.child.id);
  const pending = o.requests.filter(r => r.status === "pending").length;
  const refreshAll = () => { load(); loadStatus(); };
  const wipe = async () => {
    const typed = window.prompt(`Việc này xóa toàn bộ dữ liệu hoạt động của ${o.child.name} trên máy chủ và máy con, không thể khôi phục.\nGõ tên con để xác nhận:`);
    if (!typed || typed.trim() !== o.child.name) return;
    try { await api("DELETE", `/api/parent/children/${o.child.id}/data`); toast("Đã xóa dữ liệu hoạt động. Hồ sơ của con vẫn còn."); refreshAll(); } catch (e) { toast(e.message, true); }
  };
  const removeChild = async () => {
    const typed = window.prompt(`Việc này xóa HẲN hồ sơ của ${o.child.name}: luật, báo cáo, nhật ký, tài khoản xem và gỡ máy của con khỏi quản lý. Không thể khôi phục.\nGõ tên con để xác nhận:`);
    if (!typed || typed.trim() !== o.child.name) return;
    try { await api("DELETE", `/api/parent/children/${o.child.id}`); toast(`Đã xóa hồ sơ của ${o.child.name}.`); nav("/", { replace: true }); } catch (e) { toast(e.message, true); }
  };
  return (
    <>
      <header className="page-head">
        <a className="back" href="/" onClick={e => { e.preventDefault(); nav("/"); }}>← Tất cả các con</a>
        <div className="head-row">
          <h1>{o.child.name} <small className="muted">· {o.child.age} tuổi</small></h1>
          <LiveBadge live={live} />
        </div>
        <div className="tabs" role="tablist">
          {TABS.map(([k, v]) => (
            <button key={k} role="tab" type="button" aria-selected={tab === k} onClick={() => setTab(k)}>
              {v}{k === "inbox" && pending > 0 && <span className="tab-badge">{pending}</span>}
            </button>
          ))}
        </div>
      </header>
      {tab === "live" && (
        <>
          <Inbox items={o.requests} reload={refreshAll} compact />
          <DigitalGarden report={o.report} />
          {liveChild ? <ChildCard c={liveChild} onDone={refreshAll} /> : <p className="muted">Đang tải trạng thái máy…</p>}
        </>
      )}
      {tab === "inbox" && <Inbox items={o.requests} reload={refreshAll} />}
      {tab === "report" && (
        <section className="panel"><h2>7 ngày qua</h2><UsageChart points={o.report.usage} />
          <div className="grid2">
            <div><h3>10 ứng dụng dùng nhiều nhất</h3><Meters items={o.report.apps} /></div>
            <div><h3>10 tên miền truy cập nhiều nhất</h3><Meters items={o.report.domains} /></div>
          </div>
          <p className="muted">Lần bị chặn trong 7 ngày: ứng dụng <b>{o.report.blocked.blocked_app}</b>, trang web <b>{o.report.blocked.blocked_domain}</b>.
            Chỉ lưu tên ứng dụng và tên miền cấp hai, không lưu URL đầy đủ hay tiêu đề cửa sổ. Thời lượng tên miền là ước lượng.</p>
          <h3>Sự kiện gần đây</h3>
          {o.recent.length ? o.recent.map((e, i) => <p className="ev" key={i}><span className="muted">{dt(e.ts)}</span> · {e.text}</p>)
            : <p className="muted">Chưa có cảnh báo, khóa máy hay thay đổi giờ nào.</p>}
        </section>
      )}
      {tab === "policy" && <PolicyEditor cid={o.child.id} policy={o.policy} version={o.version} categories={o.categories} onSaved={refreshAll} />}
      {tab === "devices" && <Devices o={o} reload={refreshAll} />}
      {tab === "audit" && <section className="panel"><h2>Nhật ký thay đổi <small className="muted">con cũng xem được</small></h2><AuditTable rows={o.audit} withIp /></section>}
      {tab === "data" && (
        <section className="panel danger-zone"><h2>Dữ liệu của con</h2>
          <p>Dữ liệu hoạt động tự động xóa sau 90 ngày. Bạn có thể xóa ngay toàn bộ dữ liệu trên máy chủ và trên bộ nhớ đệm của máy con.</p>
          <button className="btn danger" type="button" onClick={wipe}>Xóa toàn bộ dữ liệu của con tôi</button>
          <p className="muted">Nút trên chỉ xóa dữ liệu hoạt động; hồ sơ của con vẫn hiện ở trang chủ.</p>
          <h3>Xóa hồ sơ của con</h3>
          <p>Xóa hẳn hồ sơ khỏi trang chủ, kèm toàn bộ dữ liệu, luật, thiết bị đã ghép đôi và tài khoản xem của con.</p>
          <button className="btn danger" type="button" onClick={removeChild}>Xóa hẳn hồ sơ của {o.child.name}</button></section>
      )}
    </>
  );
}
````

## File: web/src/pages/Policy.jsx
````javascript
import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { useToast } from "../ui.jsx";

const DAYS = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "CN"];
const lines = t => t.split("\n").map(s => s.trim()).filter(Boolean);
const appsToText = a => a.map(x => [x.name || "", x.sha256 || "", x.group || ""].join(" | ").replace(/( \| )+$/, "")).join("\n");
const textToApps = t => lines(t).map(l => {
  const [name, sha256, group] = l.split("|").map(s => s.trim());
  return { name: name || "", sha256: sha256 || "", group: group || undefined };
});
const fromPolicy = P => ({
  wd: P.quota.weekday_min, we: P.quota.weekend_min, sched: P.schedule.map(r => r.slice()),
  groups: Object.fromEntries(Object.entries(P.group_budgets_min || {}).map(([k, v]) => [k, String(v)])),
  cats: P.domains.blocked_categories, domBlocked: P.domains.blocked.join("\n"), domAllowed: P.domains.allowed.join("\n"),
  safesearch: P.domains.safesearch, doh: P.domains.block_doh, mode: P.apps.mode,
  appsBlocked: appsToText(P.apps.blocked), appsAllowed: appsToText(P.apps.allowed),
  ltp: P.learn_to_play.enabled, ratio: P.learn_to_play.earn_ratio, cap: P.learn_to_play.daily_cap_min, stale: P.failsafe.stale_after_days,
});

function Schedule({ sched, setSched }) {
  const paint = useRef(null);
  useEffect(() => {
    const up = () => (paint.current = null);
    window.addEventListener("pointerup", up);
    return () => window.removeEventListener("pointerup", up);
  }, []);
  const setCell = (r, c, v) => setSched(s => s.map((row, i) => (i === r ? row.map((x, j) => (j === c ? v : x)) : row)));
  const toggleDay = r => setSched(s => s.map((row, i) => (i === r ? row.map(() => (row.every(x => x) ? 0 : 1)) : row)));
  return (
    <div className="scroll"><div className="sched" role="grid" aria-label="Lịch tuần 7 ngày × 48 khung giờ">
      <span />
      {Array.from({ length: 8 }, (_, i) => <span key={i} className="hh">{i * 3}h</span>)}
      {sched.map((row, r) => [
        <span key={`d${r}`} className="dn" title="Bấm để đảo cả ngày" onClick={() => toggleDay(r)}>{DAYS[r]}</span>,
        ...row.map((v, c) => (
          <div key={`${r}-${c}`} className={"c" + (v ? " on" : "")} role="gridcell" aria-selected={!!v}
            aria-label={`${DAYS[r]} ${String(Math.floor(c / 2)).padStart(2, "0")}:${c % 2 ? "30" : "00"}`}
            onPointerDown={() => { paint.current = v ? 0 : 1; setCell(r, c, paint.current); }}
            onPointerEnter={e => { if (paint.current !== null && e.buttons === 1) setCell(r, c, paint.current); }} />
        )),
      ])}
    </div></div>
  );
}

export default function PolicyEditor({ cid, policy, version, categories, onSaved }) {
  const toast = useToast();
  const [s, setS] = useState(() => fromPolicy(policy));
  const [ver, setVer] = useState(version);
  useEffect(() => {
    setS(fromPolicy(policy));
    setVer(version);
  }, [cid, version]);
  const [hash, setHash] = useState("");
  const set = k => e => setS({ ...s, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const preset = p => setS({ ...s, sched: s.sched.map(() => Array.from({ length: 48 }, (_, i) => (p === "open" ? 1 : p === "closed" ? 0 : i >= 12 && i < 42 ? 1 : 0))) });
  const save = async () => {
    const gb = {};
    Object.entries(s.groups).forEach(([k, v]) => { if (v !== "" && v !== undefined) gb[k] = Number(v); });
    const body = {
      quota: { weekday_min: Number(s.wd), weekend_min: Number(s.we) }, schedule: s.sched, group_budgets_min: gb,
      domains: { blocked: lines(s.domBlocked), allowed: lines(s.domAllowed), safesearch: s.safesearch, block_doh: s.doh, blocked_categories: s.cats },
      apps: { mode: s.mode, blocked: textToApps(s.appsBlocked), allowed: textToApps(s.appsAllowed) },
      learn_to_play: { enabled: s.ltp, earn_ratio: Number(s.ratio), daily_cap_min: Number(s.cap) },
      failsafe: { stale_after_days: Number(s.stale) },
    };
    try {
      const r = await api("PUT", `/api/parent/children/${cid}/policy`, body);
      setVer(r.version);
      toast(`Đã lưu luật (phiên bản ${r.version}). Máy con áp dụng trong vòng 60 giây.`);
      onSaved && onSaved();
    } catch (e) { toast(e.message, true); }
  };
  const hashFile = async e => {
    const f = e.target.files[0];
    if (!f) return;
    if (!(window.crypto && crypto.subtle)) return setHash("Trình duyệt cần HTTPS để băm tệp. Hoặc chạy: python -m agent hash <tệp>");
    const h = await crypto.subtle.digest("SHA-256", await f.arrayBuffer());
    setHash([...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join(""));
  };
  return (
    <section className="panel">
      <h2>Luật, lịch và danh sách chặn <small className="muted">phiên bản {ver}</small></h2>
      <h3>Hạn mức mỗi ngày</h3>
      <div className="row wrap">
        <label>Ngày thường (phút)<input type="number" min="0" max="1440" value={s.wd} onChange={set("wd")} /></label>
        <label>Cuối tuần (phút)<input type="number" min="0" max="1440" value={s.we} onChange={set("we")} /></label>
      </div>
      <h3>Lịch tuần <span className="muted">(mỗi ô 30 phút; xanh = được dùng máy; kéo chuột để tô)</span></h3>
      <div className="row wrap">
        <button className="btn ghost" type="button" onClick={() => preset("school")}>6h–21h mọi ngày</button>
        <button className="btn ghost" type="button" onClick={() => preset("open")}>Mở cả tuần</button>
        <button className="btn ghost" type="button" onClick={() => preset("closed")}>Khóa cả tuần</button>
      </div>
      <Schedule sched={s.sched} setSched={fn => setS(x => ({ ...x, sched: typeof fn === "function" ? fn(x.sched) : fn }))} />
      <h3>Ngân sách theo nhóm <span className="muted">(phút/ngày, để trống = không giới hạn)</span></h3>
      <div className="row wrap">
        {Object.entries(categories).map(([k, v]) => (
          <label key={k}>{v}<input type="number" min="0" max="1440" value={s.groups[k] ?? ""}
            onChange={e => setS({ ...s, groups: { ...s.groups, [k]: e.target.value } })} /></label>
        ))}
      </div>
      <h3>Nhóm tên miền bị chặn</h3>
      <div className="row wrap">
        {Object.entries(categories).map(([k, v]) => (
          <label key={k} className="check"><input type="checkbox" checked={s.cats.includes(k)}
            onChange={e => setS({ ...s, cats: e.target.checked ? [...s.cats, k] : s.cats.filter(x => x !== k) })} /> {v}</label>
        ))}
      </div>
      <div className="grid2">
        <label>Tên miền chặn thêm (mỗi dòng một tên, gồm cả tên miền con)<textarea rows="4" spellCheck="false" value={s.domBlocked} onChange={set("domBlocked")} /></label>
        <label>Tên miền luôn cho phép<textarea rows="4" spellCheck="false" value={s.domAllowed} onChange={set("domAllowed")} /></label>
      </div>
      <div className="row wrap">
        <label className="check"><input type="checkbox" checked={s.safesearch} onChange={set("safesearch")} /> Bật SafeSearch (Google, Bing, YouTube, DuckDuckGo)</label>
        <label className="check"><input type="checkbox" checked={s.doh} onChange={set("doh")} /> Chặn máy chủ DNS-over-HTTPS</label>
      </div>
      <h3>Ứng dụng</h3>
      <label>Chế độ<select value={s.mode} onChange={set("mode")}><option value="blocklist">Chặn theo danh sách</option><option value="allowlist">Chỉ cho phép danh sách</option></select></label>
      <div className="grid2">
        <label>Chặn: <code>tên.exe | sha256 | nhóm</code> (mỗi dòng một mục)<textarea rows="4" spellCheck="false" value={s.appsBlocked} onChange={set("appsBlocked")} /></label>
        <label>Cho phép (chế độ “chỉ cho phép”)<textarea rows="4" spellCheck="false" value={s.appsAllowed} onChange={set("appsAllowed")} /></label>
      </div>
      <div className="row wrap"><label>Lấy SHA-256 của một tệp .exe (tính ngay trên trình duyệt, không tải lên)<input type="file" onChange={hashFile} /></label>
        {hash && <code className="hash">{hash}</code>}</div>
      <h3>Đổi giờ học lấy giờ chơi</h3>
      <div className="row wrap">
        <label className="check"><input type="checkbox" checked={s.ltp} onChange={set("ltp")} /> Cho phép</label>
        <label>Phút thưởng cho mỗi phút học<input type="number" step="0.05" min="0" max="2" value={s.ratio} onChange={set("ratio")} /></label>
        <label>Tối đa mỗi ngày (phút)<input type="number" min="0" max="600" value={s.cap} onChange={set("cap")} /></label>
      </div>
      <h3>Khi máy mất kết nối lâu</h3>
      <label>Sau bao nhiêu ngày thì khóa các nhóm giải trí/game/mạng xã hội<input type="number" min="1" max="90" value={s.stale} onChange={set("stale")} /></label>
      <p className="muted">Nhóm giáo dục, cổng trường học và Tổng đài 111 luôn mở dù mất mạng bao lâu.</p>
      <button className="btn primary" type="button" onClick={save}>Lưu luật</button>
    </section>
  );
}
````

## File: web/src/styles.css
````css
:root{
  --mist:#f3f7f4;--paper:#ffffff;--surface:#f8fbf9;--ink:#132f29;--ink2:#516b64;
  --leaf:#25855a;--leaf-d:#1a6745;--leaf-soft:#e2f3ea;--moss:#d8ebe0;
  --sun:#e8a224;--sun-soft:#fef5df;--sun-ink:#7c5200;
  --berry:#c53b4d;--berry-d:#9f2c3c;--berry-soft:#fdebed;
  --sky:#e6f0f8;--line:#d5e2db;--r:16px;--r-sm:10px;
  --shadow:0 4px 18px rgba(19,47,41,.06),0 1px 3px rgba(19,47,41,.04);
  --shadow-lg:0 12px 32px rgba(19,47,41,.10);
}
@media (prefers-color-scheme:dark){
  :root{
    --mist:#0d1916;--paper:#142421;--surface:#192d29;--ink:#e7f2ed;--ink2:#9bb5ac;
    --leaf:#34a573;--leaf-d:#28885e;--leaf-soft:#19382c;--moss:#1e3a30;
    --sun:#f2b644;--sun-soft:#3a2d12;--sun-ink:#fcd98c;
    --berry:#de5567;--berry-d:#bc3c4d;--berry-soft:#3d1b21;
    --sky:#17303c;--line:#263e38;
    --shadow:0 6px 22px rgba(0,0,0,.32);--shadow-lg:0 14px 36px rgba(0,0,0,.45);
  }
}
*{box-sizing:border-box}html{font-size:16px;scroll-behavior:smooth}
body{margin:0;background:radial-gradient(circle at top right, color-mix(in srgb,var(--leaf) 7%,var(--mist)), var(--mist) 55%);min-height:100vh;color:var(--ink);font:400 1rem/1.55 "Be Vietnam Pro","Nunito Sans","Segoe UI Variable","Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
h1{font-size:1.75rem;line-height:1.22;letter-spacing:-.02em;margin:.25rem 0 .35rem}
h2{font-size:1.2rem;letter-spacing:-.01em;margin:.15rem 0 .75rem}
h3{font-size:1rem;margin:1.25rem 0 .5rem;color:var(--ink)}
a{color:var(--leaf);text-decoration-thickness:1.5px;text-underline-offset:3px}
a:hover{color:var(--leaf-d)}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:var(--paper);padding:8px 12px;border-radius:8px;z-index:20}
:focus-visible{outline:3px solid var(--sun);outline-offset:2px}

main{max-width:1000px;margin:0 auto;padding:20px 18px 72px}
.top{display:flex;align-items:center;gap:12px;padding:12px 20px;background:color-mix(in srgb,var(--paper) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:10}
.brand{white-space:nowrap;font-weight:800;letter-spacing:-.02em;text-decoration:none;color:var(--ink);display:flex;align-items:center;gap:9px}.brand.big{font-size:1.35rem;margin-bottom:6px}
.brand-mark{width:24px;height:24px;border-radius:50% 50% 50% 4px;background:linear-gradient(135deg,var(--leaf),#49b885);display:inline-block;transform:rotate(-20deg);box-shadow:0 2px 8px color-mix(in srgb,var(--leaf) 40%,transparent)}
.grow{flex:1}.who{color:var(--ink2);font-size:.88rem;font-weight:500;padding:4px 10px;border-radius:999px;background:var(--surface);border:1px solid var(--line)}
.muted{color:var(--ink2)}small.muted{font-weight:400;font-size:.82rem}.back{display:inline-flex;align-items:center;gap:4px;font-size:.9rem;font-weight:600;text-decoration:none;margin-bottom:4px}

.page-head{margin:6px 0 20px}
.head-row{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;flex-wrap:wrap}
.lede{color:var(--ink2);margin:.2rem 0 0}

.live-pill{display:inline-flex;align-items:center;gap:7px;font-size:.8rem;font-weight:600;padding:5px 12px;border-radius:999px;border:1px solid var(--line);background:var(--paper)}
.live-pill i{width:8px;height:8px;border-radius:50%;display:inline-block}
.live-pill.on{border-color:color-mix(in srgb,var(--leaf) 35%,var(--line));background:var(--leaf-soft);color:var(--leaf-d)}
.live-pill.on i{background:var(--leaf);box-shadow:0 0 0 3px color-mix(in srgb,var(--leaf) 22%,transparent)}
.live-pill.off{background:var(--sun-soft);color:var(--sun-ink);border-color:color-mix(in srgb,var(--sun) 40%,var(--line))}
.live-pill.off i{background:var(--sun)}

.panel{background:var(--paper);border:1px solid var(--line);border-radius:var(--r);padding:20px 22px;margin:16px 0;box-shadow:var(--shadow)}
.panel.highlight-inbox{border-color:color-mix(in srgb,var(--sun) 55%,var(--line));background:linear-gradient(180deg,var(--sun-soft),var(--paper) 68%)}
.panel-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.panel-head h2{margin:0}

.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}@media(max-width:740px){.grid2{grid-template-columns:1fr}}
.row{display:flex;gap:10px;align-items:center}.row.wrap{flex-wrap:wrap;align-items:flex-end}.row.between{justify-content:space-between;padding:8px 0}

label{display:flex;flex-direction:column;gap:5px;font-size:.88rem;font-weight:500;color:var(--ink2)}
.check{flex-direction:row;align-items:center;gap:9px;color:var(--ink);font-weight:400}
input,select,textarea{font:inherit;color:var(--ink);background:var(--surface);border:1px solid var(--line);border-radius:var(--r-sm);padding:9px 12px;min-height:42px;max-width:100%;transition:border-color .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{border-color:var(--leaf);background:var(--paper);box-shadow:0 0 0 3px color-mix(in srgb,var(--leaf) 15%,transparent);outline:none}
textarea{width:100%;font-family:ui-monospace,Consolas,monospace;font-size:.85rem}input[type=checkbox]{min-height:0;width:18px;height:18px;accent-color:var(--leaf)}

.btn{font:inherit;font-size:.93rem;font-weight:600;border:1px solid var(--line);background:var(--paper);color:var(--ink);padding:9px 17px;border-radius:999px;cursor:pointer;min-height:42px;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:transform .12s,background .15s,border-color .15s,box-shadow .15s}
.btn:hover:not(:disabled){transform:translateY(-1px)}
.btn:active:not(:disabled){transform:translateY(0)}
.btn.primary{background:linear-gradient(135deg,var(--leaf),var(--leaf-d));border-color:transparent;color:#fff;box-shadow:0 3px 10px color-mix(in srgb,var(--leaf) 28%,transparent)}
.btn.primary:hover:not(:disabled){filter:brightness(1.06)}
.btn.danger{background:linear-gradient(135deg,var(--berry),var(--berry-d));border-color:transparent;color:#fff;box-shadow:0 3px 10px color-mix(in srgb,var(--berry) 25%,transparent)}
.btn.danger:hover:not(:disabled){filter:brightness(1.06)}
.btn.soft-danger{background:var(--berry-soft);border-color:color-mix(in srgb,var(--berry) 30%,transparent);color:var(--berry-d)}
.btn.soft-danger:hover:not(:disabled){background:color-mix(in srgb,var(--berry) 18%,var(--paper))}
.btn.ghost{background:var(--surface)}.btn.ghost:hover:not(:disabled){background:var(--moss);border-color:color-mix(in srgb,var(--leaf) 25%,var(--line))}
.btn.sm{min-height:36px;padding:6px 14px;font-size:.86rem}
.btn:disabled{opacity:.55;cursor:wait}

.auth{display:grid;place-items:center;min-height:100vh;padding:18px}.auth-card{background:var(--paper);border:1px solid var(--line);border-radius:20px;padding:30px;width:min(440px,94vw);box-shadow:var(--shadow-lg)}
.stack{display:flex;flex-direction:column;gap:14px;margin:18px 0}.error{background:var(--berry-soft);color:var(--berry-d);padding:11px 14px;border-radius:var(--r-sm);border:1px solid color-mix(in srgb,var(--berry) 25%,transparent);margin:0;font-size:.92rem}

.children{display:flex;flex-direction:column;gap:18px}
.kid-card{background:var(--paper);border:1px solid var(--line);border-radius:var(--r);padding:20px 22px;box-shadow:var(--shadow);transition:border-color .15s}
.kid-card:hover{border-color:color-mix(in srgb,var(--leaf) 35%,var(--line))}
.kid-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.kid-title{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.kid-avatar{width:40px;height:40px;border-radius:12px;background:var(--leaf-soft);color:var(--leaf-d);display:grid;place-items:center;font-weight:800;font-size:1.1rem}
.kid-head h2{margin:0;font-size:1.25rem}
.kid-link{font-weight:600;font-size:.9rem;padding:7px 14px;border-radius:999px;background:var(--leaf-soft);color:var(--leaf-d);text-decoration:none;transition:background .15s}
.kid-link:hover{background:var(--moss)}

.dev{border-top:1px dashed var(--line);margin-top:16px;padding-top:16px}
.dev-top{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.status-badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:.8rem;font-weight:600;background:var(--surface);color:var(--ink2);border:1px solid var(--line)}
.status-badge.on{background:var(--leaf-soft);color:var(--leaf-d);border-color:transparent}
.status-badge.lock{background:var(--berry-soft);color:var(--berry-d);border-color:transparent}
.status-badge.warn{background:var(--sun-soft);color:var(--sun-ink);border-color:transparent}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#96a8a2}.dot.on{background:var(--leaf)}.dot.lock{background:var(--berry)}.dot.warn{background:var(--sun)}

.time-meta{display:flex;justify-content:space-between;align-items:baseline;font-size:.88rem;color:var(--ink2);margin-top:10px;gap:8px;flex-wrap:wrap}
.time-meta strong{color:var(--ink);font-size:.98rem}
.timebar{height:12px;border-radius:999px;background:var(--moss);overflow:hidden;margin:6px 0 4px}
.timebar i{display:block;height:100%;background:linear-gradient(90deg,var(--leaf),#42b37f);border-radius:999px;transition:width .4s ease}
.timebar.low i{background:linear-gradient(90deg,var(--sun),#f5c555)}.timebar.out i{background:linear-gradient(90deg,var(--berry),#e05868)}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}.actions .btn{flex:1 1 140px}

.chip{display:inline-flex;align-items:center;gap:5px;padding:3px 11px;border-radius:999px;background:var(--moss);color:var(--ink);font-size:.8rem;font-weight:600}
.chip.warn{background:var(--sun-soft);color:var(--sun-ink)}.chip.approved{background:var(--leaf-soft);color:var(--leaf-d)}.chip.denied{background:var(--berry-soft);color:var(--berry-d)}

.meter{display:grid;grid-template-columns:minmax(0,1.25fr) 2fr auto;align-items:center;gap:10px;margin:8px 0;font-size:.9rem}
.meter span{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.meter-track{height:9px;border-radius:999px;background:var(--moss);overflow:hidden}
.meter-track i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--leaf),#45b682)}
.meter b{font-weight:600;color:var(--ink2);font-size:.82rem;white-space:nowrap}

.chart{width:100%;height:auto}.grid-line{stroke:var(--line);stroke-width:1}.bar{fill:var(--moss)}.bar-today{fill:var(--leaf)}.bar-val{font-size:11px;font-weight:600;fill:var(--ink2)}.bar-lbl{font-size:12px;font-weight:500;fill:var(--ink)}
.steps{padding-left:1.3rem;margin:.4rem 0}.steps li{margin:.7rem 0}.steps .check{margin:.5rem 0}
.ev{margin:.35rem 0;font-size:.92rem;padding:6px 10px;border-radius:8px;background:var(--surface)}

.req{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;padding:14px;border-radius:var(--r-sm);background:var(--surface);border:1px solid var(--line);margin-top:10px}
.req.pending{border-color:color-mix(in srgb,var(--sun) 55%,var(--line));background:var(--paper)}
.req p{margin:.25rem 0 0;color:var(--ink2);font-size:.92rem}

.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.86rem}th{color:var(--ink2);font-weight:600;background:var(--surface)}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}.clip{max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sched{display:grid;grid-template-columns:62px repeat(48,16px);gap:2px;min-width:max-content;user-select:none;touch-action:pan-x pan-y}
.sched .hh{font-size:.65rem;color:var(--ink2);grid-column:span 6;text-align:left}.sched .dn{font-size:.78rem;font-weight:600;align-self:center;cursor:pointer}
.sched .c{height:22px;border-radius:4px;background:var(--moss);cursor:pointer}.sched .c.on{background:var(--leaf)}

.code,.hash{font-family:ui-monospace,Consolas,monospace;font-size:1.3rem;letter-spacing:.12em;padding:7px 12px;background:var(--sky);border-radius:var(--r-sm)}.hash{font-size:.72rem;letter-spacing:0;word-break:break-all}
.danger-zone{border-color:color-mix(in srgb,var(--berry) 50%,var(--line))}.big-num{font-size:2.2rem;font-weight:800;margin:0;letter-spacing:-.02em}
.hero-kid{display:flex;gap:22px;align-items:center}

#toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%) translateY(8px);background:var(--ink);color:var(--paper);padding:11px 20px;border-radius:999px;opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;max-width:92vw;z-index:30;font-weight:500;box-shadow:var(--shadow-lg)}
#toast.show{opacity:1;transform:translateX(-50%) translateY(0)}#toast.err{background:var(--berry);color:#fff}

.tabs{display:flex;gap:6px;overflow-x:auto;padding:8px 0 12px;margin-top:6px;border-bottom:1px solid var(--line)}
.tabs button{font:inherit;font-size:.92rem;font-weight:500;border:1px solid transparent;background:transparent;color:var(--ink2);padding:7px 14px;border-radius:999px;cursor:pointer;white-space:nowrap;display:inline-flex;align-items:center;gap:6px;transition:background .15s,color .15s}
.tabs button:hover{background:var(--surface);color:var(--ink)}
.tabs button[aria-selected=true]{background:var(--leaf);color:#fff;font-weight:600;box-shadow:0 2px 8px color-mix(in srgb,var(--leaf) 30%,transparent)}
.tab-badge{display:inline-grid;place-items:center;min-width:20px;height:20px;padding:0 6px;border-radius:999px;background:var(--sun);color:#fff;font-size:.75rem;font-weight:700}
.tabs button[aria-selected=true] .tab-badge{background:#fff;color:var(--leaf-d)}

.lockbox{border:1px solid color-mix(in srgb,var(--berry) 40%,var(--line));border-radius:var(--r-sm);padding:14px 16px;margin-top:12px;background:var(--berry-soft)}
.lockbox p{margin:.15rem 0 .75rem;font-size:.92rem}
.center{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;min-height:45vh}
.spinner{width:28px;height:28px;border:3px solid var(--moss);border-top-color:var(--leaf);border-radius:50%;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.server-chip{font-size:.8rem;color:var(--ink2);background:var(--sky);padding:4px 11px;border-radius:999px;border:0;cursor:pointer;font-weight:600}
.ok{background:var(--leaf-soft);color:var(--leaf-d);padding:10px 14px;border-radius:var(--r-sm);margin:0}

.garden{display:flex;align-items:center;gap:1.35rem;border-width:1.5px}
.garden-body{flex:1;min-width:0}
.garden h3{margin:0 0 .25rem;font-size:1.1rem}
.garden p{margin:.2rem 0}
.garden-icon{font-size:3.6rem;line-height:1;width:76px;height:76px;display:grid;place-items:center;border-radius:20px;background:color-mix(in srgb,var(--paper) 75%,transparent);flex-shrink:0}
.garden-stats{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:.88rem;color:var(--ink2)}
.garden-stats span{background:color-mix(in srgb,var(--paper) 80%,transparent);padding:4px 10px;border-radius:999px;font-weight:500}
.garden.lush{background:linear-gradient(135deg,#ecfdf5,#dcfce7);border-color:#86efac}
.garden.tired{background:linear-gradient(135deg,#fefce8,#fef3c7);border-color:#fcd34d}
.garden.ok{background:linear-gradient(135deg,#f0fdf4,#e6f7ee);border-color:#a7f3d0}
@media (prefers-color-scheme:dark){
  .garden.lush,.garden.ok{background:linear-gradient(135deg,#132c22,#183529);border-color:#2c5e48}
  .garden.tired{background:linear-gradient(135deg,#2e2712,#362c14);border-color:#6b551c}
}

@media(max-width:560px){
  .who{display:none}.top{padding:10px 12px}.top .btn{padding:6px 13px;min-height:36px}
  main{padding:14px 12px 60px}h1{font-size:1.45rem}.garden{flex-direction:column;text-align:center}
  .garden-stats{justify-content:center}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
````

## File: PRIVACY.md
````markdown
# Quyền riêng tư của Open Guardian Kids

OGK là công cụ **đồng hành**, không phải công cụ theo dõi. Tài liệu này là cam kết bằng văn bản và cũng là bảng kiểm tra cho mọi tính năng mới: nếu một tính năng cần thu thập thứ không nằm trong bảng "Có thu thập" thì không được thêm.

## Có thu thập (và vì sao)

| Dữ liệu | Mục đích | Lưu ở đâu | Thời hạn | Ai xem được |
|---|---|---|---|---|
| Tổng thời lượng dùng máy mỗi ngày | Cưỡng chế hạn mức, báo cáo 7 ngày | Máy con + máy chủ | 90 ngày | Phụ huynh, **và con** |
| Tên tiến trình đang ở tiền cảnh + thời lượng (vd `winword.exe`, 40 phút) | Ngân sách theo nhóm, Top 10 ứng dụng | Máy con + máy chủ | 90 ngày | Phụ huynh, **và con** |
| **Tên miền cấp hai** + thời lượng ước lượng (vd `khanacademy.org`) | Lọc web, Top 10 tên miền | Máy con + máy chủ | 90 ngày | Phụ huynh, **và con** |
| Sự kiện bị chặn / cảnh báo / khóa / yêu cầu của con (chỉ loại + tên mục) | Giải thích vì sao bị chặn, hộp thư yêu cầu | Máy con + máy chủ | 90 ngày | Phụ huynh, **và con** |
| Nhật ký đổi luật (ai, lúc nào, IP nào, giá trị cũ/mới) | Minh bạch, chống tranh cãi | Máy chủ | 365 ngày | Phụ huynh, **và con** |
| Nội dung tin nhắn con gửi trong "Xin thêm giờ" | Để phụ huynh đọc | Máy chủ, **mã hóa AES-GCM** | 90 ngày | Phụ huynh |
| Băm (SHA-256) dấu vân tay thiết bị | Nhận diện máy đã ghép đôi | Máy chủ | Đến khi gỡ máy | Hệ thống |

Lược đồ sự kiện duy nhất được máy chủ chấp nhận: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`. Máy chủ **từ chối** mọi sự kiện có loại khác hoặc có `subject` chứa `/ \ ? # @ = &` hay `://` (tức là URL đầy đủ).

## Không bao giờ thu thập

- Ảnh chụp màn hình, video màn hình, nội dung cửa sổ.
- Phím gõ (không có keylogger), nội dung clipboard.
- Nội dung tin nhắn, email, cuộc trò chuyện, mật khẩu.
- URL đầy đủ, đường dẫn, tham số tìm kiếm, từ khóa tìm kiếm (chỉ tên miền cấp hai).
- **Tiêu đề cửa sổ** (chỉ tên tiến trình).
- Vị trí, camera, micro, danh bạ, tệp cá nhân.

## Minh bạch với con

- Biểu tượng khay **luôn hiển thị**, không có chế độ ẩn. Nếu không hiển thị được biểu tượng, agent tự dừng chặn và báo phụ huynh (NT1).
- Mỗi lần chặn đều có hộp thoại nêu **mục bị chặn, nhóm, ai đặt luật** (NT4).
- Con xem được đúng báo cáo của phụ huynh và nhật ký đổi luật, trên máy (tab "Nhật ký luật") và trên web (tài khoản xem) (NT5).
- Con có thể xin thêm giờ, báo chặn nhầm, và tự đổi giờ học lấy giờ chơi (NT3).
- Danh mục **miễn chặn bất biến**: cổng trường học (`*.edu.vn`), `*.gov.vn`, nền tảng học trực tuyến quốc gia, y tế/cứu hộ và **Tổng đài quốc gia bảo vệ trẻ em 111**. Không chính sách nào ghi đè được; cũng không bao giờ bị chặn khi mất kết nối (NT6).

## Đồng ý, truy cập, xóa

- **Đồng ý**: phụ huynh phải tích xác nhận trước khi tạo mã ghép đôi; thời điểm đồng ý được ghi cùng thiết bị. Trình cài đặt (OGK-Setup) yêu cầu tích xác nhận trước khi cài trên máy của con. Đối với trẻ em, cần có sự đồng ý của cha mẹ/người giám hộ theo quy định về bảo vệ dữ liệu cá nhân hiện hành (ví dụ Nghị định 13/2023/NĐ-CP). *Đây là mô tả kỹ thuật, không phải tư vấn pháp lý.*
- **Tự động xóa** dữ liệu hoạ
t động sau 90 ngày (tác vụ nền 6 giờ/lần).
- **Xóa ngay**: nút "Xóa toàn bộ dữ liệu của con tôi" xóa sự kiện, thống kê, yêu cầu trên máy chủ và gửi lệnh xóa bộ nhớ đệm trên máy con. Riêng bộ đếm *tổng thời gian hôm nay* được giữ đến hết ngày để hạn mức không bị đặt lại.
- **Gỡ cài đặt công khai**: Settings → Apps → Open Guardian Kids (cần quyền quản trị) trả lại DNS gốc, gỡ chính sách trình duyệt và xóa dữ liệu (hoặc giữ lại nếu bạn chọn). Phụ huynh đọc phiên bản dễ hiểu ngay trên bảng điều khiển tại `/privacy`.

## Bảo vệ dữ liệu

TLS 1.2+ và ghim chứng chỉ giữa Agent và máy chủ; mật khẩu băm Argon2id; bí mật thiết bị mã hóa AES-GCM trong CSDL và bảo vệ bằng DPAPI trên máy con; chính sách ký HMAC-SHA256; khóa không nằm trong mã nguồn (biến môi trường `OGK_MASTER_KEY` hoặc tệp khóa quyền 600).
````

## File: agent/config.py
````python
r"""Cấu hình Agent. Thư mục dữ liệu: %ProgramData%\OpenGuardKids (ACL: chỉ SYSTEM/Administrators được ghi)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path

VERSION = "1.0.0"
IPC_PORT = 49152


def default_home() -> Path:
    env = os.environ.get("OGK_HOME")
    if env:
        return Path(env)
    return Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "OpenGuardKids"


def hash_pin(pin: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), bytes.fromhex(salt), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_pin(pin: str, stored: str) -> bool:
    if not pin or not stored or "$" not in stored:
        return False
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    expected = hash_pin(pin, parts[1])
    return hmac.compare_digest(expected, stored)


@dataclass
class AgentConfig:
    home: Path = field(default_factory=default_home)
    server_url: str = ""
    pin_sha256: str = ""
    device_id: str = ""
    child_name: str = ""
    upstream_dns: list = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    dns_host: str = "127.0.0.1"
    dns_port: int = 53
    ipc_host: str = "127.0.0.1"
    ipc_port: int = IPC_PORT
    heartbeat_interval: float = 60.0
    tick_interval: float = 1.0
    manage_system_dns: bool = True
    allow_insecure: bool = False      # chỉ cho phát triển/test (http://localhost)
    require_tray: bool = True         # NT1: không có biểu tượng khay -> agent tự dừng chặn
    ui_grace_sec: float = 90.0
    enable_dns: bool = True
    block_taskmgr: bool = True        # Chặn mở Task Manager trên tài khoản con (bỏ qua nếu là Admin hoặc --dev)
    monitored_users: list = field(default_factory=list)  # rỗng = mọi tài khoản Windows trên máy; ngược lại chỉ các tài khoản này
    parent_pin_hash: str = ""         # Mã PIN/mật khẩu cục bộ của bố mẹ để tắt nhanh trên máy con

    @property
    def db_path(self) -> Path: return self.home / "agent.db"
    @property
    def secrets_path(self) -> Path: return self.home / "secrets" / "device.bin"
    @property
    def ipc_token_path(self) -> Path: return self.home / "run" / "ipc.token"
    @property
    def config_path(self) -> Path: return self.home / "config.json"
    @property
    def log_path(self) -> Path: return self.home / "agent.log"

    def save(self):
        self.home.mkdir(parents=True, exist_ok=True)
        d = {k: v for k, v in asdict(self).items() if k != "home"}
        self.config_path.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, home: Path | None = None) -> "AgentConfig":
        cfg = cls(home=home or default_home())
        if cfg.config_path.exists():
            for k, v in json.loads(cfg.config_path.read_text(encoding="utf-8")).items():
                if hasattr(cfg, k):
                    setattr(cfg, k, v)
        return cfg
````

## File: docs/ARCHITECTURE.md
````markdown
# Kiến trúc Open Guardian Kids

```
 Máy con (Windows 10/11)                                         Máy chủ (FastAPI)               Phụ huynh
┌────────────────────────────────────────────┐                ┌──────────────────────┐      ┌─────────────────┐
│ OGK-Service (LocalSystem)                  │  HTTPS+pin     │ REST /api/v1/*       │      │ Trình duyệt     │
│  ├ Engine: tick 1s, đếm giờ monotonic      │ ─────────────▶ │  enrollment, token,  │      │ Dashboard       │
│  ├ Enforcer: ok → grace 60s → locked       │  heartbeat 60s │  heartbeat, policy,  │ ◀──▶ │ (Jinja2 + JS,   │
│  ├ ProcessGuard (psutil + SHA-256)         │ ◀───────────── │  events/sync,        │      │  responsive)    │
│  ├ DNS proxy 127.0.0.1:53 (dnslib)         │  policy+HMAC   │  requests, audit     │      └─────────────────┘
│  ├ SQLite WAL: chính sách, bộ đếm, hàng đợi│      WSS       │ WS /ws/agent/{id}    │
│  └ IPC loopback :49152 + token ◀────┐      │ ◀═════════════ │  LOCK_NOW / ADD_TIME │      SQLite WAL / PostgreSQL
│ OGK-Tray (quyền User) ──────────────┘      │  lệnh khẩn <5s │ Parent API /api/parent│     (Argon2id, AES-GCM, audit)
│  khay, popup, Khu vườn số, Đổi giờ, nhật ký│                └──────────────────────┘
└────────────────────────────────────────────┘
```

## 1. Phân tách đặc quyền
- **Service** (LocalSystem) giữ mọi thứ cần quyền: kết thúc tiến trình, DNS proxy, khóa phiên, bí mật thiết bị. Trẻ (User thường) không dừng/sửa được.
- **Tray** (User) chỉ hiển thị và gửi *telemetry phiên người dùng* (idle, màn hình khóa, tên tiến trình tiền cảnh) cho Service, vì `GetLastInputInfo` và `GetForegroundWindow` chỉ đúng trong phiên của trẻ, Service ở phiên 0 không đọc được.
- **IPC**: HTTP loopback `127.0.0.1:49152` + header `X-OGK-Token`. Token ngẫu nhiên nằm ở `ProgramData\OpenGuardKids\run` với ACL: *Users chỉ đọc, chỉ SYSTEM/Administrators ghi* nên tiến trình thường không thay được token. IPC chỉ cho phép hành động mức "trẻ" (xin giờ, đổi giờ, xem trạng thái).
- Khóa máy: KHÔNG ngắt/khóa phiên Windows (bản cũ dùng `WTSDisconnectSession` mỗi 5 giây, có thể làm máy kẹt ở màn hình đăng nhập tới mức phải vào Safe Mode). Khay hiển thị màn hình khóa toàn màn hình trong phiên của trẻ, luôn có nút Đăng xuất/Tắt máy và nút xin thêm giờ; tự đóng khi hết khóa. "Khóa ngay" của bố mẹ luôn có thời hạn (mặc định 60 phút, tối đa 4 giờ) nên máy không bao giờ bị kẹt khóa mãi; thời gian sau màn hình khóa không bị trừ vào hạn mức.

## 2. Giao thức
| Phương thức | Đường dẫn | Ghi chú |
|---|---|---|
| POST | `/api/v1/enrollment` | Mã 8 ký tự (bỏ I/O/0/1), dùng 1 lần, hiệu lực 10 phút, giới hạn 10 lần/phút/IP. Trả `device_id`, access JWT 15 phút, refresh token, `policy_key` |
| POST | `/api/v1/token/refresh` | Xoay vòng refresh token (cái cũ vô hiệu). Thiết bị bị gỡ → 401 |
| POST | `/api/v1/heartbeat` | 60s/lần: `{policy_version, day, used_today_sec, remaining_sec, group_usage, state, ui_ok}` → `{server_time, policy_version, commands[]}` |
| GET | `/api/v1/policy` | `{policy, sig}`; `sig = HMAC-SHA256(policy_key, 
canonical_json(policy))`, trong `policy` có `device_id`, `version` |
| POST | `/api/v1/events/sync` | Lô ≤500 sự kiện; khử trùng bằng `idem_key` (UUIDv4) → `{accepted, duplicates, rejected}` |
| POST | `/api/v1/requests/{add-time\|false-block}` | Yêu cầu của trẻ; chống spam 1/phút |
| GET | `/api/v1/audit`, `/api/v1/requests` | Trẻ xem nhật ký luật và phản hồi của phụ huynh |
| WS | `/ws/agent/{device_id}` | Header `Authorization: Bearer`; server đẩy `{"id","action":"LOCK_NOW"\|"UNLOCK"\|"ADD_TIME","minutes"}`; agent ack `{"ack": id}` |

Lệnh được lưu bền (`commands`); nếu WS không sẵn sàng thì giao qua heartbeat. Agent khử trùng theo `id` nên lệnh đến cả hai đường chỉ áp dụng một lần. `LOCK_NOW` hết hạn sau 10 phút nếu chưa giao, `ADD_TIME` sau 24 giờ.

## 3. Quyết định thiết kế (và lý do)
1. **Đồng hồ**: giờ tin cậy = neo vào giờ máy chủ, sau đó chỉ tiến theo `time.monotonic()`. Hạn mức *và* lịch tuần dùng giờ này, nên chỉnh giờ Windows vô hiệu. Sau khi khởi động lại không bao giờ tin giờ lùi hơn mốc đã lưu. Độ lệch >120 giây ghi sự kiện `quota_warning` với `subject=clock_tamper:<giây>s` (giữ nguyên lược đồ sự kiện), và báo cho trẻ.
2. **Đếm giờ**: mỗi nhịp tối đa 5 giây (máy ngủ 1 giờ không bị tính 1 giờ); chỉ đếm khi có người dùng đăng nhập, màn hình không khóa, không "idle" quá 5 phút. Bộ đếm lưu SQLite mỗi 10 giây, khởi động lại không đặt lại hạn mức.
3. **Ân hạn**: khi hạn mức/lịch hết lúc đang dùng → 60 giây ân hạn (popup đếm ngược để lưu bài) rồi khóa. Mở máy khi đã hết giờ/ngoài khung giờ → khóa ngay, không ân hạn. Cảnh báo còn 10/5/1 phút bắn **một lần** mỗi mốc; nếu luật đổi làm tụt qua nhiều mốc thì chỉ hiện mốc gấp nhất, lời nhắn dùng số phút thực còn lại.
4. **Ngân sách theo nhóm**: bộ đếm riêng cho từng nhóm. Nhóm của một khoảnh khắc = nhóm của ứng dụng tiền cảnh ∪ nhóm của tên miền được truy vấn trong 120 giây gần nhất (chỉ khi trẻ đang thao tác). Hết ngân sách → chặn tiến trình và tên miền của nhóm đó, nhóm khác không ảnh hưởng. Học tập không giới hạn.
5. **Đổi giờ học lấy giờ chơi**: phút học (`g:education`) × `earn_ratio`, trần `daily_cap_min`. Đổi cộng vào cả hạn mức tổng và ngân sách nhóm. Không cần phụ huynh duyệt, nhưng mọi lần đổi đều là sự kiện `override_granted`. ("Cộng giờ" thủ công của phụ huynh chỉ cộng hạn mức tổng.)
6. **Thời lượng tên miền chỉ là ước lượng**: DNS không cho biết thời gian xem. Hai truy vấn cùng tên miền cách nhau <120 giây được coi là xem liên tục; truy vấn nền lúc trẻ không thao tác bị bỏ qua. Báo cáo ghi rõ đây là ước lượng.
7. **Không có khay thì agent dừng chặn (NT1)**: Service tự mở lại Tray bằng `CreateProcessAsUser`; trong 90 giây đó vẫn tính giờ (tắt khay không thành cách né giờ). Quá hạn → trạng thái `suspended`: ngừng chặn/khóa, báo `ui_ok=false` lên dashboard để phụ huynh biết. Đây là đánh đổi có chủ ý giữa "không ẩn" và "không thể bị tắt".
8. **Phát hiện đổi tên tệp**: băm SHA-256 tệp thực thi (cache theo đường dẫn+mtime+kích thước), khớp *tên hoặc băm*. Không bao giờ kết thúc: PID ≤4, chính agent, tiến trình hệ thống thiết yếu (`explorer.exe`, `svchost.exe`, `lsass.exe`…).
9. **DNS**: chặn bằng `0.0.0.0` (A) / `::` (AAAA), khớp cả tên miền gốc lẫn subdomain; SafeSearch bằng CNAME (`forcesafesearch.google.com`, `strict.bing.
com`, `restrictmoderate.youtube.com`, `safe.duckduckgo.com`); truy vấn hợp lệ chuyển *nguyên byte* tới upstream, có dự phòng TCP khi bị cắt. Chặn máy chủ DoH và đặt chính sách `DnsOverHttpsMode=off` (công khai, xem ở `chrome://policy`) cho Chrome/Edge.

## 4. Smart Fail-Safe
| Tình huống | Nhóm | Hành vi |
|---|---|---|
| Mất mạng ≤ N ngày (mặc định 7) | tất cả | Dùng bản luật đã ký, lưu cục bộ; hạn mức, lịch, ngân sách vẫn áp dụng |
| Mất mạng > N ngày | Giáo dục, miễn chặn (trường, 111, y tế) | **Fail-open**: luôn cho phép |
| Mất mạng > N ngày | Giải trí, game, mạng xã hội, không phù hợp | **Fail-closed**: chặn, hộp thoại giải thích "chưa kết nối quá N ngày" |
| Mất mạng > N ngày | Chưa phân loại | Theo bản luật đã lưu |

*Lý do*: nếu fail-open toàn bộ, ngắt Wi-Fi của router 1 tuần là cách né luật dễ nhất; nếu fail-closed toàn bộ, trẻ mất cổng học tập và đường dây cứu hộ do lỗi hạ tầng, gây hại hơn cả điều ta muốn ngăn. N cấu hình được ở dashboard.

## 5. Mô hình mối đe dọa
| Mối đe dọa | Biện pháp | Còn lại |
|---|---|---|
| Trẻ chỉnh đồng hồ | Giờ monotonic + neo máy chủ + mốc đã lưu | Chỉnh *tiến* khi offline và khởi động lại có thể đổi "ngày"; đồng bộ lại sẽ sửa |
| Đổi tên file | SHA-256 | Biên dịch lại / sửa file đổi băm → dùng thêm luật theo tên |
| Dừng/sửa service | Chạy LocalSystem, tự khởi động lại, ACL | Trẻ có quyền Administrator thì vô hiệu mọi giải pháp; cần tài khoản trẻ là User thường |
| Giả mạo máy chủ (MITM) | TLS 1.2+ + ghim chứng chỉ; chính sách ký HMAC, chống phát lại bằng `version` | — |
| Phát lại/sửa chính sách | HMAC theo thiết bị, `device_id` trong chính sách, từ chối version cũ | — |
| Vượt DNS (DoH, DNS cứng, VPN, proxy) | Chặn endpoint DoH, chính sách trình duyệt, chặn theo tiến trình | Ứng dụng tự mang DNS/VPN vẫn né được DNS; ngăn bằng luật tiến trình |
| IDOR / CSRF / brute-force | Lọc sở hữu ở tầng truy vấn, token CSRF mỗi phiên, khóa tài khoản 5 lần/15 phút, giới hạn IP, Argon2id | — |
| Rò dữ liệu | AES-GCM trường nhạy cảm, bí mật không nằm trong mã, CSP chặt, cookie HttpOnly/SameSite | — |

## 6. Cài đặt và ghép đôi thân thiện (installer/)
Mục tiêu: người không rành kỹ thuật cài được trong 5 phút, **không cần gõ lệnh, không cần biết chứng chỉ/IP/mã ghim**.

- **Một tệp**: `OGK-Setup.exe` (PyInstaller `--onefile --uac-admin`) nhúng sẵn `ogk.exe` (dịch vụ + khay + máy chủ + công cụ). Mọi chương trình đóng gói đi qua một điểm vào `scripts/launch_ogk.py` (`agent-service`, `server-service`, `tray`, `uninstall`, `agent …`).
- **Hai chế độ**: máy bố mẹ (máy chủ + bảng điều khiển), máy con (agent). Máy con có thể dùng `monitored_users` (mục “Nâng cao”) để chỉ tính giờ/chặn tài khoản Windows của con.
- **Mã cài đặt 16 ký tự** `ABCD-2345-XXXX-XXXX` = mã ghép đôi 8 ký tự (đúng như API) + 8 ký tự là 40 bit đầu của SHA-256 chứng chỉ máy chủ. Máy con *tự lấy* chứng chỉ từ địa chỉ đã tìm thấy, đối chiếu với 8 ký tự cuối rồi mới ghim và gửi mã ghép đôi. Kẻ giả mạo phải tạo chứng chỉ trùng 40 bit (~10¹² lần thử) trong 10 phút hiệu lực nên không khả thi, và mã ghép đôi không bao giờ gửi cho máy chưa được xác thực.
- **Tự tìm máy chủ**: máy chủ trả lời gói UDP broadcast `OGK-DISCOVER/1` ở cổng 48600 bằng `{tên máy, url}` (không có bí mật). Người dùng ch
ỉ cần nhập mã. Có “Nâng cao” để nhập địa chỉ tay.
- **Tự động hoá**: sinh chứng chỉ (một lần, giữ nguyên để mã ghim không đổi), tin cậy chứng chỉ trên máy bố mẹ (`certutil`), mở tường lửa chỉ ở profile *Private* (TCP 8443, UDP 48600), đăng ký dịch vụ tự khởi động + tự khởi động lại, lối tắt, mục trong *Apps & features*, chép bộ cài vào `downloads/` để phụ huynh tải về máy con từ bảng điều khiển.
- **An toàn khi lỗi**: kiểm tra quyền Admin và xác thực máy chủ *trước* khi đụng vào hệ thống; lỗi giữa chừng hoàn tác (xóa dịch vụ + thư mục vừa chép); mọi thông báo lỗi là tiếng Việt kèm cách xử lý.
- **Kiểm thử**: `System` là lớp thao tác hệ thống; test dùng `FakeSystem` (ghi lại `sc/netsh/certutil/registry`, và `sc start OpenGuardKidsServer` khởi động server thật trong luồng) nên toàn bộ quy trình cài, ghép đôi, hoàn tác, gỡ được chạy end-to-end. Giao diện tkinter được điều khiển và chụp ảnh dưới Xvfb. Lưu ý kỹ thuật: biến Tk phải được giữ tham chiếu, nếu bị thu gom rác ở luồng nền Tcl sẽ `abort()` cả tiến trình.
````

## File: docs/DEMO.md
````markdown
# Kịch bản nghiệm thu D1–D5

Mỗi kịch bản có **test tự động** (chạy server thật + Agent thật, đồng hồ giả để không phải đợi) và **hướng dẫn thủ công** trên máy Windows.

| # | Yêu cầu | Test tự động | Kết quả đo được |
|---|---|---|---|
| D1 | Hạn mức 3 phút → popup hết giờ → tự khóa | `test_D1_quota_3_minutes_warns_then_popup_then_auto_lock` | Cảnh báo "còn 1 phút" → hết 180s: popup + ân hạn → 240s: khóa |
| D2 | Đổi tên `game.exe` thành `winword.exe` vẫn bị kết thúc | `test_D2_renamed_exe_detected_by_sha256…` (tiến trình thật) | Bị kết thúc trong 1 nhịp quét, popup nêu "Phụ huynh đã chặn" |
| D3 | Lùi đồng hồ Windows 2 giờ | `test_D3_windows_clock_back_2h…` | Thời gian dùng vẫn đúng ±1s, có sự kiện `clock_tamper:-7200s` |
| D4 | Rút mạng → vẫn chặn → cắm lại không trùng lặp | `test_D4_offline_rules_still_enforced…` | DNS chặn offline, khóa offline, đồng bộ lại 0 bản ghi trùng |
| D5 | Nút khóa trên web → máy con khóa < 5s | `test_D5_parent_lock_button…` | ~0,01 giây qua WebSocket (cùng máy); ngưỡng đạt: < 5 giây |

```
pytest tests/test_e2e_demos.py -v -s
```

## Thủ công trên Windows
1. **D1**: Dashboard → *Luật & lịch* → Ngày thường = 3 phút, bật lịch "Mở cả tuần" → Lưu. Dùng máy 3 phút liên tục (đừng để idle quá 5 phút) → thấy popup "Hết giờ rồi!" đếm ngược 60 giây rồi hiện màn hình khóa toàn màn hình.
2. **D2**: Lấy SHA-256 của một ứng dụng thử (chọn tệp ngay trên dashboard, mục *Ứng dụng*; hoặc `python -m agent hash C:\...\notepad.exe`) → thêm vào "Ứng dụng chặn" → Lưu. Sao chép `notepad.exe` thành `winword.exe` ở thư mục khác và chạy → cửa sổ đóng ngay, hiện hộp thoại giải thích.
3. **D3**: Settings → Time & Language → tắt "Set time automatically" → lùi 2 giờ. Hạn mức còn lại vẫn giảm đều; popup "Đồng hồ máy bị chỉnh lệch" hiện; dashboard → Nhật ký/Báo cáo có sự kiện.
4. **D4**: Rút cáp mạng. Mở `tiktok.com` → vẫn bị chặn. Cắm lại → trong ≤60s trạng thái trên dashboard về "Đang bật", báo cáo không trùng.
5. **D5**: Bấm "Khóa máy…" → chọn thời gian → "Khóa ngay" trên dashboard (điện thoại) và bấm đồng hồ → màn hình khóa hiện trong vài giây, tự mở khi hết thời gian khóa.
````

## File: installer/wizard.py
````python
"""OGK-Setup: trình cài đặt có giao diện, lời lẽ cho người dùng phổ thông. Mọi thao tác thật nằm ở installer/core.py."""
from __future__ import annotations

import argparse
import queue
import re
import sys
import tempfile
import threading
import traceback
from pathlib import Path

from agent.config import VERSION
from common.installcode import InstallCodeError, parse_install_code

from . import core
from .core import InstallError, Paths
from .system import System

GREEN, DARK, BG, CARD, RED, MUTED, LINE = "#2f8f63", "#16332d", "#eef3f0", "#ffffff", "#b83a4b", "#5b736c", "#d3dfd8"
FONT = ("Segoe UI", 11)
PRIVACY = "Open Guardian Kids KHÔNG chụp màn hình, KHÔNG ghi phím gõ, KHÔNG đọc tin nhắn. Biểu tượng luôn hiển thị."
CONSENT = "Tôi là cha/mẹ hoặc người giám hộ hợp pháp, đã giải thích cho con và đồng ý cài đặt."
BROWSER_NOTE = ("Lần đầu mở, trình duyệt sẽ báo “không bảo mật”. Đó là bình thường vì chứng chỉ do chính máy bạn tạo ra: "
                "chọn “Nâng cao” rồi “Tiếp tục”.")


class Wizard:
    def __init__(self, root, system: System | None = None, paths: Paths | None = None, sync: bool = False):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.root, self.s, self.p, self.sync = root, system or System(), paths or Paths.from_env(), sync
        self.log_path = Path(tempfile.gettempdir()) / "ogk-setup.log"
        self.q: queue.Queue = queue.Queue()
        self._keep: list = []   # giữ tham chiếu mọi biến Tk: nếu bị thu gom rác ở luồng nền, Tcl sẽ abort() cả chương trình
        root.title("Open Guardian Kids — Cài đặt")
        root.geometry("740x640")
        root.minsize(700, 600)
        root.configure(bg=BG)
        head = tk.Frame(root, bg=GREEN, height=64)
        head.pack(fill="x")
        tk.Label(head, text="🌿  Open Guardian Kids", bg=GREEN, fg="white", font=("Segoe UI", 17, "bold")).pack(side="left", padx=24, pady=14)
        tk.Label(head, text=f"Cài đặt · v{VERSION}", bg=GREEN, fg="#d7f0e3", font=("Segoe UI", 10)).pack(side="right", padx=24)
        self.body = tk.Frame(root, bg=BG)
        self.body.pack(fill="both", expand=True, padx=32, pady=(20, 8))
        self.footer = tk.Frame(root, bg=BG)
        self.footer.pack(fill="x", padx=32, pady=(0, 20))
        self.show_welcome()

    # ------------------------------------------------------------- tiện ích giao diện
    def sv(self, value=""):
        v = self.tk.StringVar(value=value)
        self._keep.append(v)
        return v

    def bv(self, value=False):
        v = self.tk.BooleanVar(value=value)
        self._keep.append(v)
        return v

    def clear(self):
        for f in (self.body, self.footer):
            for w in f.winfo_children():
                w.destroy()

    def label(self, parent, text, size=11, bold=False, color=DARK, wrap=640, **kw):
        return self.tk.Label(parent, text=text, bg=kw.pop("bg", BG), fg=color, font=("Segoe UI", size, "bold" if bold else "normal"),
                             wraplength=wrap, justify="left", anchor="w", **kw)

    def heading(self, title, sub=None):
        self.label(self.body, title, 20, True).pack(anchor="w")
        if sub:
            self.label(self.body, sub, 11, color=MUTED).pack(anchor="w", pady=(4, 14))

    def button(self, parent, text, cmd, primary=True, state="normal"):
        return self.tk.Button(parent, text=text, command=cmd, state=state, font=("Segoe UI", 11, "bold"), relief="flat", cursor="hand2",
                              bg=GREEN if primary else CARD, fg="white" if primary else DARK, activebackground="#1f6e4a" if primary else LINE,
                              activeforeground="white" if primary else DARK, padx=22, pady=9, bd=0, highlightthickness=0 if primary else 1,
                              highlightbackground=LINE, disabledforeground="#c9d8d0")

    def nav(self, back=None, next_text=None, next_cmd=None, next_state="normal"):
        if back:
            self.button(self.footer, "‹ Quay lại", back, primary=False).pack(side="left")
        self.nextbtn = None
        if next_text:
            self.nextbtn = self.button(self.footer, next_text, next_cmd, state=next_state)
            self.nextbtn.pack(side="right")

    def card(self, icon, title, desc, cmd):
        tk = self.tk
        f = tk.Frame(self.body, bg=CARD, highlightthickness=1, highlightbackground=LINE, cursor="hand2")
        f.pack(fill="x", pady=6)
        inner = tk.Frame(f, bg=CARD)
        inner.pack(fill="x", padx=18, pady=14)
        tk.Label(inner, text=icon, bg=CARD, font=("Segoe UI Emoji", 26)).pack(side="left", padx=(0, 16))
        txt = tk.Frame(inner, bg=CARD)
        txt.pack(side="left", fill="x", expand=True)
        self.label(txt, title, 13, True, bg=CARD).pack(anchor="w")
        self.label(txt, desc, 10, color=MUTED, bg=CARD, wrap=500).pack(anchor="w")
        tk.Label(inner, text="›", bg=CARD, fg=GREEN, font=("Segoe UI", 24, "bold")).pack(side="right")
        for w in (f, inner, txt, *inner.winfo_children(), *txt.winfo_children()):
            w.bind("<Button-1>", lambda e, c=cmd: c())

    def field(self, parent, text, var, show=None, width=34):
        self.label(parent, text, 10, color=MUTED).pack(anchor="w", pady=(8, 2))
        e = self.tk.Entry(parent, textvariable=var, font=FONT, width=width, show=show or "", relief="solid", bd=1)
        e.pack(anchor="w", ipady=5)
        return e

    def check(self, text, var, cmd=None):
        return self.tk.Checkbutton(self.body, text=text, variable=var, command=cmd, bg=BG, font=("Segoe UI", 10), wraplength=640, justify="left",
                                   anchor="w", activebackground=BG, selectcolor=CARD, bd=0, highlightthickness=0)

    # ------------------------------------------------------------- các trang
    def show_welcome(self):
        self.clear()
        self.heading("Chào mừng!", "Công cụ giúp con dùng máy tính lành mạnh: minh bạch, không theo dõi lén. Máy này là…")
        self.card("🏠", "Máy của bố mẹ", "Cài bảng điều khiển để xem và quản lý các máy của con. Làm bước này TRƯỚC.", self.show_parent)
        self.card("🧒", "Máy của con", "Cài ứng dụng đồng hành lên máy tính của con. Cần mã cài đặt từ bảng điều khiển của bố mẹ.", self.show_child)
        self.label(self.body, "🔒  " + PRIVACY, 10, color=MUTED, wrap=650).pack(anchor="w", pady=(16, 0))

    def show_parent(self):
        self.clear()
        self.heading("Cài bảng điều khiển cho bố mẹ", "Chỉ mất khoảng một phút, không cần làm gì thêm.")
        for t in ("Bảng điều khiển chạy nền và tự khởi động cùng Windows",
                  "Tự tạo chứng chỉ bảo mật cho mạng gia đình (bạn không cần biết chứng chỉ là gì)",
                  "Cho phép máy của con trong cùng Wi-Fi/mạng dây kết nối (chỉ mạng ở nhà)",
                  "Thêm lối tắt “Bảng điều khiển OGK” ra màn hình nền"):
            self.label(self.body, "✓  " + t, 11, wrap=650).pack(anchor="w", pady=3)
        self.label(self.body, "Sau khi cài, mở bảng điều khiển, tạo tài khoản, thêm con và bấm “Tạo mã cài đặt”.", 10, color=MUTED, wrap=650).pack(anchor="w", pady=(18, 0))
        self.nav(self.show_welcome, "Cài đặt", lambda: self.run_task("Đang cài bảng điều khiển…", lambda pr: core.install_server(self.s, self.p, pr), self.done_parent))

    def show_child(self):
        tk = self.tk
        self.clear()
        self.heading("Cài đặt trên máy của con", "Nhập mã cài đặt từ bảng điều khiển của bố mẹ (mục “Thêm máy tính của con”).")
        self.code_var, self.pin_var, self.ok_var, self.server_var, self.scope_var, self.user_var = self.sv(), self.sv(), self.bv(), self.sv(), self.sv("all"), self.sv()
        e = self.field(self.body, "Mã cài đặt (16 ký tự)", self.code_var, width=28)
        e.configure(font=("Consolas", 16), width=24)
        e.focus_set()
        self.code_msg = self.label(self.body, "", 10, color=MUTED)
        self.code_msg.pack(anchor="w", pady=(4, 6))
        self.field(self.body, "Mã PIN / mật khẩu tắt nhanh của bố mẹ (dùng khi muốn tắt trên máy con kể cả lúc mất mạng)", self.pin_var, show="•", width=26)
        self.check(CONSENT, self.ok_var, self.refresh_child).pack(anchor="w", pady=(8, 4))
        self.adv_open = False
        self.adv_link = self.label(self.body, "▸ Nâng cao", 10, color=GREEN)
        self.adv_link.pack(anchor="w", pady=(10, 0))
        self.adv_link.bind("<Button-1>", lambda e: self.toggle_advanced())
        self.adv = tk.Frame(self.body, bg=BG)
        self.field(self.adv, "Địa chỉ máy của bố mẹ (để trống: tự tìm trong mạng)", self.server_var, width=34)
        self.label(self.adv, "Áp dụng giới hạn cho", 10, color=MUTED).pack(anchor="w", pady=(10, 2))
        tk.Radiobutton(self.adv, text="Mọi tài khoản trên máy này (khuyến nghị)", variable=self.scope_var, value="all", bg=BG, font=("Segoe UI", 10),
                       command=self.refresh_child, activebackground=BG, selectcolor=CARD, bd=0, highlightthickness=0).pack(anchor="w")
        row = tk.Frame(self.adv, bg=BG)
        row.pack(anchor="w")
        tk.Radiobutton(row, text="Chỉ tài khoản:", variable=self.scope_var, value="one", bg=BG, font=("Segoe UI", 10), command=self.refresh_child,
                       activebackground=BG, selectcolor=CARD, bd=0, highlightthickness=0).pack(side="left")
        self.ttk.Combobox(row, textvariable=self.user_var, values=self.s.local_users(), width=22).pack(side="left", padx=6)
        self.code_var.trace_add("write", lambda *_: self.refresh_child())
        try:  # nếu bố mẹ đã sao chép mã, tự điền sẵn
            clip = self.root.clipboard_get().strip()
            if re.fullmatch(r"[A-Za-z2-9\- ]{16,24}", clip) and len(parse_install_code(clip)[1] or "") == 8:
                self.code_var.set(clip)
        except Exception:
            pass
        self.nav(self.show_welcome, "Cài đặt", self.start_child, "disabled")
        self.refresh_child()

    def toggle_advanced(self):
        self.adv_open = not self.adv_open
        self.adv_link.config(text=("▾ Nâng cao" if self.adv_open else "▸ Nâng cao"))
        (self.adv.pack(anchor="w", fill="x") if self.adv_open else self.adv.pack_forget())

    def refresh_child(self):
        ok_code = False
        try:
            _, check = parse_install_code(self.code_var.get())
            ok_code = True
            self.code_msg.config(text="✓ Mã đúng định dạng" if check else "⚠ Mã chỉ có 8 ký tự: nên dùng đủ 16 ký tự để xác thực máy bố mẹ", fg=GREEN if check else "#9a6a00")
        except InstallCodeError as e:
            self.code_msg.config(text="" if not self.code_var.get().strip() else str(e), fg=RED if self.code_var.get().strip() else MUTED)
        if self.nextbtn:
            self.nextbtn.config(state="normal" if (ok_code and self.ok_var.get()) else "disabled")

    def start_child(self):
        users = [self.user_var.get().strip()] if self.scope_var.get() == "one" and self.user_var.get().strip() else []
        server, code, pin, ok = self.server_var.get().strip() or None, self.code_var.get(), self.pin_var.get().strip(), self.ok_var.get()
        self.run_task("Đang cài đặt trên máy của con…",
                      lambda pr: core.install_child(self.s, self.p, pr, code, server, users, ok, parent_pin=pin), self.done_child, retry=self.show_child)

    # ------------------------------------------------------------- chạy tác vụ + tiến độ
    def run_task(self, title, fn, on_done, retry=None):
        tk = self.tk
        self.clear()
        self.heading(title, "Vui lòng đợi, đừng tắt máy.")
        self.bar = self.ttk.Progressbar(self.body, length=640, maximum=100, mode="determinate")
        self.bar.pack(anchor="w", pady=10)
        self.status = self.label(self.body, "Bắt đầu…", 11, wrap=650)
        self.status.pack(anchor="w")

        def progress(pct, text):
            self.q.put(("p", pct, text))

        def work():
            try:
                self.q.put(("ok", fn(progress)))
            except InstallError as e:
                self.q.put(("err", str(e)))
            except Exception as e:  # lỗi không lường trước: ghi nhật ký, báo dễ hiểu
                self.log_path.write_text(traceback.format_exc(), encoding="utf-8")
                self.q.put(("err", f"Có lỗi không mong muốn ({type(e).__name__}). Chi tiết đã lưu ở {self.log_path}. Hãy gửi tệp này cho người hỗ trợ."))

        if self.sync:
            work()
        else:
            threading.Thread(target=work, daemon=True).start()
        self.poll(on_done, retry)

    def poll(self, on_done, retry):
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "p":
                    self.bar["value"] = rest[0]
                    self.status.config(text=rest[1])
                elif kind == "ok":
                    return on_done(rest[0])
                else:
                    return self.show_error(rest[0], retry)
        except queue.Empty:
            pass
        self.root.after(100, lambda: self.poll(on_done, retry))

    # ------------------------------------------------------------- kết quả
    def show_error(self, msg, retry=None):
        self.clear()
        self.heading("Chưa cài được")
        self.tk.Label(self.body, text=msg, bg="#fbe7ea", fg="#7a1f2c", font=("Segoe UI", 12), wraplength=620, justify="left", padx=16, pady=14).pack(anchor="w", fill="x")
        self.label(self.body, "Các thay đổi dở dang (nếu có) đã được hoàn tác, máy của bạn vẫn như cũ.", 10, color=MUTED).pack(anchor="w", pady=10)
        self.nav(self.show_welcome, "Thử lại", retry or self.show_welcome)

    def _done(self, title, lines, extra=None):
        self.clear()
        self.label(self.body, "✅", 40, wrap=80).pack(anchor="w")
        self.heading(title)
        for l in lines:
            self.label(self.body, l, 11, wrap=650).pack(anchor="w", pady=3)
        if extra:
            extra(self.body)
        self.button(self.footer, "Đóng", self.root.destroy).pack(side="right")

    def done_parent(self, info):
        def extra(b):
            self.label(b, "Địa chỉ cho điện thoại / máy khác trong nhà:", 10, color=MUTED).pack(anchor="w", pady=(14, 2))
            self.tk.Label(b, text=info["lan_url"], bg=CARD, font=("Consolas", 14, "bold"), padx=12, pady=8, relief="solid", bd=1).pack(anchor="w")
            self.label(b, BROWSER_NOTE, 9, color=MUTED, wrap=650).pack(anchor="w", pady=(6, 0))
            if info.get("public_networks"):
                self.label(b, f"⚠ Mạng “{', '.join(info['public_networks'])}” đang ở chế độ Công cộng (Public) nên máy của con sẽ không tìm thấy "
                              "máy này. Vào Settings → Network & internet → Wi-Fi/Ethernet → chọn “Private network”.", 10, color=RED, wrap=650
                           ).pack(anchor="w", pady=(10, 0))
            row = self.tk.Frame(b, bg=BG)
            row.pack(anchor="w", pady=14)
            self.button(row, "Mở bảng điều khiển", lambda: self.s.open_url(info["local_url"])).pack(side="left")
            self.button(row, "Sao chép địa chỉ", lambda: (self.root.clipboard_clear(), self.root.clipboard_append(info["lan_url"])), primary=False).pack(side="left", padx=10)
        self._done("Bảng điều khiển đã sẵn sàng", ["Bước tiếp theo: mở bảng điều khiển → tạo tài khoản → thêm con → “Tạo mã cài đặt”.",
                   "Rồi chạy OGK-Setup.exe trên máy của con và chọn “Máy của con”."], extra)

    def done_child(self, info):
        self._done(f"Đã cài xong cho {info['child']}", ["Biểu tượng chiếc lá xanh sẽ hiện ở góc phải thanh taskbar khi con đăng nhập.",
                   "Từ giờ bố mẹ có thể xem và đặt giới hạn từ bảng điều khiển.",
                   "Gỡ cài đặt bất cứ lúc nào ở Settings → Apps → Open Guardian Kids (cần quyền quản trị)."])

    # ------------------------------------------------------------- gỡ cài đặt
    def show_uninstall(self):
        self.clear()
        self.heading("Gỡ Open Guardian Kids?", "Việc này sẽ:")
        for t in ("Dừng và xóa các dịch vụ của Open Guardian Kids", "Trả lại cài đặt mạng (DNS) như ban đầu", "Xóa chương trình và lối tắt"):
            self.label(self.body, "•  " + t, 11).pack(anchor="w", pady=2)
        self.keep = self.bv()
        self.check("Giữ lại dữ liệu (báo cáo, cài đặt) để dùng lại sau", self.keep).pack(anchor="w", pady=14)
        self.nav(self.root.destroy, "Gỡ cài đặt", lambda: self.run_task("Đang gỡ cài đặt…", lambda pr: core.uninstall(self.s, self.p, pr, self.keep.get()),
                                                                          lambda _: self._done("Đã gỡ Open Guardian Kids", ["Cảm ơn bạn đã dùng."])))


# ====================================================================== dòng lệnh / cài im lặng
def silent(args) -> int:
    s, p = System(), Paths.from_env()
    pr = lambda pct, text: print(f"[{pct:3d}%] {text}", flush=True)
    try:
        if args.mode == "parent":
            info = core.install_server(s, p, pr)
            print("Bảng điều khiển:", info["lan_url"])
        elif args.mode == "child":
            info = core.install_child(s, p, pr, args.code, args.server, [u for u in (args.users or "").split(",") if u], accept=args.accept, parent_pin=args.parent_pin or "")
            print("Đã cài cho", info["child"])
        elif args.mode == "uninstall":
            core.uninstall(s, p, pr, args.keep_data)
        else:
            print("Cài im lặng hỗ trợ: --mode parent | child | uninstall")
            return 2
        return 0
    except InstallError as e:
        print("LỖI:", e, file=sys.stderr)
        return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="OGK-Setup", description="Trình cài đặt Open Guardian Kids")
    ap.add_argument("--silent", action="store_true", help="Cài không giao diện (dành cho IT)")
    ap.add_argument("--mode", choices=["parent", "child", "uninstall"])
    ap.add_argument("--code", default="", help="Mã cài đặt 16 ký tự")
    ap.add_argument("--parent-pin", default="", help="Mã PIN phụ huynh để tắt nhanh trên máy con")
    ap.add_argument("--server", help="Địa chỉ máy bố mẹ (mặc định: tự tìm)")
    ap.add_argument("--users", help="Chỉ giới hạn các tài khoản Windows này (phân cách bằng dấu phẩy)")
    ap.add_argument("--accept", action="store_true", help="Xác nhận bạn là cha/mẹ/người giám hộ và đồng ý")
    ap.add_argument("--keep-data", action="store_true")
    ap.add_argument("--uninstall", action="store_true", help="Mở trình gỡ cài đặt")
    args = ap.parse_args(argv)
    if args.silent:
        return silent(args)
    import tkinter as tk
    root = tk.Tk()
    w = Wizard(root)
    if args.uninstall:
        w.show_uninstall()
    root.mainloop()
    return 0
````

## File: tests/__init__.py
````python

````

## File: tests/fake_system.py
````python
"""Hệ thống giả cho test trình cài đặt: ghi lại lệnh/registry; `sc start OpenGuardKidsServer` chạy server thật trong luồng."""
import threading
from pathlib import Path

from installer.core import SERVICE_SERVER, Paths
from installer.system import System
from tests.live import free_port


class FakeSystem(System):
    def __init__(self, tmp: Path, admin=True, current="Me", users=("Me", "Bin"), fail_create=False, with_own_exe=False):
        self.tmp, self.admin, self.current, self.users, self.fail_create = tmp, admin, current, list(users), fail_create
        self.commands: list[list[str]] = []
        self.running: set[str] = set()
        self.regs: dict = {}
        self.deleted_keys: list = []
        self.deleted_values: list = []
        self.secured: list = []
        self.delayed_delete: list = []
        self.stop_evt = threading.Event()
        self.threads: list = []
        payload = tmp / "payload"
        (payload / "_internal").mkdir(parents=True)
        (payload / "ogk.exe").write_text("fake-exe")
        (payload / "_internal" / "lib.dll").write_text("x")
        self._payload = payload
        self._own = None
        if with_own_exe:
            self._own = tmp / "OGK-Setup.exe"
            self._own.write_bytes(b"MZ-setup")
        self.paths = Paths(tmp / "PF" / "OpenGuardKids", tmp / "PD" / "Server", tmp / "PD" / "Agent", tmp / "Public",
                           tmp / "StartMenu", port=free_port(), discovery_port=free_port())

    # --- giả lập
    def is_admin(self): return self.admin
    def sleep(self, seconds): pass

    def run(self, args, timeout=90):
        self.commands.append([str(a) for a in args])
        if args[:2] == ["sc.exe", "query"]:
            return 0, "STATE : 4 RUNNING" if args[2] in self.running else "STATE : 1 STOPPED"
        if args[:2] == ["sc.exe", "stop"]:
            self.running.discard(args[2])
        if args[:2] == ["sc.exe", "start"]:
            self.running.add(args[2])
        if args[:2] == ["sc.exe", "create"] and self.fail_create:
            return 5, "Access is denied."
        if args[:3] == ["sc.exe", "start", SERVICE_SERVER]:
            from server.runner import run
            t = threading.Thread(target=run, args=(self.paths.server_data,), daemon=True,
                                 kwargs=dict(host="127.0.0.1", port=self.paths.port, stop_event=self.stop_evt, discovery_port=self.paths.discovery_port))
            t.start()
            self.threads.append(t)
        return 0, ""

    def has(self, *prefix):
        return any(c[:len(prefix)] == list(prefix) for c in self.commands)

    def reg_set(self, key, name, value, kind="SZ"): self.regs[(key, name)] = value
    def reg_delete_value(self, key, name): self.deleted_values.append((key, name)); self.regs.pop((key, name), None)
    def reg_delete_key(self, key):
        self.deleted_keys.append(key)
        for k in [k for k in self.regs if k[0] == key]:
            self.regs.pop(k)
    def secure_dir(self, p, users_read): self.secured.append((Path(p), users_read))
    def delete_later(self, p): self.delayed_delete.append(Path(p))
    def payload_dir(self): return self._payload
    def own_exe(self): return self._own
    def local_users(self): return self.users
    def current_user(self): return self.current

    def shutdown(self):
        self.stop_evt.set()
        for t in self.threads:
            t.join(10)
````

## File: tests/test_installer_core.py
````python
import pytest
import requests

from agent.config import AgentConfig
from common.installcode import fingerprint_check, parse_install_code
from installer.core import (RUN_KEY, SERVICE_AGENT, SERVICE_SERVER, UNINSTALL_KEY, InstallError, copy_program, install_child, install_server,
                            public_networks, uninstall)
from tests.fake_system import FakeSystem

CHILD = {"parent_name": "Mẹ Bin", "email": "me@example.com", "password": "Mat-khau-du-manh-1", "child_name": "Bin", "child_age": 8, "consent": True}


@pytest.fixture
def parent_pc(tmp_path, monkeypatch):
    monkeypatch.delenv("OGK_HOME", raising=False)
    s = FakeSystem(tmp_path / "parent", with_own_exe=True)
    msgs = []
    info = install_server(s, s.paths, lambda pct, t: msgs.append((pct, t)))
    yield s, info, msgs
    s.shutdown()


def child_code(s):
    r = requests.post(f"https://127.0.0.1:{s.paths.port}/api/setup/local", json=CHILD, verify=False, timeout=10)
    assert r.status_code == 200, r.text
    return r.json()["install_code"]


def test_install_server_does_everything_automatically(parent_pc):
    s, info, msgs = parent_pc
    p = s.paths
    assert msgs[0][0] <= 10 and msgs[-1] == (100, "Xong!") and [m[0] for m in msgs] == sorted(m[0] for m in msgs)   # tiến độ tăng dần
    assert (p.install_dir / "ogk.exe").exists() and (p.install_dir / "_internal" / "lib.dll").exists()
    assert s.has("netsh", "advfirewall", "firewall", "add", "rule", "name=OGK Server (TCP)", "dir=in", "action=allow", "protocol=TCP", f"localport={p.port}", "profile=private")
    assert any("profile=private" in c and "protocol=UDP" in c for c in s.commands)                  # chỉ mở trên mạng nhà
    assert s.has("certutil", "-addstore", "-f", "Root")
    create = next(c for c in s.commands if c[:2] == ["sc.exe", "create"])
    assert create[2] == SERVICE_SERVER and create[4].endswith('ogk.exe" server-service') and "start=" in create
    assert any(c[:3] == ["sc.exe", "failure", SERVICE_SERVER] and "restart/5000" in c[-1] for c in s.commands)
    assert (p.downloads / "OGK-Setup.exe").read_bytes() == b"MZ-setup"                              # chia sẻ bộ cài cho máy con
    assert "https://localhost" in (p.public_desktop / "Bảng điều khiển OGK.url").read_text(encoding="utf-8")
    assert s.regs[(UNINSTALL_KEY, "UninstallString")].endswith('ogk.exe" uninstall') and (UNINSTALL_KEY, "DisplayName") in s.regs   # có trong Settings → Apps
    assert (p.server_data, False) in s.secured                                                       # thư mục dữ liệu bị khóa quyền
    assert info["local_url"] == f"https://localhost:{p.port}" and len(info["fingerprint"]) == 64
    assert requests.get(f"https://127.0.0.1:{p.port}/healthz", verify=False, timeout=5).json() == {"ok": True}


def test_install_requires_admin_and_changes_nothing(tmp_path):
    s = FakeSystem(tmp_path, admin=False)
    for fn in (lambda: install_server(s, s.paths, lambda *_: None),
               lambda: install_child(s, s.paths, lambda *_: None, "ABCD-2345-AAAA-AAAA", accept=True)):
        with pytest.raises(InstallError, match="quyền quản trị"):
            fn()
    assert not s.paths.install_dir.exists() and s.commands == []


def test_install_server_rolls_back_when_service_cannot_be_created(tmp_path):
    s = FakeSystem(tmp_path, fail_create=True)
    with pytest.raises(InstallError, match="Windows không cho tạo dịch vụ"):
        install_server(s, s.paths, lambda *_: None)
    assert not s.paths.install_dir.exists()                                # không để lại tệp dở dang
    assert s.has("sc.exe", "delete", SERVICE_SERVER)


def test_child_finds_parent_pc_automatically_and_pairs_with_one_code(parent_pc, tmp_path):
    ps, info, _ = parent_pc
    code = child_code(ps)
    cs = FakeSystem(tmp_path / "child")
    cs.paths.discovery_port = ps.paths.discovery_port                          # cùng "mạng LAN" với máy bố mẹ
    msgs = []
    res = install_child(cs, cs.paths, lambda pct, t: msgs.append(t), code, accept=True, allow_insecure=False)
    assert res["child"] == "Bin" and res["server"] == f"https://127.0.0.1:{ps.paths.port}"
    assert any("✓" in m for m in msgs)                                         # báo "đã xác nhận đúng máy của bố mẹ"
    cfg = AgentConfig.load(cs.paths.agent_home)
    assert cfg.device_id and cfg.pin_sha256 == info["fingerprint"] and cfg.monitored_users == []   # tự ghim chứng chỉ đúng
    assert cs.paths.agent_home.joinpath("secrets", "device.bin").exists()
    create = next(c for c in cs.commands if c[:2] == ["sc.exe", "create"])
    assert create[2] == SERVICE_AGENT and create[4].endswith("agent-service")
    assert cs.regs[(RUN_KEY, "OpenGuardKidsTray")].endswith('ogk.exe" tray')   # biểu tượng khay chạy khi đăng nhập
    assert cs.has("sc.exe", "start", SERVICE_AGENT)


def test_wrong_code_is_rejected_before_touching_the_machine(parent_pc, tmp_path):
    ps, info, _ = parent_pc
    code = child_code(ps)
    enroll, check = parse_install_code(code)
    forged = f"{enroll}{fingerprint_check('00' * 32)}"                         # máy giả mạo: mã xác thực chứng chỉ sai
    cs = FakeSystem(tmp_path / "child")
    with pytest.raises(InstallError, match="không khớp"):
        install_child(cs, cs.paths, lambda *_: None, forged, server=f"https://127.0.0.1:{ps.paths.port}", accept=True)
    assert not cs.paths.install_dir.exists() and not any(c[:2] == ["sc.exe", "create"] for c in cs.commands)
    with pytest.raises(InstallError, match="16 ký tự"):
        install_child(cs, cs.paths, lambda *_: None, "ABCD-23", accept=True)
    with pytest.raises(InstallError, match="xác nhận"):
        install_child(cs, cs.paths, lambda *_: None, code, accept=False)
    with pytest.raises(InstallError, match="Không tìm thấy máy của bố mẹ"):
        cs.paths.discovery_port = 1   # không ai trả lời
        install_child(cs, cs.paths, lambda *_: None, code, accept=True)


def test_used_code_gives_friendly_error_and_rolls_back(parent_pc, tmp_path):
    ps, *_ = parent_pc
    code = child_code(ps)
    c1 = FakeSystem(tmp_path / "c1")
    install_child(c1, c1.paths, lambda *_: None, code, server=f"https://127.0.0.1:{ps.paths.port}", accept=True)
    c2 = FakeSystem(tmp_path / "c2")
    with pytest.raises(InstallError, match="đã hết hạn.*tạo mã mới"):
        install_child(c2, c2.paths, lambda *_: None, code, server=f"https://127.0.0.1:{ps.paths.port}", accept=True)
    assert not c2.paths.install_dir.exists()                                    # hoàn tác sạch


def test_uninstall_removes_everything_and_restores_network(tmp_path, monkeypatch):
    monkeypatch.delenv("OGK_HOME", raising=False)
    s = FakeSystem(tmp_path, with_own_exe=True)
    try:
        install_server(s, s.paths, lambda *_: None)
        install_child(s, s.paths, lambda *_: None, child_code(s), server=f"https://127.0.0.1:{s.paths.port}", accept=True, copy_files=False)
    finally:
        s.shutdown()
    s.commands.clear()
    steps = []
    uninstall(s, s.paths, lambda pct, t: steps.append(pct))
    assert steps[-1] == 100
    assert s.has("sc.exe", "delete", SERVICE_AGENT) and s.has("sc.exe", "delete", SERVICE_SERVER)
    assert any(c[1:3] == ["agent", "restore"] for c in s.commands)                   # trả lại DNS gốc trước khi xóa chương trình
    assert s.has("netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK Server (TCP)") and s.has("certutil", "-delstore", "Root")
    assert UNINSTALL_KEY in s.deleted_keys and (RUN_KEY, "OpenGuardKidsTray") in s.deleted_values
    assert not s.paths.agent_home.exists() and not s.paths.server_data.exists()
    assert not (s.paths.public_desktop / "Bảng điều khiển OGK.url").exists() and s.delayed_delete == [s.paths.install_dir]


def test_uninstall_can_keep_data(tmp_path):
    s = FakeSystem(tmp_path)
    s.paths.agent_home.mkdir(parents=True)
    s.paths.server_data.mkdir(parents=True)
    (s.paths.install_dir).mkdir(parents=True)
    (s.paths.install_dir / "ogk.exe").write_text("x")
    uninstall(s, s.paths, lambda *_: None, keep_data=True)
    assert s.paths.agent_home.exists() and s.paths.server_data.exists()


def test_reinstall_stops_old_processes_before_copying_and_retries_locked_files(tmp_path):
    s = FakeSystem(tmp_path)
    s.paths.install_dir.mkdir(parents=True)
    fails = [OSError("[WinError 32] The process cannot access the file because it is being used by another process")]
    real_copy = s.copy_tree

    def flaky_copy(src, dst):
        s.commands.append(["copy"])
        if fails:
            raise fails.pop()
        real_copy(src, dst)
    s.copy_tree = flaky_copy
    copy_program(s, s.paths)
    first_copy = s.commands.index(["copy"])
    before = s.commands[:first_copy]
    assert ["sc.exe", "stop", SERVICE_SERVER] in before and ["sc.exe", "stop", SERVICE_AGENT] in before
    assert any(c[:2] == ["taskkill", "/F"] and "ogk.exe" in c for c in before)
    assert s.commands.count(["copy"]) == 2 and (s.paths.install_dir / "ogk.exe").exists()


def test_copy_gives_friendly_error_when_files_stay_locked(tmp_path):
    s = FakeSystem(tmp_path)
    s.copy_tree = lambda src, dst: (_ for _ in ()).throw(OSError("WinError 32 " + "x" * 5000))
    with pytest.raises(InstallError, match="khởi động lại máy") as e:
        copy_program(s, s.paths, attempts=2)
    assert len(str(e.value)) < 400


def test_reinstalling_child_role_restarts_the_dashboard_on_a_dual_role_pc(tmp_path):
    s = FakeSystem(tmp_path)
    s.paths.install_dir.mkdir(parents=True)
    s.running = {SERVICE_AGENT}
    s.wait_https = lambda url, timeout: True
    copy_program(s, s.paths, SERVICE_SERVER)                                   # cài lại bảng điều khiển: agent của máy con phải chạy lại
    assert SERVICE_AGENT in s.running and SERVICE_SERVER not in s.running
    s.running = {SERVICE_SERVER}
    copy_program(s, s.paths, SERVICE_AGENT)
    assert s.running == {SERVICE_SERVER}


def test_public_network_on_parent_pc_is_reported(tmp_path):
    s = FakeSystem(tmp_path)
    assert public_networks(s) == []
    s.run = lambda args, timeout=90: (0, "Wi-Fi Nha\r\n\r\n")
    assert public_networks(s) == ["Wi-Fi Nha"]
    s.run = lambda args, timeout=90: (1, "Get-NetConnectionProfile: not found")
    assert public_networks(s) == []
````

## File: tests/test_launch.py
````python
import sys

from scripts.launch_ogk import main, resolve


def test_resolve_routes_commands_and_defaults_to_setup():
    assert resolve([]) == ("setup", [])
    assert resolve(["--silent", "--mode", "child"]) == ("setup", ["--silent", "--mode", "child"])
    assert resolve(["uninstall"]) == ("uninstall", [])
    assert resolve(["agent", "hash", "x.exe"]) == ("agent", ["hash", "x.exe"])
    assert resolve(["server-service"]) == ("server-service", [])


def test_agent_hash_command_works_through_single_entry_point(tmp_path, capsys):
    f = tmp_path / "a.exe"
    f.write_bytes(b"abc")
    assert main(["agent", "hash", str(f)]) == 0
    assert capsys.readouterr().out.strip() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert main(["khong-co-lenh"]) == 2


def test_silent_mode_reports_friendly_errors_and_exit_codes(capsys, monkeypatch):
    from installer import wizard
    from installer.system import System
    monkeypatch.setattr(System, "is_admin", lambda self: False)
    assert main(["--silent", "--mode", "child", "--code", "ABCD-2345-AAAA-AAAA", "--accept"]) == 1
    assert "quyền quản trị" in capsys.readouterr().err
    assert main(["--silent"]) == 2


def test_server_runner_starts_without_console(tmp_path, monkeypatch):
    """Windows Service và bản --windowed có sys.stdout = None; uvicorn không được sập vì thế."""
    import socket
    import threading
    import time

    import requests

    from server.runner import run
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    stop, errors = threading.Event(), []

    def target():
        try:
            run(tmp_path, host="127.0.0.1", port=port, https=False, stop_event=stop, discovery_port=0)
        except BaseException as e:
            errors.append(e)
    t = threading.Thread(target=target, daemon=True)
    t.start()
    ok = False
    for _ in range(100):
        if errors:
            break
        try:
            ok = requests.get(f"http://127.0.0.1:{port}/healthz", timeout=1).status_code == 200
            if ok:
                break
        except requests.RequestException:
            time.sleep(0.1)
    stop.set()
    t.join(10)
    assert not errors, errors
    assert ok
````

## File: tests/test_onboarding.py
````python
import socket
import threading
import time
from pathlib import Path

import pytest
import requests

from common.installcode import InstallCodeError, fingerprint_check, make_install_code, parse_install_code
from installer.pairing import PairingError, authenticate_server, broadcast_addresses, discover, fetch_fingerprint, find_server, normalize_server
from server.config import load_settings
from server.discovery import DiscoveryResponder
from server.runner import run
from server.security import ENROLL_ALPHABET
from server.tls import ensure_cert, fingerprint_of_pem
from tests.conftest import Parent
from tests.live import LiveServer, free_port

FP = "ab" * 32


# ------------------------------------------------------------------ mã cài đặt
def test_install_code_roundtrip_and_format():
    code = make_install_code("ABCD2345", FP)
    assert len(code.replace("-", "")) == 16 and code.count("-") == 3 and code.startswith("ABCD-2345-")
    assert parse_install_code(code) == ("ABCD2345", fingerprint_check(FP))
    assert parse_install_code("  abcd 2345  " + code[10:].lower()) == ("ABCD2345", fingerprint_check(FP))   # chịu được chữ thường/khoảng trắng
    assert parse_install_code("abcd2345") == ("ABCD2345", None)
    assert set(fingerprint_check(FP)) <= set(ENROLL_ALPHABET)
    assert fingerprint_check("cd" * 32) != fingerprint_check(FP)


@pytest.mark.parametrize("bad,msg", [("", "chưa nhập"), ("ABCD-2345-XXXX-0O1I", "không hợp lệ"), ("ABCD-2345-XX", "16 ký tự")])
def test_install_code_errors_are_friendly_vietnamese(bad, msg):
    with pytest.raises(InstallCodeError, match=msg):
        parse_install_code(bad)


# ------------------------------------------------------------------ chứng chỉ tự động
def test_ensure_cert_creates_once_and_keeps_fingerprint(tmp_path):
    c1, k1, fp1 = ensure_cert(tmp_path / "certs")
    c2, k2, fp2 = ensure_cert(tmp_path / "certs")
    assert fp1 == fp2 == fingerprint_of_pem(c1) and len(fp1) == 64 and k1.exists()      # mã ghim không đổi giữa các lần chạy
    from cryptography import x509
    san = x509.load_pem_x509_certificate(c1.read_bytes()).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName) and "127.0.0.1" in [str(i) for i in san.get_values_for_type(x509.IPAddress)]


# ------------------------------------------------------------------ chạy server "tự lo mọi thứ" + tìm trong LAN
def test_runner_boots_https_with_autocert_and_is_discoverable(tmp_path):
    port, dport, stop = free_port(), free_port(), threading.Event()
    t = threading.Thread(target=run, args=(tmp_path / "data",), kwargs=dict(host="127.0.0.1", port=port, stop_event=stop, discovery_port=dport), daemon=True)
    t.start()
    try:
        for _ in range(100):
            try:
                fp = fetch_fingerprint("127.0.0.1", port, timeout=0.5)
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("server không lên")
        assert fp == fingerprint_of_pem(tmp_path / "data" / "certs" / "server.pem")
        assert requests.get(f"https://127.0.0.1:{port}/healthz", verify=False, timeout=3).json() == {"ok": True}
        found = discover(timeout=1.5, port=dport, targets=[("127.0.0.1", dport)])
        assert found and found[0]["url"] == f"https://127.0.0.1:{port}"
        # mã cài đặt xác thực đúng máy chủ này
        scheme, host, p = normalize_server(found[0]["url"])
        check = fingerprint_check(fp)
        assert authenticate_server(scheme, host, p, check) == fp
        assert find_server(check, found) == (found[0]["url"], fp)
        with pytest.raises(PairingError, match="không khớp"):
            authenticate_server(scheme, host, p, "AAAAAAAA")                                  # mã sai/máy giả mạo -> từ chối
        with pytest.raises(PairingError, match="không khớp"):                                 # có máy trả lời nhưng sai mã: báo đúng lý do
            find_server("AAAAAAAA", found)
        assert find_server(check, []) is None
        with pytest.raises(PairingError, match="thiếu phần xác thực"):
            authenticate_server(scheme, host, p, None)
    finally:
        stop.set()
        t.join(10)


def test_pairing_errors_when_server_unreachable_or_bad_address():
    with pytest.raises(PairingError, match="Không kết nối được"):
        authenticate_server("https", "127.0.0.1", free_port(), "AAAAAAAA")
    with pytest.raises(PairingError, match="chưa nhập"):
        normalize_server("  ")
    assert normalize_server("192.168.1.10") == ("https", "192.168.1.10", 8443)
    assert normalize_server("https://may-bo-me:9000") == ("https", "may-bo-me", 9000)
    with pytest.raises(PairingError, match="https"):
        authenticate_server("http", "192.168.1.10", 8000, None)
    assert discover(timeout=0.4, port=free_port(), targets=[("127.0.0.1", free_port())]) == []


def test_discovery_ignores_unknown_packets():
    r = DiscoveryResponder(8443, port=0, bind="127.0.0.1")
    r.start()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.6)
        s.sendto(b"hello", ("127.0.0.1", r.port))
        with pytest.raises(socket.timeout):
            s.recv(100)
    finally:
        r.stop()


# ------------------------------------------------------------------ API cho phụ huynh/người mới
def _live(tmp_path, **kw):
    s = load_settings(db_url=f"sqlite:///{tmp_path / 's.db'}", master_key=b"k" * 32, cookie_secure=False, data_dir=tmp_path, **kw)
    return LiveServer(s).start()


def test_enroll_code_returns_install_code_with_cert_check(tmp_path):
    live = _live(tmp_path, cert_fingerprint=FP)
    p = Parent(live.app)
    try:
        cid = p.add_child()
        r = p.post(f"/api/parent/children/{cid}/enroll-code?consent=true").json()
        enroll, check = parse_install_code(r["install_code"])
        assert enroll == r["code"] and check == fingerprint_check(FP)
    finally:
        p.c.__exit__(None, None, None)
        live.stop()


def test_local_setup_only_from_loopback_and_only_once(tmp_path):
    live = _live(tmp_path, cert_fingerprint=FP)
    body = {"parent_name": "Mẹ Bin", "email": "me@example.com", "password": "Mat-khau-du-manh-1", "child_name": "Bin", "child_age": 8, "consent": True}
    url = f"{live.url}/api/setup/local"
    try:
        assert requests.post(url, json={**body, "consent": False}, timeout=5).status_code == 422
        assert requests.post(url, json={**body, "password": "ngan"}, timeout=5).status_code == 422
        r = requests.post(url, json=body, timeout=5)
        assert r.status_code == 200 and parse_install_code(r.json()["install_code"])[1] == fingerprint_check(FP)
        assert requests.post(url, json=body, timeout=5).status_code == 409                    # đã thiết lập: đóng cửa
    finally:
        live.stop()


def test_local_setup_rejects_remote_host(tmp_path):
    from fastapi.testclient import TestClient
    s = load_settings(db_url=f"sqlite:///{tmp_path / 's.db'}", master_key=b"k" * 32, cookie_secure=False)
    from server.main import create_app
    with TestClient(create_app(s)) as tc:   # TestClient báo host = "testclient", tức là không phải máy chủ local
        r = tc.post("/api/setup/local", json={"parent_name": "A", "email": "a@b.co", "password": "Mat-khau-du-manh-1", "child_name": "B", "consent": True})
        assert r.status_code == 403


def test_download_route_serves_installer_when_available(tmp_path):
    live = _live(tmp_path)
    try:
        assert requests.get(f"{live.url}/download/OGK-Setup.exe", timeout=5).status_code == 404
        (tmp_path / "downloads").mkdir()
        (tmp_path / "downloads" / "OGK-Setup.exe").write_bytes(b"MZ-fake")
        r = requests.get(f"{live.url}/download/OGK-Setup.exe", timeout=5)
        assert r.status_code == 200 and r.content == b"MZ-fake"
    finally:
        live.stop()


def test_discovery_also_targets_each_network_cards_broadcast_address():
    addrs = broadcast_addresses()
    assert all(not a.startswith("127.") and a.count(".") == 3 for a in addrs)
````

## File: tests/test_wizard_gui.py
````python
"""Kiểm thử giao diện trình cài đặt bằng tkinter thật. Cần màn hình: chạy `xvfb-run -a pytest tests/test_wizard_gui.py` trên Linux."""
import gc
import os

import pytest

tk = pytest.importorskip("tkinter")

from installer.wizard import Wizard  # noqa: E402
from tests.fake_system import FakeSystem  # noqa: E402
from tests.test_installer_core import child_code, parent_pc  # noqa: E402,F401  (dùng lại fixture máy bố mẹ chạy server thật)


@pytest.fixture
def root():
    """Tkinter không an toàn với đa luồng: nếu rác (biến/cửa sổ Tk) bị thu gom từ luồng của server trong test thì Tcl abort().
    Nên tắt GC khi cửa sổ còn sống và dọn ở luồng chính. (Ngoài đời thật server chạy ở tiến trình khác.)"""
    gc.disable()
    try:
        r = tk.Tk()
    except tk.TclError:
        gc.enable()
        pytest.skip("không có màn hình (DISPLAY)")
    yield r
    r.destroy()
    gc.enable()
    gc.collect()


def widgets(w, kind):
    out, stack = [], list(w.body.winfo_children()) + list(w.footer.winfo_children())
    while stack:
        x = stack.pop()
        if x.winfo_class() == kind:
            out.append(x)
        stack.extend(x.winfo_children())
    return out


def texts(w):
    return " | ".join(x.cget("text") for x in widgets(w, "Label") + widgets(w, "Button") + widgets(w, "Checkbutton"))


def button(w, label):
    return next(b for b in widgets(w, "Button") if label in b.cget("text"))


def shot(root, name):
    if not os.environ.get("OGK_SHOTS"):
        return
    from PIL import ImageGrab
    root.update()
    x, y = root.winfo_rootx(), root.winfo_rooty()
    ImageGrab.grab(bbox=(x, y, x + root.winfo_width(), y + root.winfo_height())).save(f"{os.environ['OGK_SHOTS']}/{name}.png")


def test_welcome_offers_two_plain_language_choices(root, tmp_path):
    w = Wizard(root, FakeSystem(tmp_path), sync=True)
    t = texts(w)
    assert "Máy của bố mẹ" in t and "Máy của con" in t and "Cả nhà chỉ có một máy tính" not in t and "KHÔNG chụp màn hình" in t
    shot(root, "1_welcome")


def test_child_page_validates_code_and_consent_before_enabling_install(root, tmp_path):
    w = Wizard(root, FakeSystem(tmp_path), sync=True)
    w.show_child()
    assert str(w.nextbtn["state"]) == "disabled"
    w.code_var.set("ABC")
    assert "16 ký tự" in w.code_msg.cget("text") and str(w.nextbtn["state"]) == "disabled"
    w.code_var.set("ABCD-2345-0O1I-XXXX")
    assert "không hợp lệ" in w.code_msg.cget("text")
    w.code_var.set("ABCD-2345-XYZ2-3456")
    assert "✓" in w.code_msg.cget("text") and str(w.nextbtn["state"]) == "disabled"      # chưa tích đồng ý
    w.ok_var.set(True); w.refresh_child()
    assert str(w.nextbtn["state"]) == "normal"
    w.toggle_advanced()
    assert "Địa chỉ máy của bố mẹ" in texts(w) and "Chỉ tài khoản" in "".join(x.cget("text") for x in widgets(w, "Radiobutton"))
    shot(root, "2_child")


def test_child_flow_installs_with_one_code(root, parent_pc, tmp_path):
    ps, info, _ = parent_pc
    cs = FakeSystem(tmp_path / "child")
    cs.paths.discovery_port = ps.paths.discovery_port
    w = Wizard(root, cs, cs.paths, sync=True)
    w.show_child()
    w.code_var.set(child_code(ps)); w.ok_var.set(True); w.refresh_child()
    button(w, "Cài đặt").invoke()
    assert "Đã cài xong cho Bin" in texts(w) and "chiếc lá xanh" in texts(w)
    assert cs.has("sc.exe", "start", "OpenGuardKids")
    shot(root, "5_done_child")


def test_child_flow_shows_friendly_error_for_forged_server(root, parent_pc, tmp_path):
    ps, *_ = parent_pc
    cs = FakeSystem(tmp_path / "child")
    w = Wizard(root, cs, cs.paths, sync=True)
    w.show_child()
    w.code_var.set("ABCD-2345-AAAA-AAAA"); w.ok_var.set(True); w.server_var.set(f"127.0.0.1:{ps.paths.port}"); w.refresh_child()
    button(w, "Cài đặt").invoke()
    assert "Chưa cài được" in texts(w) and "không khớp" in texts(w) and "hoàn tác" in texts(w)
    assert not cs.paths.install_dir.exists()
    shot(root, "6_error")
    button(w, "Thử lại").invoke()                              # quay lại trang nhập mã
    assert "Mã cài đặt" in texts(w)


def test_parent_flow_shows_address_to_open_on_phone(root, tmp_path, monkeypatch):
    monkeypatch.delenv("OGK_HOME", raising=False)
    s = FakeSystem(tmp_path, with_own_exe=True)
    try:
        w = Wizard(root, s, s.paths, sync=True)
        w.show_parent()
        assert "tự tạo chứng chỉ" in texts(w).lower() or "chứng chỉ" in texts(w)
        shot(root, "3_parent")
        button(w, "Cài đặt").invoke()
        t = texts(w)
        assert "Bảng điều khiển đã sẵn sàng" in t and f":{s.paths.port}" in t and "Nâng cao" in t and "Tạo mã cài đặt" in t
        shot(root, "4_done_parent")
    finally:
        s.shutdown()


def test_uninstall_page_runs_uninstall(root, tmp_path):
    s = FakeSystem(tmp_path)
    s.paths.install_dir.mkdir(parents=True)
    w = Wizard(root, s, s.paths, sync=True)
    w.show_uninstall()
    assert "Trả lại cài đặt mạng" in texts(w)
    button(w, "Gỡ cài đặt").invoke()
    assert "Đã gỡ Open Guardian Kids" in texts(w) and s.has("sc.exe", "delete", "OpenGuardKids")
````

## File: .github/workflows/build-windows.yml
````yaml
name: Build Windows installer
on:
  workflow_dispatch: {}
  push:
    branches: ["main"]
    tags: ["v*"]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: sudo apt-get update && sudo apt-get install -y python3-tk xvfb
      - run: pip install -r requirements-dev.txt
      - run: xvfb-run -a pytest -v --tb=short
  build:
    needs: test
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - uses: actions/setup-node@v4
        with: { node-version: "22" }
      - run: ./scripts/build_windows.ps1
      - uses: actions/upload-artifact@v4
        with:
          name: OGK-Setup
          path: |
            dist/OGK-Setup.exe
            ogk/dist/OGK-Setup.exe
      - if: startsWith(github.ref, 'refs/tags/')
        uses: softprops/action-gh-release@v2
        with:
          files: |
            dist/OGK-Setup.exe
            ogk/dist/OGK-Setup.exe
````

## File: agent/dns_proxy.py
````python
"""DNS proxy cục bộ 127.0.0.1:53 (UDP + TCP).
- Chặn theo tên miền & subdomain (trả 0.0.0.0 cho A, :: cho AAAA, NODATA cho HTTPS/SVCB).
- Cưỡng chế SafeSearch bằng CNAME (Google, Bing, YouTube, DuckDuckGo, Yandex, Brave).
- Bộ nhớ đệm LRU tôn trọng TTL (giảm độ trễ phân giải DNS và giữ chính xác theo dõi tên miền).
- Có fallback DNS dự phòng khi upstream chính gặp lỗi hoặc timeout để không làm đứt mạng máy con.
"""
from __future__ import annotations

import re
import socket
import socketserver
import struct
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from dnslib import A, AAAA, CNAME, QTYPE, RCODE, RR, DNSRecord

SAFESEARCH = [
    (re.compile(r"^(www\.)?google\.(com|[a-z]{2,3}|com?\.[a-z]{2})$"), "forcesafesearch.google.com"),
    (re.compile(r"^(www\.)?bing\.com$"), "strict.bing.com"),
    (re.compile(r"^(www|m)\.youtube\.com$|^youtubei\.googleapis\.com$|^www\.youtube-nocookie\.com$"), "restrictmoderate.youtube.com"),
    (re.compile(r"^(www\.)?duckduckgo\.com$"), "safe.duckduckgo.com"),
    (re.compile(r"^search\.brave\.com$"), "safesearch.brave.com"),
]

NOISE_SUFFIXES = (
    ".arpa", ".local", ".internal", ".lan",
    "windowsupdate.com", "microsoft.com", "msftconnecttest.com", "msftncsi.com",
    "digicert.com", "ocsp.pki.goog", "crl.globalsign.com", "letsencrypt.org",
    "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com",
    "akadns.net", "akamaiedge.net", "cloudfront.net", "fastly.net", "edgekey.net",
)

DEFAULT_FALLBACK_UPSTREAMS = ("9.9.9.9", "8.8.4.4", "1.0.0.1")


def safesearch_target(host: str) -> str | None:
    for rx, target in SAFESEARCH:
        if rx.match(host):
            return target
    return None


def is_noise_domain(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h == s.lstrip(".") or h.endswith(s) for s in NOISE_SUFFIXES)


def _split(up: str):
    host, _, port = up.partition(":")
    return host, int(port) if port else 53


class _DnsCache:
    def __init__(self, maxsize: int = 1024):
        self.maxsize = maxsize
        self._data: OrderedDict[tuple[str, str], tuple[float, bytes]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, str], txid: int) -> bytes | None:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if not item:
                return None
            exp, payload = item
            if now >= exp:
                self._data.pop(key, None)
                return None
            self._data.move_to_end(key)
            return struct.pack("!H", txid) + payload[2:]

    def put(self, key: tuple[str, str], resp: bytes, ttl: int):
        if ttl <= 0 or len(resp) < 12:
            return
        exp = time.monotonic() + min(ttl, 300)
        with self._lock:
            self._data[key] = (exp, resp)
            self._data.move_to_end(key)
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)

    def clear(self):
        with self._lock:
            self._data.clear()


class DnsProxy:
    def __init__(self, domain_filter, upstreams, host="127.0.0.1", port=53, get_policy=lambda: None,
                 on_block=lambda v, q: None, on_query=lambda q: None, timeout=2.5,
                 fallback_upstreams=DEFAULT_FALLBACK_UPSTREAMS):
        self.filter = domain_filter
        merged = list(upstreams or [])
        for fb in (fallback_upstreams or ()):
            if fb and fb not in merged:
                merged.append(fb)
        self.upstreams = merged
        self.host, self.port, self.timeout = host, port, timeout
        self._policy, self.on_block, self.on_query = get_policy, on_block, on_query
        self._sock = self._tcp = None
        self._stop = threading.Event()
        self._pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="dns")
        self._cache = _DnsCache(1024)
        self.running = False

    def flush_cache(self):
        self._cache.clear()

    def handle(self, data: bytes) -> bytes | None:
        try:
            req = DNSRecord.parse(data)
            q = req.q
        except Exception:
            return None
        qname = str(q.qname).rstrip(".").lower()
        qtype = QTYPE[q.qtype]
        v = self.filter.check(qname)
        if v.blocked:
            try:
                self.on_block(v, qname)
            except Exception:
                pass
            reply = req.reply()
            if qtype == "A":
                reply.add_answer(RR(q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=15))
            elif qtype == "AAAA":
                reply.add_answer(RR(q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=15))
            elif qtype in ("HTTPS", "SVCB"):
                pass
            return reply.pack()

        pol = self._policy()
        if pol is not None and pol.safesearch and qtype in ("A", "AAAA", "HTTPS", "SVCB") and v.code != "exempt":
            target = safesearch_target(qname)
            if target:
                if qtype in ("HTTPS", "SVCB"):
                    return req.reply().pack()
                return self._safesearch_reply(req, target, q.qtype)

        if not is_noise_domain(qname):
            try:
                self.on_query(qname)
            except Exception:
                pass

        cache_key = (qname, qtype)
        cached = self._cache.get(cache_key, req.header.id)
        if cached is not None:
            return cached

        resp = self.forward(data)
        try:
            parsed = DNSRecord.parse(resp)
            if parsed.header.rcode == RCODE.NOERROR and parsed.rr:
                min_ttl = min((rr.ttl for rr in parsed.rr), default=0)
                if min_ttl > 0:
                    self._cache.put(cache_key, resp, min_ttl)
        except Exception:
            pass
        return resp

    def _safesearch_reply(self, req, target: str, qtype: int) -> bytes:
        reply = req.reply()
        reply.add_answer(RR(req.q.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
        raw = self.forward(DNSRecord.question(target, QTYPE[qtype]).pack())
        try:
            for rr in DNSRecord.parse(raw).rr:
                if rr.rtype in (QTYPE.A, QTYPE.AAAA):
                    reply.add_answer(RR(target, rr.rtype, rdata=rr.rdata, ttl=min(rr.ttl, 300)))
        except Exception:
            reply.header.rcode = RCODE.SERVFAIL
        return reply.pack()

    def forward(self, data: bytes) -> bytes:
        for up in self.upstreams:
            host, port = _split(up)
            # Chỉ bỏ qua chính proxy này (tránh vòng lặp). Resolver cục bộ khác cổng (vd. 127.0.0.53) vẫn hợp lệ.
            if host in ("127.0.0.1", "::1", "localhost") and port == self.port:
                continue
            try:
                fam = socket.AF_INET6 if ":" in host else socket.AF_INET
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.timeout)
                    s.sendto(data, (host, port))
                    resp, _ = s.recvfrom(4096)
                if len(resp) > 2 and resp[2] & 0x02:
                    full = self._forward_tcp(data, host, port)
                    if full:
                        return full
                return resp
            except OSError:
                full = self._forward_tcp(data, host, port)
                if full:
                    return full
                continue
        try:
            return self._servfail(data)
        except Exception:
            return b""

    @staticmethod
    def _servfail(data: bytes) -> bytes:
        r = DNSRecord.parse(data).reply()
        r.header.rcode = RCODE.SERVFAIL
        return r.pack()

    def _forward_tcp(self, data, host, port):
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as s:
                s.sendall(struct.pack("!H", len(data)) + data)
                n = struct.unpack("!H", self._recvn(s, 2))[0]
                return self._recvn(s, n)
        except OSError:
            return None

    @staticmethod
    def _recvn(s, n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise OSError("closed")
            buf += chunk
        return buf

    def start(self):
        fam = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        self._sock = socket.socket(fam, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.settimeout(0.5)
        threading.Thread(target=self._udp_loop, name="dns-udp", daemon=True).start()
        proxy = self

        class TcpHandler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    n = struct.unpack("!H", proxy._recvn(self.request, 2))[0]
                    out = proxy.handle(proxy._recvn(self.request, n))
                    if out:
                        self.request.sendall(struct.pack("!H", len(out)) + out)
                except OSError:
                    pass

        class _TcpSrv(socketserver.ThreadingTCPServer):
            address_family = fam
            allow_reuse_address = True

        try:
            self._tcp = _TcpSrv((self.host, self.port), TcpHandler)
            self._tcp.daemon_threads = True
            threading.Thread(target=self._tcp.serve_forever, name="dns-tcp", daemon=True).start()
        except OSError:
            self._tcp = None
        self.running = True

    def _udp_loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self._pool.submit(self._serve, data, addr)

    def _serve(self, data, addr):
        out = self.handle(data)
        if out:
            try:
                self._sock.sendto(out, addr)
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        self.running = False
        for s in (self._sock,):
            try:
                s and s.close()
            except OSError:
                pass
        if self._tcp:
            self._tcp.shutdown()
            self._tcp.server_close()
        self._pool.shutdown(wait=False, cancel_futures=True)
````

## File: agent/process_guard.py
````python
"""Giám sát tiến trình mỗi giây:
- Đối chiếu TÊN + SHA-256 tệp thực thi (đổi tên file vẫn bị phát hiện).
- Nhận diện tên hiển thị thân thiện (friendly_name) và tự động phân nhóm ứng dụng.
- Kết thúc cả cây tiến trình con (launcher -> game) khi chặn để tránh mở lại ngay lập tức.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

import psutil

from common.schema import friendly_app_name

PROTECTED_NAMES = frozenset({
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "taskmgr.exe", "conhost.exe", "runtimebroker.exe",
    "sihost.exe", "ctfmon.exe", "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "ogk.exe", "ogk-service.exe", "ogk-tray.exe", "systemd", "init",
})
MAX_HASH_BYTES = 1 << 30
_SYSTEM_ROOTS = [r.lower() for r in (os.environ.get("SystemRoot"), os.environ.get("windir")) if r]


@dataclass
class ProcInfo:
    pid: int
    name: str
    exe: str | None
    create_time: float = 0.0


@dataclass
class Violation:
    pid: int
    name: str
    sha256: str | None
    reason: str          # blocklist | allowlist | group_budget
    group: str | None
    killed: bool = False
    display_name: str = ""


def sha256_file(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def default_source():
    for p in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        try:
            i = p.info
            yield ProcInfo(i["pid"], (i["name"] or "").lower(), i.get("exe"), i.get("create_time") or 0.0)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def default_killer(pid: int) -> bool:
    """Kết thúc tiến trình vi phạm cùng toàn bộ tiến trình con của nó."""
    try:
        p = psutil.Process(pid)
        children = []
        try:
            children = p.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        for child in children:
            try:
                if (child.name() or "").lower() not in PROTECTED_NAMES:
                    child.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        p.kill()  # Windows: TerminateProcess
        p.wait(timeout=3)
        return True
    except psutil.TimeoutExpired:
        return False
    except psutil.NoSuchProcess:
        return True
    except psutil.AccessDenied:
        return False


class ProcessGuard:
    def __init__(self, get_policy, group_exhausted=lambda g: False, is_suspended=lambda: False,
                 source=default_source, killer=default_killer, hasher=sha256_file):
        self._policy, self._exhausted, self._suspended = get_policy, group_exhausted, is_suspended
        self._source, self._killer, self._hasher = source, killer, hasher
        self._hash_cache: dict = {}
        self._handled: set = set()
        self._own_pid = os.getpid()

    def _hash(self, exe: str | None):
        if not exe:
            return None
        try:
            st = os.stat(exe)
        except OSError:
            return None
        key = (exe, st.st_mtime_ns, st.st_size)
        if key not in self._hash_cache:
            if len(self._hash_cache) > 2000:
                self._hash_cache.clear()
            self._hash_cache[key] = self._hasher(exe)
        return self._hash_cache[key]

    @staticmethod
    def _match(entries, name, sha):
        for e in entries:
            if (e.get("sha256") and sha and e["sha256"] == sha) or (e.get("name") and e["name"] == name):
                return e
        return None

    def _is_system_path(self, exe):
        e = (exe or "").lower()
        return any(e.startswith(r) for r in _SYSTEM_ROOTS)

    def scan(self) -> list[Violation]:
        p = self._policy()
        if p is None or self._suspended():
            return []
        need_hash = any(e.get("sha256") for e in p.app_blocked + p.app_allowed)
        out: list[Violation] = []
        live = set()
        for pr in self._source():
            if pr.pid <= 4 or pr.pid == self._own_pid or pr.name in PROTECTED_NAMES:
                continue
            ident = (pr.pid, pr.create_time)
            live.add(ident)
            if ident in self._handled:
                continue
            sha = self._hash(pr.exe) if need_hash and not self._is_system_path(pr.exe) else None
            reason = group = None
            if p.app_mode == "allowlist":
                if not self._is_system_path(pr.exe) and not self._match(p.app_allowed, pr.name, sha):
                    reason = "allowlist"
            else:
                e = self._match(p.app_blocked, pr.name, sha)
                if e:
                    reason, group = "blocklist", p.app_group(pr.name, e)
            if reason is None:
                g = p.app_group(pr.name)
                if g and self._exhausted(g):
                    reason, group = "group_budget", g
            if reason:
                v = Violation(
                    pr.pid,
                    pr.name,
                    sha,
                    reason,
                    group or p.app_group(pr.name),
                    display_name=friendly_app_name(pr.name),
                )
                v.killed = self._killer(pr.pid)
                if v.killed:
                    self._handled.add(ident)
                out.append(v)
        self._handled &= live
        return out
````

## File: server/routers/agent_api.py
````python
"""API cho Agent trên máy trẻ: ghép đôi, token, heartbeat, chính sách, sự kiện, yêu cầu, nhiệm vụ thưởng giờ, WebSocket."""
from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from common.schema import EVENT_TYPES, REQUEST_KINDS, is_valid_subject

from .. import services
from ..deps import client_ip, current_device, get_db
from ..models import (AuditLog, Child, ChildRequest, ChildTask, Command, DailyUsage, Device, EnrollCode, Event, now)
from ..security import decode_access_token, make_access_token, new_token, sha256hex

router = APIRouter()


def _notify_web(app, db: Session, child_id: int, event_type: str, **extra):
    hub = getattr(app.state, "parent_hub", None)
    if hub is None:
        return
    child = db.get(Child, child_id)
    if child is None:
        return
    hub.notify({"type": event_type, "child_id": child_id, "child_name": child.name, "ts": now(), **extra},
               parent_id=child.parent_id, child_id=child_id)


class EnrollIn(BaseModel):
    code: str = Field(min_length=8, max_length=8)
    fingerprint: str = Field(max_length=200)
    device_name: str = Field(default="", max_length=100)
    agent_version: str = Field(default="", max_length=20)


class RefreshIn(BaseModel):
    device_id: str
    refresh_token: str


class HeartbeatIn(BaseModel):
    policy_version: int = 0
    day: str = Field(max_length=10)
    used_today_sec: int = Field(ge=0, le=86400 * 2)
    remaining_sec: int = Field(default=0, ge=-86400, le=86400 * 400)
    group_usage: dict[str, int] = {}
    state: str = Field(default="ok", max_length=12)
    ui_ok: bool = True
    agent_version: str = Field(default="", max_length=20)


class EventIn(BaseModel):
    idem_key: str = Field(min_length=8, max_length=36)
    ts: int
    type: str
    subject: str = Field(default="", max_length=120)
    duration_sec: int = Field(default=0, ge=0, le=86400)
    policy_id: int = 0


class EventsIn(BaseModel):
    events: list[EventIn] = Field(max_length=500)


class RequestIn(BaseModel):
    subject: str = Field(default="", max_length=120)
    minutes: int = Field(default=0, ge=0, le=240)
    message: str = Field(default="", max_length=500)


class TaskSubmitIn(BaseModel):
    note: str = Field(default="", max_length=300)


def _issue_tokens(request: Request, dev: Device) -> dict:
    s = request.app.state.settings
    refresh = new_token(32)
    dev.refresh_hash = sha256hex(refresh)
    return {"access_token": make_access_token(dev.id, s.jwt_secret, s.access_ttl_min), "refresh_token": refresh,
            "expires_in": s.access_ttl_min * 60}


@router.post("/api/v1/enrollment")
def enroll(body: EnrollIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not request.app.state.rl_enroll.allow(ip):
        raise HTTPException(429, "Thử quá nhiều lần. Vui lòng đợi một phút.")
    code_hash = sha256hex(body.code.strip().upper())
    code = db.get(EnrollCode, code_hash)
    if not code or code.used or code.expires_at < now():
        raise HTTPException(400, "Mã ghép đôi không đúng hoặc đã hết hạn (hiệu lực 10 phút).")
    claimed = db.execute(update(EnrollCode).where(EnrollCode.code_hash == code_hash, EnrollCode.used == False)  # noqa: E712
                         .values(used=True)).rowcount
    if claimed != 1:  # đã có yêu cầu khác dùng mã này trước
        db.rollback()
        raise HTTPException(400, "Mã ghép đôi không đúng hoặc đã hết hạn (hiệu lực 10 phút).")
    code.used = True
    dev = Device(id=str(uuid.uuid4()), child_id=code.child_id, name=body.device_name or "Máy của con",
                 fingerprint_hash=sha256hex(body.fingerprint), policy_key=os.urandom(32),
                 consent_by=code.user_id, consent_at=code.consent_at, agent_version=body.agent_version, last_seen=now())
    db.add(dev)
    tokens = _issue_tokens(request, dev)
    child = db.get(Child, code.child_id)
    services.get_policy_row(db, child)
    services.audit(db, f"thiết bị {dev.name}", ip, child.id, "device_enrolled", "device", "", dev.id)
    db.commit()
    _notify_web(request.app, db, child.id, "device_enrolled", device_id=dev.id)
    return {"device_id": dev.id, "child_name": child.name, "child_id": child.id, "server_time": now(),
            "policy_key": base64.b64encode(dev.policy_key).decode(), **tokens}


@router.post("/api/v1/token/refresh")
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    dev = db.get(Device, body.device_id)
    if (not dev or dev.status != "active" or not dev.refresh_hash
            or not hmac.compare_digest(dev.refresh_hash, sha256hex(body.refresh_token))):
        raise HTTPException(401, "Refresh token không hợp lệ hoặc thiết bị đã bị gỡ.")
    tokens = _issue_tokens(request, dev)
    db.commit()
    return tokens


@router.post("/api/v1/heartbeat")
def heartbeat(body: HeartbeatIn, request: Request, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    dev.last_seen = now()
    dev.state, dev.ui_ok = body.state, body.ui_ok
    dev.used_today_sec, dev.remaining_sec = body.used_today_sec, body.remaining_sec
    dev.policy_applied = body.policy_version
    if body.agent_version:
        dev.agent_version = body.agent_version
    row = services.get_policy_row(db, db.get(Child, dev.child_id))
    du = db.get(DailyUsage, (dev.id, body.day))
    if du is None:
        du = DailyUsage(device_id=dev.id, day=body.day, child_id=dev.child_id, seconds=0)
        db.add(du)
    du.seconds = max(du.seconds or 0, body.used_today_sec)
    du.groups = json.dumps(body.group_usage)
    cmds = [services.command_frame(c) for c in services.pending_commands(db, dev)]
    db.commit()
    _notify_web(request.app, db, dev.child_id, "device_status", device_id=dev.id, state=dev.state)
    return {"server_time": now(), "policy_version": row.version, "commands": cmds}


@router.get("/api/v1/policy")
def get_policy(request: Request, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    return services.policy_envelope(request.app, db, dev)


@router.post("/api/v1/events/sync")
def events_sync(body: EventsIn, request: Request, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    accepted = dup = rejected = 0
    for e in body.events:
        if e.type not in EVENT_TYPES or (e.subject and not is_valid_subject(e.subject)):
            rejected += 1
            continue
        try:
            with db.begin_nested():
                db.add(Event(idem_key=e.idem_key, ts=e.ts, device_id=dev.id, child_id=dev.child_id, type=e.type,
                             subject=e.subject, duration_sec=e.duration_sec, policy_id=e.policy_id))
            accepted += 1
        except IntegrityError:
            dup += 1
    db.commit()
    if accepted:
        _notify_web(request.app, db, dev.child_id, "activity", accepted=accepted)
    return {"accepted": accepted, "duplicates": dup, "rejected": rejected}


@router.post("/api/v1/requests/{kind}")
def add_request(kind: str, body: RequestIn, request: Request, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    if kind not in REQUEST_KINDS:
        raise HTTPException(404, "Loại yêu cầu không tồn tại.")
    if body.subject and not is_valid_subject(body.subject):
        raise HTTPException(422, "Chỉ nhập tên miền hoặc tên ứng dụng, không nhập URL đầy đủ.")
    if kind == "false-block" and not body.subject:
        raise HTTPException(422, "Cần cho biết mục nào bị chặn nhầm.")
    open_n = db.scalar(select(ChildRequest.id).where(ChildRequest.device_id == dev.id, ChildRequest.status == "pending",
                                                     ChildRequest.created_at > now() - 60))
    if open_n:
        raise HTTPException(429, "Con vừa gửi yêu cầu xong, hãy đợi bố mẹ phản hồi nhé.")
    r = ChildRequest(child_id=dev.child_id, device_id=dev.id, kind=kind, subject=body.subject,
                     minutes=body.minutes or (15 if kind == "add-time" else 0), message=body.message or None)
    db.add(r)
    db.add(Event(idem_key=str(uuid.uuid4()), ts=now(), device_id=dev.id, child_id=dev.child_id, type="unlock_request",
                 subject=body.subject or kind, duration_sec=0, policy_id=dev.policy_applied))
    db.commit()
    _notify_web(request.app, db, dev.child_id, "request_created", request_id=r.id, kind=kind, minutes=r.minutes, subject=r.subject, message=r.message or "")
    return {"id": r.id, "status": r.status}


@router.get("/api/v1/requests")
def my_requests(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    rows = db.scalars(select(ChildRequest).where(ChildRequest.child_id == dev.child_id).order_by(ChildRequest.id.desc()).limit(20))
    return [{"id": r.id, "kind": r.kind, "subject": r.subject, "minutes": r.minutes, "status": r.status,
             "response": r.response, "created_at": r.created_at, "decided_at": r.decided_at} for r in rows]


@router.get("/api/v1/tasks")
def my_tasks(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    rows = db.scalars(select(ChildTask).where(ChildTask.child_id == dev.child_id).order_by(ChildTask.id.desc()).limit(20))
    return [{"id": t.id, "title": t.title, "reward_minutes": t.reward_minutes, "status": t.status,
             "child_note": t.child_note, "created_at": t.created_at} for t in rows]


@router.post("/api/v1/tasks/{tid}/submit")
def submit_task(tid: int, body: TaskSubmitIn, request: Request, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    t = db.get(ChildTask, tid)
    if not t or t.child_id != dev.child_id:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ.")
    if t.status not in ("assigned", "submitted"):
        raise HTTPException(409, "Nhiệm vụ này đã được chốt kết quả.")
    t.status = "submitted"
    t.child_note = body.note.strip()
    t.submitted_at = now()
    db.commit()
    _notify_web(request.app, db, dev.child_id, "task_submitted", task_id=t.id, title=t.title, reward_minutes=t.reward_minutes)
    return {"id": t.id, "status": t.status}


@router.get("/api/v1/audit")
def my_audit(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    """NT5 - trẻ xem được nhật ký thay đổi luật của chính mình."""
    return services_audit(db, dev.child_id)


def services_audit(db: Session, child_id: int, limit: int = 100):
    rows = db.scalars(select(AuditLog).where(AuditLog.child_id == child_id).order_by(AuditLog.id.desc()).limit(limit))
    return [{"ts": a.ts, "actor": a.actor, "ip": a.actor_ip, "action": a.action, "field": a.field,
             "old": a.old_value, "new": a.new_value} for a in rows]


@router.post("/api/v1/commands/{cid}/ack")
def ack(cid: int, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    c = db.get(Command, cid)
    if not c or c.device_id != dev.id:
        raise HTTPException(404, "Không tìm thấy lệnh.")
    c.status, c.acked_at = "acked", now()
    db.commit()
    return {"ok": True}


@router.websocket("/ws/agent/{device_id}")
async def agent_ws(ws: WebSocket, device_id: str):
    app = ws.app
    auth = ws.headers.get("authorization", "")
    dev_id = decode_access_token(auth[7:], app.state.settings.jwt_secret) if auth.lower().startswith("bearer ") else None
    if dev_id != device_id:
        await ws.close(code=4401)
        return

    def _check_and_pending():
        with app.state.SessionLocal() as db:
            dev = db.get(Device, device_id)
            if not dev or dev.status != "active":
                return None
            dev.last_seen = now()
            frames = [services.command_frame(c) for c in services.pending_commands(db, dev)]
            db.commit()
            return frames

    if await run_in_threadpool(_check_and_pending) is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    await app.state.manager.connect(device_id, ws)
    def _ws_notify(online_flag: bool):
        with app.state.SessionLocal() as db:
            dev = db.get(Device, device_id)
            if dev:
                _notify_web(app, db, dev.child_id, "device_status", device_id=device_id, online=online_flag)
    await run_in_threadpool(_ws_notify, True)
    try:
        for f in await run_in_threadpool(_check_and_pending) or []:
            await app.state.manager.send(device_id, f)
        while True:
            msg = await asyncio.wait_for(ws.receive_json(), timeout=75)
            if not isinstance(msg, dict):
                continue
            if "ack" in msg:
                try:
                    ack_id = int(msg["ack"])
                except (TypeError, ValueError):
                    continue
                def _ack(cid=ack_id):
                    with app.state.SessionLocal() as db:
                        c = db.get(Command, cid)
                        if c and c.device_id == device_id:
                            c.status, c.acked_at = "acked", now()
                            db.commit()
                await run_in_threadpool(_ack)
            elif msg.get("ping"):
                await app.state.manager.send(device_id, {"pong": now()})
    except (WebSocketDisconnect, RuntimeError, ValueError, asyncio.TimeoutError):
        pass
    finally:
        app.state.manager.disconnect(device_id, ws)
        try:
            await run_in_threadpool(_ws_notify, False)
        except Exception:
            pass
````

## File: server/__main__.py
````python
import os, sys
os.environ.setdefault("PYTHONUTF8", "1")
for _s in (sys.stdout, sys.stderr):
    if _s and hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
"""python -m server --data-dir ./ogk-data            (khuyến nghị: tự tạo chứng chỉ, mở cổng 8443)
   python -m server [--host 0.0.0.0 --port 8443 --cert certs/server.pem --key certs/server.key | --insecure-http]
   python -m server create-admin EMAIL"""
import argparse
import getpass

import uvicorn

from .config import load_settings
from .main import create_app


def main():
    ap = argparse.ArgumentParser(prog="ogk-server")
    sub = ap.add_subparsers(dest="cmd")
    ca = sub.add_parser("create-admin", help="Tạo tài khoản quản trị")
    ca.add_argument("email")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--insecure-http", action="store_true", help="Chỉ dùng khi phát triển trên máy local (không TLS)")
    ap.add_argument("--data-dir", help="Thư mục dữ liệu; tự tạo chứng chỉ TLS, khóa mã hóa và CSDL trong đó (cách dễ nhất)")
    a = ap.parse_args()
    if a.cmd == "create-admin":
        from .models import User
        from .security import hash_password, password_problem
        s = load_settings()
        app = create_app(s)
        pw = getpass.getpass("Mật khẩu (≥10 ký tự): ")
        if password_problem(pw):
            raise SystemExit(password_problem(pw))
        with app.state.SessionLocal() as db:
            db.add(User(email=a.email.lower(), display_name="Quản trị", pw_hash=hash_password(pw), role="admin"))
            db.commit()
        print("Đã tạo quản trị viên.")
        return
    if a.data_dir:
        from .runner import run
        run(a.data_dir, a.host, a.port, https=not a.insecure_http)
        return
    if not a.insecure_http and not (a.cert and a.key):
        raise SystemExit("Cần --cert và --key (TLS 1.2+). Tạo bằng: python scripts/gen_cert.py. Dev: thêm --insecure-http.")
    app = create_app(load_settings(cookie_secure=not a.insecure_http))
    kw = {} if a.insecure_http else {"ssl_certfile": a.cert, "ssl_keyfile": a.key}
    uvicorn.run(app, host=a.host, port=a.port, **kw)


if __name__ == "__main__":
    main()
````

## File: tests/conftest.py
````python
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server.config import load_settings  # noqa: E402
from server.main import create_app  # noqa: E402

PW = "Mat-khau-du-manh-123"


@pytest.fixture
def app(tmp_path):
    s = load_settings(db_url=f"sqlite:///{tmp_path / 't.db'}", master_key=b"k" * 32, cookie_secure=False)
    return create_app(s)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


class Parent:
    """Trợ giúp thao tác như một phụ huynh trên một TestClient riêng."""

    def __init__(self, app, email="me@example.com"):
        self.c = TestClient(app)
        self.c.__enter__()
        r = self.c.post("/api/auth/register", json={"login": email, "name": "Mẹ Bin", "password": PW})
        assert r.status_code == 201, r.text[:300]
        self.csrf = r.json()["csrf"]
        self.email = email

    def h(self):
        return {"X-CSRF-Token": self.csrf}

    def post(self, url, **kw):
        return self.c.post(url, headers=self.h(), **kw)

    def put(self, url, **kw):
        return self.c.put(url, headers=self.h(), **kw)

    def delete(self, url, **kw):
        return self.c.delete(url, headers=self.h(), **kw)

    def add_child(self, name="Bin", age=9):
        return self.post("/api/parent/children", json={"name": name, "age": age}).json()["id"]

    def enroll(self, cid, tc):
        code = self.post(f"/api/parent/children/{cid}/enroll-code?consent=true").json()["code"]
        r = tc.post("/api/v1/enrollment", json={"code": code, "fingerprint": "fp-1", "device_name": "PC-Bin", "agent_version": "1.0"})
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture
def parent(app):
    p = Parent(app)
    yield p
    p.c.__exit__(None, None, None)


@pytest.fixture
def device_client(app):
    with TestClient(app) as c:
        yield c


def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}
````

## File: tests/test_e2e_demos.py
````python
"""Kịch bản nghiệm thu D1–D5 chạy end-to-end: server FastAPI thật + Agent Engine thật."""
import shutil
import socket
import subprocess
import time

import pytest
from dnslib import DNSRecord
from sqlalchemy import func, select

from agent.bootstrap import enroll, load_secrets
from agent.clock import TrustedClock
from agent.config import AgentConfig
from agent.engine import Engine
from agent.process_guard import sha256_file
from agent.store import AgentStore
from agent.sync_client import AuthLost, Offline, PinMismatch, ServerClient
from agent.winapi import Platform
from scripts.gen_cert import make_cert
from server.config import load_settings
from server.models import Event
from tests.conftest import Parent
from tests.helpers import FakeClock, FakePlatform
from tests.live import LiveServer

OPEN = [[1] * 48 for _ in range(7)]


@pytest.fixture
def world(tmp_path):
    s = load_settings(db_url=f"sqlite:///{tmp_path / 's.db'}", master_key=b"k" * 32, cookie_secure=False)
    live = LiveServer(s).start()
    parent = Parent(live.app)
    cid = parent.add_child("Bin", 9)
    engines = []

    def make_engine(fake_time=None, threads=False, **cfgkw):
        home = tmp_path / f"agent{len(engines)}"
        cfg = AgentConfig(home=home, allow_insecure=True, require_tray=False, enable_dns=True, dns_port=0, ipc_port=0,
                          manage_system_dns=False, heartbeat_interval=30, tick_interval=0.2, upstream_dns=["127.0.0.1:1"], **cfgkw)
        code = parent.post(f"/api/parent/children/{cid}/enroll-code?consent=true").json()["code"]
        plat = FakePlatform()
        enroll(cfg, live.url, "", code, "PC-Bin", plat)
        sec = load_secrets(cfg, plat)
        client = ServerClient(live.url, "", cfg.device_id, sec["refresh_token"], allow_insecure=True, timeout=3)
        store = AgentStore(cfg.db_path)
        kw = {}
        if fake_time:
            kw = {"mono": fake_time.mono, "clock": TrustedClock(store, wall=fake_time.wall, mono=fake_time.mono)}
        eng = Engine(cfg, store=store, platform=plat, server=client, policy_key=sec["policy_key"], **kw)
        engines.append(eng)
        return eng, plat

    yield live, parent, cid, make_engine
    for e in engines:
        try:
            e.stop()
        except Exception:
            pass
    parent.c.__exit__(None, None, None)
    try:
        live.stop()
    except Exception:
        pass


def set_policy(parent, cid, **body):
    assert parent.put(f"/api/parent/children/{cid}/policy", json=body).status_code == 200


def run_ticks(eng, fc, n, step=1.0):
    for _ in range(n):
        fc.advance(step)
        eng.tick()


def notes(eng, kind):
    return [n for n in eng.notes if n["kind"] == kind]


# ======================================================================= D1
def test_D1_quota_3_minutes_warns_then_popup_then_auto_lock(world):
    live, parent, cid, make = world
    fc = FakeClock()
    eng, plat = make(fake_time=fc)
    set_policy(parent, cid, quota={"weekday_min": 3, "weekend_min": 3}, schedule=OPEN)  # đặt hạn mức 3 phút
    eng.sync_once()
    assert eng.policy.weekday_sec == 180
    run_ticks(eng, fc, 179)
    assert eng.decision.state == "ok" and plat.locks == 0
    run_ticks(eng, fc, 1)                                             # chạm 3 phút
    assert eng.decision.state == "grace" and notes(eng, "grace")      # popup hết giờ + ân hạn 60 giây để lưu bài
    assert [n["kind"] for n in eng.notes if n["kind"] == "warning"]   # đã có cảnh báo trước đó (còn 1 phút)
    run_ticks(eng, fc, 59)
    assert eng.decision.state == "grace" and plat.locks == 0
    run_ticks(eng, fc, 2)
    assert eng.decision.state == "locked" and plat.locks >= 1 and notes(eng, "locked")
    assert "111" in notes(eng, "locked")[0]["emergency"]              # NT6: thông tin khẩn cấp luôn hiển thị
    types = {e["type"] for e in eng.store.pending_events(100)}
    assert {"quota_warning", "locked"} <= types
    # trẻ xin thêm giờ -> phụ huynh duyệt -> máy mở lại
    assert eng.send_request("add-time", "", 15, "Em chưa nộp bài")[0] == 200
    rid = parent.c.get(f"/api/parent/children/{cid}/requests").json()[0]["id"]
    parent.post(f"/api/parent/requests/{rid}/decide", json={"approve": True, "minutes": 15})
    eng.sync_once()
    assert eng.decision.state == "ok" and eng.decision.remaining_sec > 800


# ======================================================================= D2
def test_D2_renamed_exe_detected_by_sha256_and_terminated_with_explanation(world, tmp_path):
    from agent.process_guard import ProcInfo, ProcessGuard
    live, parent, cid, make = world
    exe = tmp_path / "winword.exe"
    exe.write_bytes(b"MZ-fake-game-binary-payload-for-d2-test")
    digest = sha256_file(str(exe))
    set_policy(parent, cid, apps={"blocked": [{"name": "game.exe", "sha256": digest, "group": "game"}]})
    eng, plat = make()
    eng.sync_once()
    killed = []
    eng.guard = ProcessGuard(
        lambda: eng.policy,
        eng.group_exhausted,
        lambda: eng.suspended or not eng.applies,
        source=lambda: iter([ProcInfo(8888, "winword.exe", str(exe), 1.0)]),
        killer=lambda pid: killed.append(pid) or True,
    )
    eng.tick()
    assert killed == [8888]                                           # bị kết thúc ngay nhờ khớp SHA-256
    n = notes(eng, "blocked")[0]
    assert n["subject"] == "winword.exe" and n["by"].startswith("Phụ huynh") and n["can_request"]   # có giải thích, có nút xin
    assert "blocked_app" in {e["type"] for e in eng.store.pending_events(100)}


# ======================================================================= D3
def test_D3_windows_clock_back_2h_quota_not_increased_and_event_recorded(world):
    live, parent, cid, make = world
    fc = FakeClock()
    eng, plat = make(fake_time=fc)
    set_policy(parent, cid, quota={"weekday_min": 90, "weekend_min": 90}, schedule=OPEN)
    eng.sync_once()
    run_ticks(eng, fc, 300)
    used_before = eng.acc.get(eng._parts()[1], "total")
    trusted_before = eng.clock.now()
    fc.w -= 2 * 3600                                                  # lùi đồng hồ Windows 2 tiếng
    run_ticks(eng, fc, 60)
    day = eng._parts()[1]
    assert eng.acc.get(day, "total") == pytest.approx(used_before + 60, abs=1)   # vẫn tính đúng 60 giây, không tăng/giảm
    assert eng.clock.now() == pytest.approx(trusted_before + 60, abs=1)
    assert any(e["subject"].startswith("clock_tamper") and e["type"] == "quota_warning" for e in eng.store.pending_events(100))
    assert notes(eng, "clock")                                        # NT4: thông báo minh bạch cho trẻ
    assert eng.decision.remaining_sec == pytest.approx(90 * 60 - used_before - 60, abs=2)


# ======================================================================= D4
def test_D4_offline_rules_still_enforced_and_resync_without_duplicates(world, tmp_path):
    live, parent, cid, make = world
    fc = FakeClock()
    eng, plat = make(fake_time=fc)
    set_policy(parent, cid, quota={"weekday_min": 2, "weekend_min": 2}, schedule=OPEN,
               domains={"blocked": ["chan-thu.example.net"]})
    eng.sync_once()
    eng.dns.start()
    live.stop()                                                       # rút dây mạng: máy chủ biến mất
    eng.sync_once()
    assert eng.online is False
    # luật chặn web vẫn hoạt động offline
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    s.sendto(DNSRecord.question("www.chan-thu.example.net").pack(), ("127.0.0.1", eng.dns.port))
    assert [str(r.rdata) for r in DNSRecord.parse(s.recv(4096)).rr] == ["0.0.0.0"]
    eng.dns.stop()
    # hạn mức vẫn được cưỡng chế offline
    plat.fg = "winword.exe"
    run_ticks(eng, fc, 125)
    assert eng.decision.state in ("grace", "locked") and eng.decision.reason == "quota"
    run_ticks(eng, fc, 61)
    assert eng.decision.state == "locked" and plat.locks >= 1
    eng.flush_all()
    queued = eng.store.pending_events(500)
    assert len(queued) >= 3 and len({e["idem_key"] for e in queued}) == len(queued)
    # cắm dây lại
    live.start()
    parent2 = Parent(live.app, "p2@example.com")
    try:
        # mô phỏng: máy chủ đã nhận lô nhưng Agent chưa kịp xóa hàng đợi (mất mạng giữa chừng)
        eng.server.http.close()
        eng.server.access_token = None
        res1 = eng.server.post_events(queued)
        assert res1["accepted"] == len(queued)
        eng.sync_once()                                               # đồng bộ lại cùng lô -> phải khử trùng
        assert eng.online and eng.store.queue_size() == 0
        with live.app.state.SessionLocal() as db:
            n = db.scalar(select(func.count()).select_from(Event))
            assert n >= len(queued)
            keys = list(db.scalars(select(Event.idem_key)))
            assert len(keys) == len(set(keys))
        assert eng.server.post_events(queued)["duplicates"] == len(queued)
    finally:
        parent2.c.__exit__(None, None, None)


# ======================================================================= D5
def test_D5_parent_lock_button_locks_child_pc_in_under_5_seconds(world):
    live, parent, cid, make = world
    eng, plat = make()                                                # chạy thật: luồng tick + WebSocket
    set_policy(parent, cid, quota={"weekday_min": 600, "weekend_min": 600}, schedule=OPEN)
    eng.sync_once()
    eng.start()
    try:
        for _ in range(100):
            if eng.ws.connected and eng.policy:
                break
            time.sleep(0.1)
        assert eng.ws.connected and eng.decision.state == "ok" and plat.locks == 0
        t0 = time.monotonic()
        r = parent.post(f"/api/parent/children/{cid}/command", json={"action": "LOCK_NOW"})
        assert r.json()["delivered_now"] == 1                         # đi qua WebSocket
        while plat.locks == 0 and time.monotonic() - t0 < 6:
            time.sleep(0.02)
        latency = time.monotonic() - t0
        assert plat.locks >= 1 and latency < 5.0, latency
        print(f"\nD5 latency = {latency:.2f}s")
        assert eng.decision.reason == "manual"
        parent.post(f"/api/parent/children/{cid}/command", json={"action": "UNLOCK"})
        for _ in range(50):
            if eng.decision.state == "ok":
                break
            time.sleep(0.1)
        assert eng.decision.state == "ok"
    finally:
        eng.stop()


# ======================================================================= thu hồi / ghim chứng chỉ / toàn vẹn
def test_revoked_device_unenrolls_and_restores_system(world):
    live, parent, cid, make = world
    eng, plat = make()
    eng.sync_once()
    parent.post(f"/api/parent/devices/{eng.cfg.device_id}/revoke")
    eng.server.access_token = None
    eng.sync_once()
    assert not eng.enrolled and eng.policy is None and plat.restored >= 1 and notes(eng, "unenrolled")


def test_tampered_or_replayed_policy_rejected(world):
    live, parent, cid, make = world
    eng, _ = make()
    eng.sync_once()
    env = eng.server.get_policy()
    import copy
    bad = copy.deepcopy(env); bad["policy"]["quota"]["weekday_min"] = 9999
    v0 = eng.policy.version
    assert eng.apply_envelope(bad) is False and eng.policy.weekday_sec != 9999 * 60
    set_policy(parent, cid, quota={"weekday_min": 50, "weekend_min": 50})
    eng.sync_once()
    assert eng.policy.version == v0 + 1
    assert eng.apply_envelope(env) is False and eng.policy.version == v0 + 1   # phát lại bản cũ bị từ chối
    other = copy.deepcopy(env); other["policy"]["device_id"] = "khac"
    assert eng.apply_envelope(other) is False


def test_tls_certificate_pinning(tmp_path):
    fp = make_cert(["localhost"], ["127.0.0.1"], tmp_path / "c")
    s = load_settings(db_url=f"sqlite:///{tmp_path / 's.db'}", master_key=b"k" * 32, cookie_secure=True)
    live = LiveServer(s, ssl={"ssl_certfile": str(tmp_path / "c" / "server.pem"), "ssl_keyfile": str(tmp_path / "c" / "server.key")}).start()
    try:
        good = ServerClient(live.url, fp, "x", "y", timeout=3)
        assert good._send("GET", "/healthz", auth=False).json() == {"ok": True}
        with pytest.raises(PinMismatch):
            ServerClient(live.url, "00" * 32, "x", "y", timeout=3)._send("GET", "/healthz", auth=False)   # chứng chỉ không khớp -> từ chối
        with pytest.raises(ValueError):
            ServerClient(live.url, "", "x", "y")                                                          # HTTPS không ghim bị từ chối
        with pytest.raises(ValueError):
            ServerClient("http://10.0.0.5:8000", "", "x", "y")                                            # HTTP ngoài localhost bị từ chối
    finally:
        live.stop()
````

## File: HUONG_DAN_CAI_DAT.md
````markdown
# Hướng dẫn cài đặt Open Guardian Kids (dành cho phụ huynh)

Bạn **không cần biết kỹ thuật**. Cả quá trình khoảng 5 phút và chỉ cần tệp **`OGK-Setup.exe`**.

## Trước khi bắt đầu
- Máy của bố mẹ và máy của con **cùng nối một Wi-Fi / mạng dây ở nhà**.
- Bạn có quyền quản trị (Administrator) trên cả hai máy. Windows sẽ hỏi “Bạn có cho phép…?”, hãy bấm **Yes**.
- Tài khoản Windows của con nên là loại **thường (Standard)**, không phải Administrator, để con không tự tắt được ứng dụng.


---

## Bước 1. Cài bảng điều khiển trên máy của bố mẹ
1. Mở **OGK-Setup.exe** → chọn **“Máy của bố mẹ”** → bấm **Cài đặt**.
2. Đợi khoảng một phút. Xong sẽ có nút **“Mở bảng điều khiển”**, và lối tắt **“Bảng điều khiển OGK”** ngoài màn hình nền.

## Bước 2. Tạo tài khoản và hồ sơ của con
1. Bấm **“Mở bảng điều khiển”** → **Đăng ký** (email hoặc tên đăng nhập + mật khẩu từ 10 ký tự).
2. Ở khung **Thêm hồ sơ cho con**, nhập tên và tuổi → **Thêm con**.
3. Bấm **“Luật, báo cáo và yêu cầu”** của con → cuộn tới mục **“Thêm máy tính của con”**.
4. Tích ô đồng ý → bấm **“Tạo mã cài đặt”** → bấm **“Sao chép”**. Mã có dạng `ABCD-2345-XXXX-XXXX`, dùng một lần, có hiệu lực 10 phút.

## Bước 3. Cài trên máy của con
1. Đưa **OGK-Setup.exe** sang máy của con: tải từ đường dẫn ghi ở bước 1 của mục “Thêm máy tính của con”, hoặc chép bằng USB.
2. Mở **OGK-Setup.exe** → chọn **“Máy của con”**.
3. **Dán mã** vào ô (nếu bạn đã bấm “Sao chép”, mã tự điền sẵn) → tích ô đồng ý → **Cài đặt**.

Xong! Chiếc lá xanh sẽ hiện ở góc phải thanh taskbar khi con đăng nhập. Bạn quản lý mọi thứ từ bảng điều khiển, kể cả trên điện thoại.

---

## Xem bảng điều khiển trên điện thoại
Mở địa chỉ ghi ở màn hình cuối của Bước 1 (dạng `https://192.168.x.x:8443`) bằng trình duyệt điện thoại **đang dùng cùng Wi-Fi**. Lần đầu trình duyệt báo “không bảo mật”. Đó là bình thường vì chứng chỉ do chính máy bạn tạo ra: chọn **Nâng cao → Tiếp tục**. Bạn có thể thêm lối tắt ra màn hình chính của điện thoại.

> Máy bố mẹ cần **bật** thì điện thoại mới xem được và lệnh “Khóa ngay/Cộng giờ” mới đến máy con. Nếu máy bố mẹ tắt, máy của con vẫn áp dụng đúng các luật đã lưu.

## Gỡ cài đặt
Vào **Settings → Apps → Open Guardian Kids → Uninstall** (cần quyền quản trị). Cài đặt mạng của máy được trả lại như ban đầu. Không có cách gỡ “giấu” nào: con cũng biết ứng dụng đang chạy.

---

## Gặp trục trặc?
| Hiện tượng | Cách xử lý |
|---|---|
| Windows báo **“Windows protected your PC”** (SmartScreen) khi mở OGK-Setup.exe | Bấm **More info → Run anyway**. Thông báo này hiện với mọi phần mềm chưa mua chữ ký số. |
| “**Không tìm thấy máy của bố mẹ** trong mạng” | Kiểm tra máy bố mẹ đang bật và cùng Wi-Fi. Trong trình cài đặt bấm **Nâng cao** và nhập địa chỉ máy bố mẹ (xem ở màn hình cuối Bước 1). |
| “Máy tại … **không khớp** với mã cài đặt” | Mã sai hoặc không phải của máy này. Tạo mã mới ở bảng điều khiển và nhập lại. Tránh nhầm chữ O với số 0 (mã không chứa chữ I, O, số 0 và 1). |
| “Mã … **đã hết hạn**” | Mã chỉ dùng một lần trong 10 phút. Bấm **Tạo mã cài đặt** để lấy mã mới. |
|
 Điện thoại không mở được địa chỉ | Chắc chắn điện thoại cùng Wi-Fi (không dùng 4G). Nếu Windows hỏi về tường lửa, hãy cho phép trên mạng **Private**. |
| Trình duyệt luôn cảnh báo “không bảo mật” | Bình thường (xem phần điện thoại). Trên máy bố mẹ thì không còn cảnh báo vì trình cài đặt đã tin cậy chứng chỉ. |
| Máy con báo “Biểu tượng khay không hiển thị” trên bảng điều khiển | Con đăng xuất rồi đăng nhập lại. Nếu vẫn vậy, khởi động lại máy con. |
| Quên mật khẩu bảng điều khiển | Hiện chưa có chức năng tự khôi phục. Hãy nhờ người hỗ trợ kỹ thuật (xem README, mục “Giới hạn đã biết”). |
````

## File: agent/__main__.py
````python
import os, sys
os.environ.setdefault("PYTHONUTF8", "1")
for _s in (sys.stdout, sys.stderr):
    if _s and hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
"""python -m agent <lệnh>
   enroll  --server URL --pin SHA256 --code ABCD2345   Ghép đôi (chạy bằng quyền Administrator)
   run     [--dev]                                     Chạy ở chế độ console (phát triển / chẩn đoán)
   tray                                                 Mở Companion UI (biểu tượng khay)
   status                                               Xem trạng thái từ Service
   restore                                              Trả lại DNS gốc (khi gỡ cài đặt)
   hash    FILE                                         In SHA-256 của tệp (để thêm vào danh sách chặn)
   service install|start|stop|remove                    Quản lý Windows Service"""
import argparse
import json
import sys
import time
from pathlib import Path

from .bootstrap import build_engine, enroll, setup_logging
from .config import VERSION, AgentConfig
from .process_guard import sha256_file
from .winapi import get_platform

CONSENT = ("Bạn đang cài Open Guardian Kids. Ứng dụng này HIỂN THỊ biểu tượng khay, chỉ ghi thời lượng/tên ứng dụng/tên miền, "
           "không chụp màn hình, không ghi phím, không đọc tin nhắn. Chỉ cài trên máy của con bạn khi có sự đồng ý của phụ huynh.")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agent", description="Open Guardian Kids - Agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--server", required=True)
    e.add_argument("--pin", default="", help="SHA-256 của chứng chỉ máy chủ (ghim chứng chỉ)")
    e.add_argument("--code", required=True)
    e.add_argument("--name")
    e.add_argument("--insecure-http", action="store_true")
    e.add_argument("--home")
    r = sub.add_parser("run")
    r.add_argument("--dev", action="store_true", help="Không đổi DNS hệ thống, DNS cổng 5353, không yêu cầu khay")
    r.add_argument("--home")
    sub.add_parser("tray")
    sub.add_parser("status")
    h = sub.add_parser("hash")
    h.add_argument("file")
    sub.add_parser("restore", help="Trả lại DNS gốc và gỡ chính sách DoH của trình duyệt (dùng khi gỡ cài đặt)")
    sv = sub.add_parser("service")
    sv.add_argument("action", choices=["install", "start", "stop", "remove", "restart"])
    a = ap.parse_args(argv)

    if a.cmd == "hash":
        print(sha256_file(a.file) or "Không đọc được tệp.")
        return 0
    if a.cmd == "tray":
        from .tray_ui import main as tray_main
        tray_main()
        return 0
    if a.cmd == "service":
        from . import service
        service.win32serviceutil.HandleCommandLine(service.OGKService, argv=[sys.argv[0], a.action])
        return 0

    cfg = AgentConfig.load(Path(a.home) if getattr(a, "home", None) else None)
    if a.cmd == "enroll":
        plat = get_platform()
        if not (plat.is_admin() or a.insecure_http or a.home):
            print("Cần chạy bằng quyền Administrator để lưu cấu hình bảo vệ.")
            return 2
        print(CONSENT)
        cfg.allow_insecure = a.insecure_http
        try:
            res = enroll(cfg, a.server, a.pin, a.code, a.name, plat)
        except Exception as ex:
            print(f"Ghép đôi thất bại: {ex}")
            return 1
        print(f"Đã ghép đôi với hồ sơ của {res['child_name']} (device_id={res['device_id']}). Hãy cài và khởi động dịch vụ.")
        return 0
    if a.cmd == "status":
        from .tray_ui import Ipc
        print(json.dumps(Ipc(cfg).call("GET", "/v1/state")[1], indent=2, ensure_ascii=False))
        return 0
    if a.cmd == "restore":
        eng = build_engine(cfg)
        eng._restore_system()
        print("Đã khôi phục cấu hình DNS gốc.")
        return 0
    if a.cmd == "run":
        plat = get_platform()
        mutex_name = f"Local\\OGK_Agent_Run_{abs(hash(str(cfg.home.resolve())))}"
        if plat.acquire_single_instance(mutex_name) is None:
            print("Open Guardian Kids Agent đang chạy rồi, không mở thêm bản trùng lặp.")
            return 0
        if a.dev:
            cfg.manage_system_dns, cfg.dns_port, cfg.require_tray, cfg.allow_insecure, cfg.block_taskmgr = False, 5353, False, True, False
        setup_logging(cfg, console=True)
        eng = build_engine(cfg)
        eng.start()
        print(f"OGK Agent {VERSION} đang chạy (Ctrl+C để dừng). DNS {cfg.dns_host}:{cfg.dns_port}, IPC {cfg.ipc_host}:{cfg.ipc_port}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            eng.stop()
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
````

## File: agent/tray_ui.py
````python
"""Companion UI thân thiện cho trẻ (quyền người dùng thường):
- Biểu tượng chiếc lá xanh luôn hiển thị ở khay hệ thống (NT1).
- Giao diện "Góc nhỏ của bé" chữ to, ít chữ, dễ dùng: Khu vườn số, đồng hồ giờ còn lại, 2 nút to (Xin thêm giờ / Đổi điểm học).
- Hộp thoại giải thích minh bạch khi bị chặn (NT4) và lịch sử đổi quy định dễ hiểu (NT5).
- Màn hình khóa mềm bám sát mọi Virtual Desktop của Windows (chống trick Win+Ctrl+D / chuyển Desktop, không khóa cứng lúc khởi động).
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import time as _t
import urllib.error
import urllib.request

from .config import AgentConfig
from .winapi import get_platform

BG = "#f4faf6"
CARD = "#ffffff"
GREEN = "#25855a"
GREEN_SOFT = "#e3f4eb"
SOIL = "#8a5a3c"
SKY = "#e6f3fa"
RED = "#c53b4d"
RED_SOFT = "#fdebed"
SUN = "#e8a224"
SUN_SOFT = "#fef5df"
TEXT = "#15332b"
MUTED = "#557068"
LINE = "#d4e3db"

ABOUT = (
    "Open Guardian Kids là người bạn ĐỒNG HÀNH giúp bé dùng máy tính vui và khỏe mạnh.\n\n"
    "• Chỉ ghi: thời gian dùng máy, tên ứng dụng, tên trang web (không ghi nội dung bên trong).\n"
    "• Không chụp màn hình, không ghi phím gõ, không đọc tin nhắn của bé.\n"
    "• Khi ứng dụng hay trang web tạm khóa, máy luôn giải thích rõ lý do.\n"
    "• Bé luôn có thể bấm Xin thêm giờ, Đổi điểm học hoặc Báo chặn nhầm.\n"
    "• Cần giúp đỡ khẩn cấp: gọi Tổng đài quốc gia bảo vệ trẻ em 111 (miễn phí)."
)

QUICK_REASONS = (
    "Con đang làm bài tập",
    "Con sắp xong ván rồi",
    "Con xem nốt bài học",
    "Cho con thêm chút nữa nha",
)

AUDIT_FIELD_VI = {
    "quota.weekday_min": "Giờ dùng ngày thường (phút)",
    "quota.weekend_min": "Giờ dùng cuối tuần (phút)",
    "schedule": "Lịch giờ được dùng trong tuần",
    "domains.blocked": "Danh sách trang web bị chặn",
    "domains.allowed": "Danh sách trang web được phép",
    "domains.blocked_categories": "Nhóm trang web bị chặn",
    "domains.safesearch": "Tìm kiếm an toàn (SafeSearch)",
    "apps.blocked": "Ứng dụng bị chặn",
    "apps.allowed": "Ứng dụng được phép",
    "apps.mode": "Chế độ lọc ứng dụng",
    "learn_to_play.enabled": "Đổi giờ học lấy giờ chơi",
    "learn_to_play.earn_ratio": "Tỉ lệ thưởng khi học",
    "learn_to_play.daily_cap_min": "Số phút đổi tối đa/ngày",
}

AUDIT_ACTION_VI = {
    "policy_change": "Đổi quy định",
    "request_decided": "Trả lời yêu cầu của bé",
    "command_ADD_TIME": "Cộng thêm giờ cho bé",
    "command_LOCK_NOW": "Tạm khóa máy",
    "command_UNLOCK": "Mở khóa máy",
    "device_enrolled": "Kết nối máy của bé",
}


class Ipc:
    def __init__(self, cfg: AgentConfig):
        self.base = f"http://{cfg.ipc_host}:{cfg.ipc_port}"
        self.cfg = cfg

    def call(self, method, path, body=None, timeout=3):
        token = self.cfg.ipc_token_path.read_text().strip()
        req = urllib.request.Request(
            self.base + path,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"X-OGK-Token": token, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


def fmt_min(sec):
    if sec is None:
        return "không giới hạn"
    m = max(0, int(sec)) // 60
    h, rm = divmod(m, 60)
    if h:
        return f"{h} giờ {rm:02d} phút"
    return f"{m} phút"


def _humanize_audit(a: dict) -> str:
    ts = datetime.datetime.fromtimestamp(a.get("ts", 0)).strftime("%d/%m %H:%M")
    act_raw = a.get("action", "")
    fld_raw = a.get("field", "")
    act = AUDIT_ACTION_VI.get(act_raw, act_raw)
    fld = AUDIT_FIELD_VI.get(fld_raw, fld_raw)
    old_v = str(a.get("old") or "").strip()
    new_v = str(a.get("new") or "").strip()
    if fld_raw == "schedule":
        return f"• {ts} — Bố mẹ đã cập nhật lịch giờ dùng máy trong tuần."
    if fld:
        if old_v and new_v and len(old_v) < 35 and len(new_v) < 35:
            return f"• {ts} — {fld}: {old_v} → {new_v}"
        return f"• {ts} — Đã cập nhật: {fld}"
    if act_raw == "command_ADD_TIME" and new_v:
        return f"• {ts} — Bố mẹ cộng thêm {new_v} phút cho bé 🎉"
    if new_v and len(new_v) < 40:
        return f"• {ts} — {act} ({new_v})"
    return f"• {ts} — {act}"


class TrayApp:
    def __init__(self, cfg: AgentConfig):
        self.cfg, self.ipc, self.platform = cfg, Ipc(cfg), get_platform()
        self.last_note, self.state, self.win, self.icon = 0, {}, None, None
        self.grace_win = None
        self.lock_win = None
        self._lock_guard_id = None
        self._lock_note_draft = ""
        self._exchange_win = None
        self._dev_bypass = False

    def run(self):
        import tkinter as tk
        self.tk = tk
        self.root = tk.Tk()
        self.root.withdraw()
        self._start_icon()
        self.root.after(400, self.poll)
        self.root.after(1000, self.telemetry)
        self.root.mainloop()

    def _image(self, color):
        from PIL import Image, ImageDraw
        im = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.ellipse((4, 4, 60, 60), fill=color)
        d.polygon([(32, 14), (46, 30), (32, 50), (18, 30)], fill="white")
        return im

    def _start_icon(self):
        import pystray
        menu = pystray.Menu(
            pystray.MenuItem("Mở góc nhỏ của bé", lambda: self.root.after(0, self.open_window), default=True),
            pystray.MenuItem("Xin thêm giờ", lambda: self.root.after(0, lambda: self.open_window(1))),
            pystray.MenuItem("Đổi điểm học lấy giờ chơi", lambda: self.root.after(0, self.open_exchange_popup)),
            pystray.MenuItem("Open Guardian Kids làm gì?", lambda: self.root.after(0, self.show_about)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("🛑 Tắt OGK (Phụ huynh)...", lambda: self.root.after(0, self.open_parent_stop_dialog)),
        )
        self.icon = pystray.Icon("OGK", self._image(GREEN), "Open Guardian Kids", menu)
        self.icon.run_detached()
        self.icon.notify("Open Guardian Kids đang đồng hành cùng bé nhé!", "Chào bé 🌱")

    def telemetry(self):
        try:
            self.ipc.call(
                "POST",
                "/v1/telemetry",
                {
                    "idle": self.platform.idle_seconds(),
                    "locked": self.platform.session_locked(),
                    "fg": self.platform.foreground_process(),
                },
            )
        except Exception:
            pass
        self.root.after(2000, self.telemetry)

    def poll(self):
        try:
            _, self.state = self.ipc.call("GET", "/v1/state")
            _, notes = self.ipc.call("GET", f"/v1/notifications?after={self.last_note}")
            for n in notes.get("items", []):
                self.last_note = max(self.last_note, n["id"])
                self.show_note(n)
            self.refresh()
        except Exception:
            pass
        self.root.after(1000, self.poll)

    def refresh(self):
        s = self.state
        if not s:
            return
        if s.get("state") != "locked":
            self._dev_bypass = False
        color = RED if s.get("state") in ("locked", "suspended") else SUN if (s.get("remaining_sec") or 9999) < 600 else GREEN
        if self.icon:
            rem = s.get("remaining_sec")
            self.icon.icon = self._image(color)
            self.icon.title = "Open Guardian Kids · " + (
                "tài khoản không bị giới hạn"
                if s.get("applies") is False
                else (f"còn {fmt_min(rem)}" if rem is not None else "không giới hạn")
            )
        if self.win and self.win.winfo_exists():
            self.update_window()
        self.sync_lock_screen(s)
        if self.grace_win and self.grace_win.winfo_exists():
            left = s.get("grace_left")
            if s.get("state") != "grace" or left is None:
                self.grace_win.destroy()
            else:
                self.grace_lbl.config(text=f"⏳ Máy sẽ tạm nghỉ sau {left} giây. Bé lưu bài ngay nhé!")

    def show_note(self, n):
        k = n["kind"]
        if k == "blocked":
            return self.show_block(n)
        if k == "grace":
            return self.show_grace(n)
        if k == "locked":
            return self.show_locked(n)
        if k in ("warning", "eye_break", "bonus", "policy", "clock", "resumed", "unenrolled", "wipe", "integrity", "error"):
            if self.icon:
                self.icon.notify(n["body"], n["title"])
            if k in ("warning", "eye_break", "bonus"):
                self.popup(n["title"], n["body"])

    def popup(self, title, body, buttons=None, accent=GREEN):
        tk = self.tk
        w = tk.Toplevel(self.root)
        w.title(title)
        w.attributes("-topmost", True)
        w.configure(bg=BG, padx=24, pady=20)
        tk.Label(w, text=title, bg=BG, fg=accent, font=("Segoe UI", 15, "bold")).pack(anchor="w")
        tk.Label(w, text=body, bg=BG, fg=TEXT, justify="left", wraplength=440, font=("Segoe UI", 11)).pack(anchor="w", pady=(10, 16))
        row = tk.Frame(w, bg=BG)
        row.pack(anchor="e")
        for idx, (text, cmd) in enumerate((buttons or []) + [("Đóng", None)]):
            is_primary = idx == 0 and buttons
            tk.Button(
                row,
                text=text,
                command=(lambda c=cmd, ww=w: (c() if c else None, ww.destroy())),
                bg=GREEN if is_primary else CARD,
                fg="white" if is_primary else TEXT,
                font=("Segoe UI", 10, "bold"),
                relief="flat",
                padx=14,
                pady=7,
                cursor="hand2",
            ).pack(side="left", padx=5)
        return w

    def show_block(self, n):
        what = "Ứng dụng" if n.get("kind_of") == "app" else "Trang web"
        body = (
            f"• {what}: {n.get('subject')}\n"
            f"• Nhóm: {n.get('category')}\n"
            f"• Quy định do: {n.get('by')}\n\n"
            f"{n['body']}"
        )
        self.popup(
            "Ồ, tạm thời chưa mở được nhé!",
            body,
            [
                ("🙋 Xin thêm giờ", lambda: self.open_window(1)),
                ("🔓 Báo chặn nhầm", lambda: self.open_window(1, n.get("subject"))),
            ],
            accent=SUN,
        )

    def show_grace(self, n):
        self.grace_win = self.popup(
            "⏰ Sắp hết giờ rồi bé ơi!",
            n["body"],
            [("🙋 Xin thêm giờ", lambda: self.open_window(1))],
            accent=SUN,
        )
        self.grace_lbl = self.tk.Label(self.grace_win, text="", bg=BG, fg=RED, font=("Segoe UI", 12, "bold"))
        self.grace_lbl.pack(pady=(6, 0))

    def show_locked(self, n):
        self.sync_lock_screen(self.state or {"state": "locked", "lock_text": n["body"]})

    # ------------------------------------------------------------------ màn hình khóa mềm bám mọi Virtual Desktop
    def _destroy_lock_screen(self):
        if self._lock_guard_id is not None:
            try:
                self.root.after_cancel(self._lock_guard_id)
            except Exception:
                pass
            self._lock_guard_id = None
        if self.lock_win is not None:
            try:
                if self.lock_win.winfo_exists():
                    self.lock_win.destroy()
            except Exception:
                pass
            self.lock_win = None

    def sync_lock_screen(self, s):
        """Màn hình khóa mềm toàn màn hình trong phiên của trẻ:
        - KHÔNG gọi LockWorkStation (tránh kẹt máy lúc khởi động).
        - Tự theo dõi Virtual Desktop (chống trick Win+Ctrl+D / chuyển Desktop).
        - Tự mở ngay khi bố mẹ bấm Mở khóa, cộng thêm giờ hoặc hết thời gian khóa.
        """
        locked = s.get("state") == "locked" and s.get("applies") is not False and not self._dev_bypass
        alive = self.lock_win is not None and self.lock_win.winfo_exists()
        if not locked:
            self._lock_note_draft = ""
            self._destroy_lock_screen()
            return
        if not alive:
            self._build_lock_screen()
            self._schedule_lock_guard()
        self._update_lock_labels(s)

    def _update_lock_labels(self, s):
        if not (self.lock_win and self.lock_win.winfo_exists()):
            return
        self.lock_msg.config(text=s.get("lock_text") or "Bố mẹ đang tạm khóa máy để bé nghỉ ngơi nhé.")
        until = s.get("manual_until")
        if s.get("reason") == "manual" and until:
            mins_left = max(1, int(until - _t.time()) // 60 + 1)
            self.lock_sub.config(text=f"Máy sẽ tự mở sau khoảng {mins_left} phút, hoặc ngay khi bố mẹ bấm Mở khóa.")
        else:
            self.lock_sub.config(text="Máy sẽ tự mở ngay khi bố mẹ cộng thêm giờ hoặc tới giờ được dùng nhé.")

    def _schedule_lock_guard(self):
        if self._lock_guard_id is not None:
            try:
                self.root.after_cancel(self._lock_guard_id)
            except Exception:
                pass
        self._lock_guard_id = self.root.after(400, self._lock_guard_tick)

    def _lock_guard_tick(self):
        self._lock_guard_id = None
        s = self.state or {}
        if s.get("state") != "locked" or s.get("applies") is False or self._dev_bypass:
            self._destroy_lock_screen()
            return
        if not (self.lock_win and self.lock_win.winfo_exists()):
            self._build_lock_screen()
            self._update_lock_labels(s)
            self._schedule_lock_guard()
            return
        try:
            hwnd = self.lock_win.winfo_id()
            if not self.platform.is_window_on_current_desktop(hwnd):
                try:
                    self._lock_note_draft = self.lock_note.get()
                except Exception:
                    pass
                self._recreate_lock_screen(s)
                self._schedule_lock_guard()
                return
            self.lock_win.attributes("-topmost", True)
            self.lock_win.lift()
            if not self.platform.is_window_foreground(hwnd):
                self.platform.bring_window_to_front(hwnd)
        except Exception:
            pass
        self._schedule_lock_guard()

    def _recreate_lock_screen(self, s):
        if self.lock_win is not None:
            try:
                if self.lock_win.winfo_exists():
                    self.lock_win.destroy()
            except Exception:
                pass
            self.lock_win = None
        self._build_lock_screen()
        self._update_lock_labels(s)

    def _build_lock_screen(self):
        tk, bg = self.tk, "#14302a"
        w = self.lock_win = tk.Toplevel(self.root)
        w.title("Open Guardian Kids · Tạm nghỉ một chút nhé")
        w.configure(bg=bg)
        rect = self.platform.virtual_screen_rect()
        if rect:
            x, y, vw, vh = rect
            w.overrideredirect(True)
            w.geometry(f"{vw}x{vh}+{x}+{y}")
        else:
            w.attributes("-fullscreen", True)
        w.attributes("-topmost", True)
        w.protocol("WM_DELETE_WINDOW", lambda: None)
        for seq in ("<Alt-F4>", "<Escape>", "<Alt-Tab>", "<Control-Escape>"):
            w.bind(seq, lambda _e: "break")
        if os.environ.get("OGK_DEV_UNLOCK") == "1":
            w.bind("<Control-Shift-Alt-U>", lambda _e: self._dev_emergency_close())

        box = tk.Frame(w, bg=bg)
        box.place(relx=0.5, rely=0.47, anchor="center")
        tk.Label(box, text="🌿", bg=bg, fg="white", font=("Segoe UI Emoji", 54)).pack()
        tk.Label(box, text="Nghỉ ngơi một chút nhé bé ơi!", bg=bg, fg="white", font=("Segoe UI", 28, "bold")).pack(pady=(6, 8))
        self.lock_msg = tk.Label(box, bg=bg, fg="#d7f2e5", font=("Segoe UI", 14), wraplength=660, justify="center")
        self.lock_msg.pack()
        self.lock_sub = tk.Label(box, bg=bg, fg="#9fc6b8", font=("Segoe UI", 11), wraplength=660, justify="center")
        self.lock_sub.pack(pady=(6, 18))

        tk.Label(box, text="Bé muốn nhắn gì cho bố mẹ không?", bg=bg, fg="white", font=("Segoe UI", 11, "bold")).pack()
        quick_row = tk.Frame(box, bg=bg)
        quick_row.pack(pady=(6, 6))
        for q in ("Con đang làm bài tập", "Cho con thêm 15 phút nha"):
            tk.Button(
                quick_row,
                text=q,
                bg="#1f493f",
                fg="#e4f5ec",
                font=("Segoe UI", 10),
                relief="flat",
                padx=10,
                pady=4,
                cursor="hand2",
                command=lambda text=q: (self.lock_note.delete(0, "end"), self.lock_note.insert(0, text)),
            ).pack(side="left", padx=4)

        self.lock_note = tk.Entry(box, width=48, font=("Segoe UI", 12), relief="flat")
        self.lock_note.pack(ipady=6, pady=6)
        if self._lock_note_draft:
            self.lock_note.insert(0, self._lock_note_draft)

        row = tk.Frame(box, bg=bg)
        row.pack(pady=10)
        btn = dict(font=("Segoe UI", 11, "bold"), padx=16, pady=8, relief="flat", cursor="hand2")
        tk.Button(row, text="🙋 Xin thêm 15 phút", bg=GREEN, fg="white", command=self._lock_request, **btn).pack(side="left", padx=6)
        tk.Button(row, text="🔄 Đăng xuất", bg="white", fg=TEXT, command=lambda: self.platform_power("logoff"), **btn).pack(side="left", padx=6)
        tk.Button(row, text="⏻ Tắt máy", bg="white", fg=TEXT, command=lambda: self.platform_power("shutdown"), **btn).pack(side="left", padx=6)
        tk.Button(row, text="🛑 Tắt OGK (Phụ huynh)", bg=RED, fg="white", command=self.open_parent_stop_dialog, **btn).pack(side="left", padx=6)

        self.lock_status = tk.Label(box, bg=bg, fg="#f5c65c", font=("Segoe UI", 11, "bold"))
        self.lock_status.pack(pady=4)
        tk.Label(
            box,
            text="Cần giúp đỡ khẩn cấp? Gọi 111 (Tổng đài quốc gia bảo vệ trẻ em) hoặc nhờ người lớn.",
            bg=bg,
            fg="#9fc6b8",
            font=("Segoe UI", 10),
        ).pack(pady=(16, 0))
        try:
            w.update_idletasks()
            self.platform.bring_window_to_front(w.winfo_id())
        except Exception:
            pass

    def _dev_emergency_close(self):
        self._dev_bypass = True
        self._destroy_lock_screen()

    def _lock_request(self):
        try:
            code, res = self.ipc.call(
                "POST",
                "/v1/request",
                {"kind": "add-time", "subject": "", "minutes": 15, "message": self.lock_note.get().strip()},
                timeout=10,
            )
            msg = res.get("message") or (
                "Đã gửi cho bố mẹ rồi nè! Máy sẽ tự mở ngay khi bố mẹ đồng ý 💚" if code in (200, 202) else res.get("error", "Có lỗi.")
            )
        except Exception:
            msg = "Chưa gửi được, bé thử lại sau vài giây nhé."
        self.lock_status.config(text=msg)

    def platform_power(self, what):
        args = ["shutdown", "/l"] if what == "logoff" else ["shutdown", "/s", "/t", "0"]
        try:
            subprocess.Popen(args, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError:
            pass

    def open_parent_stop_dialog(self):
        """Hộp thoại xác thực phụ huynh (mã PIN cục bộ hoặc tài khoản Server bố mẹ) để tắt nhanh OGK trên máy con."""
        from tkinter import ttk
        tk = self.tk
        if getattr(self, "_stop_win", None) and self._stop_win.winfo_exists():
            self._stop_win.lift()
            return
        w = self._stop_win = tk.Toplevel(self.root)
        w.title("Xác thực phụ huynh · Tắt Open Guardian Kids")
        w.configure(bg=BG, padx=22, pady=18)
        w.geometry("460x390")
        w.resizable(False, False)
        w.attributes("-topmost", True)
        try:
            w.update_idletasks()
            self.platform.bring_window_to_front(w.winfo_id())
        except Exception:
            pass

        tk.Label(w, text="🛑 Tắt tạm thời Open Guardian Kids", bg=BG, fg=RED, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(
            w,
            text="Chỉ phụ huynh mới có quyền tắt. Sau khi tắt, có thể bấm shortcut “Bật Open Guardian Kids” ngoài Desktop để bật lại ngay (không hỏi mật khẩu).",
            bg=BG,
            fg=MUTED,
            wraplength=415,
            justify="left",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(4, 10))

        style = ttk.Style(w)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Stop.TNotebook", background=BG, borderwidth=0)
        style.configure("Stop.TNotebook.Tab", background=GREEN_SOFT, foreground=TEXT, padding=(12, 6), font=("Segoe UI", 9, "bold"))
        style.map("Stop.TNotebook.Tab", background=[("selected", GREEN)], foreground=[("selected", "white")])

        nb = ttk.Notebook(w, style="Stop.TNotebook")
        nb.pack(fill="both", expand=True)

        tab_pin = tk.Frame(nb, bg=CARD, padx=14, pady=12)
        tab_acc = tk.Frame(nb, bg=CARD, padx=14, pady=12)
        nb.add(tab_pin, text="🔑 Mã PIN phụ huynh (Offline)")
        nb.add(tab_acc, text="👤 Tài khoản bố mẹ (Server)")

        tk.Label(tab_pin, text="Nhập mã PIN / mật khẩu tắt nhanh của bố mẹ:", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(4, 6))
        pin_var = tk.StringVar()
        ent_pin = tk.Entry(tab_pin, textvariable=pin_var, show="•", font=("Segoe UI", 14), relief="solid", bd=1, width=24)
        ent_pin.pack(anchor="w", ipady=5)
        ent_pin.focus_set()
        tk.Label(
            tab_pin,
            text="Hoạt động ngay cả khi mất mạng Wi-Fi / máy chủ bố mẹ đang tắt.",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(6, 0))

        tk.Label(tab_acc, text="Email hoặc tên đăng nhập của bố mẹ:", bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        login_var = tk.StringVar()
        ent_login = tk.Entry(tab_acc, textvariable=login_var, font=("Segoe UI", 11), relief="solid", bd=1, width=34)
        ent_login.pack(anchor="w", ipady=4, pady=(2, 8))

        tk.Label(tab_acc, text="Mật khẩu tài khoản bố mẹ:", bg=CARD, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        pw_var = tk.StringVar()
        ent_pw = tk.Entry(tab_acc, textvariable=pw_var, show="•", font=("Segoe UI", 11), relief="solid", bd=1, width=34)
        ent_pw.pack(anchor="w", ipady=4, pady=(2, 0))

        status_lbl = tk.Label(w, text="", bg=BG, fg=RED, font=("Segoe UI", 9, "bold"), wraplength=415, justify="left")
        status_lbl.pack(anchor="w", pady=(8, 6))

        def do_stop(_evt=None):
            idx = nb.index(nb.select())
            payload = {"pin": pin_var.get().strip()} if idx == 0 else {"login": login_var.get().strip(), "password": pw_var.get()}
            status_lbl.config(text="Đang xác thực phụ huynh...", fg=MUTED)
            w.update_idletasks()
            try:
                code, res = self.ipc.call("POST", "/v1/parent-stop", payload, timeout=10)
                if code == 200:
                    status_lbl.config(text="✅ Đã xác thực! Đang tắt Open Guardian Kids...", fg=GREEN)
                    self._dev_bypass = True
                    self._destroy_lock_screen()
                    w.after(400, self.root.destroy)
                else:
                    status_lbl.config(text=res.get("error", "Xác thực thất bại."), fg=RED)
            except Exception as ex:
                status_lbl.config(text=f"Không liên lạc được với dịch vụ OGK: {ex}", fg=RED)

        ent_pin.bind("<Return>", do_stop)
        ent_pw.bind("<Return>", do_stop)

        btn_row = tk.Frame(w, bg=BG)
        btn_row.pack(fill="x", pady=(4, 0))
        tk.Button(btn_row, text="Hủy", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold"), relief="flat", padx=16, pady=7, cursor="hand2", command=w.destroy).pack(side="right", padx=(6, 0))
        tk.Button(btn_row, text="🛑 Xác nhận tắt OGK", bg=RED, fg="white", font=("Segoe UI", 10, "bold"), relief="flat", padx=16, pady=7, cursor="hand2", command=do_stop).pack(side="right")

    def show_about(self):
        self.popup("Open Guardian Kids làm gì?", ABOUT)

    # ------------------------------------------------------------------ cửa sổ chính thân thiện cho bé ("Góc nhỏ của bé")
    def open_window(self, tab=0, subject=None):
        from tkinter import ttk
        tk = self.tk
        if not (self.win and self.win.winfo_exists()):
            self.win = tk.Toplevel(self.root)
            self.win.title("Open Guardian Kids · Góc nhỏ của bé")
            self.win.geometry("540x680")
            self.win.configure(bg=BG)
            self.win.minsize(480, 600)

            style = ttk.Style(self.win)
            try:
                style.theme_use("clam")
            except Exception:
                pass
            style.configure("OGK.TNotebook", background=BG, borderwidth=0)
            style.configure("OGK.TNotebook.Tab", background=GREEN_SOFT, foreground=TEXT, padding=(14, 8), font=("Segoe UI", 10, "bold"))
            style.map("OGK.TNotebook.Tab", background=[("selected", GREEN)], foreground=[("selected", "white")])

            self.nb = ttk.Notebook(self.win, style="OGK.TNotebook")
            self.nb.pack(fill="both", expand=True, padx=10, pady=10)
            self.tabs = [tk.Frame(self.nb, bg=BG, padx=12, pady=10) for _ in range(3)]
            for f, title in zip(self.tabs, ("🌱 Góc của bé", "🙋 Xin bố mẹ", "📜 Quy định của bố mẹ")):
                self.nb.add(f, text=title)
            self.build_home(self.tabs[0])
            self.build_help(self.tabs[1])
            self.build_audit(self.tabs[2])

        self.nb.select(min(tab, 2))
        if subject:
            self._set_req_kind("false-block")
            self.subject_var.set(subject)
        self.win.lift()
        self.win.attributes("-topmost", True)
        self.win.after(250, lambda: self.win.winfo_exists() and self.win.attributes("-topmost", False))
        self.update_window()
        if tab == 1:
            self.load_my_requests()
        elif tab == 2:
            self.load_audit()

    def build_home(self, f):
        tk = self.tk
        garden_card = tk.Frame(f, bg=CARD, highlightbackground=LINE, highlightthickness=1, padx=14, pady=12)
        garden_card.pack(fill="x", pady=(0, 10))
        top_row = tk.Frame(garden_card, bg=CARD)
        top_row.pack(fill="x")
        self.canvas = tk.Canvas(top_row, width=148, height=138, bg=SKY, highlightthickness=0)
        self.canvas.pack(side="left", padx=(0, 14))
        text_col = tk.Frame(top_row, bg=CARD)
        text_col.pack(side="left", fill="both", expand=True)
        self.lbl_hello = tk.Label(text_col, text="Chào bé yêu! 🌱", bg=CARD, fg=GREEN, font=("Segoe UI", 13, "bold"), anchor="w")
        self.lbl_hello.pack(fill="x")
        self.lbl_time = tk.Label(text_col, text="Đang kiểm tra giờ…", bg=CARD, fg=TEXT, font=("Segoe UI", 19, "bold"), anchor="w")
        self.lbl_time.pack(fill="x", pady=(4, 2))
        self.lbl_sub = tk.Label(text_col, text="", bg=CARD, fg=MUTED, font=("Segoe UI", 10), justify="left", wraplength=300, anchor="w")
        self.lbl_sub.pack(fill="x")

        self.prog_canvas = tk.Canvas(garden_card, height=14, bg=GREEN_SOFT, highlightthickness=0)
        self.prog_canvas.pack(fill="x", pady=(10, 4))
        self.lbl_stats = tk.Label(garden_card, text="", bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold"), anchor="w")
        self.lbl_stats.pack(fill="x")

        btn_row = tk.Frame(f, bg=BG)
        btn_row.pack(fill="x", pady=(2, 10))
        tk.Button(
            btn_row,
            text="🙋 Xin thêm giờ",
            bg=GREEN,
            fg="white",
            font=("Segoe UI", 12, "bold"),
            relief="flat",
            pady=12,
            cursor="hand2",
            command=lambda: (self._set_req_kind("add-time"), self.nb.select(1), self.load_my_requests()),
        ).pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.btn_exchange = tk.Button(
            btn_row,
            text="⭐ Đổi điểm học",
            bg=SUN_SOFT,
            fg="#7c5200",
            font=("Segoe UI", 12, "bold"),
            relief="flat",
            pady=12,
            cursor="hand2",
            command=self.open_exchange_popup,
        )
        self.btn_exchange.pack(side="left", fill="x", expand=True, padx=(6, 0))

        used_card = tk.Frame(f, bg=CARD, highlightbackground=LINE, highlightthickness=1, padx=14, pady=10)
        used_card.pack(fill="both", expand=True)
        tk.Label(used_card, text="📋 Hôm nay bé đã dùng", bg=CARD, fg=TEXT, font=("Segoe UI", 11, "bold"), anchor="w").pack(fill="x", pady=(0, 6))
        self.lst = tk.Text(used_card, height=9, state="disabled", relief="flat", bg=BG, fg=TEXT, font=("Segoe UI", 10), padx=10, pady=8)
        self.lst.pack(fill="both", expand=True)
        foot_row = tk.Frame(f, bg=BG)
        foot_row.pack(fill="x", pady=(6, 0))
        tk.Label(
            foot_row,
            text="Tổng đài 111 (miễn phí) · Không chụp màn hình.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 8),
        ).pack(side="left")
        tk.Button(
            foot_row,
            text="🛑 Tắt OGK (Phụ huynh)",
            bg=RED_SOFT,
            fg=RED,
            font=("Segoe UI", 8, "bold"),
            relief="flat",
            padx=8,
            pady=2,
            cursor="hand2",
            command=self.open_parent_stop_dialog,
        ).pack(side="right")

    def draw_plant(self, mood):
        c = self.canvas
        c.delete("all")
        c.create_rectangle(0, 112, 148, 138, fill="#d9efe2", outline="")
        c.create_polygon(46, 102, 102, 102, 94, 132, 54, 132, fill=SOIL, outline="")
        c.create_rectangle(42, 96, 106, 105, fill="#a36b49", outline="")
        stem_top = 48 if mood == "happy" else (58 if mood == "ok" else 72)
        leaf_color = GREEN if mood != "sleepy" else "#8aa896"
        c.create_line(74, 96, 74, stem_top, width=6, fill=leaf_color)
        c.create_oval(38, stem_top + 4, 74, stem_top + 28, fill=leaf_color, outline="")
        c.create_oval(74, stem_top - 4, 112, stem_top + 22, fill=leaf_color, outline="")
        if mood == "happy":
            c.create_oval(64, 24, 84, 44, fill="#f7c948", outline="")
            c.create_oval(69, 29, 79, 39, fill="#fff6d6", outline="")
        elif mood == "sleepy":
            c.create_text(114, 34, text="z Z", font=("Segoe UI", 11, "bold"), fill="#5a7684")
        face = {"happy": "◠ ‿ ◠", "ok": "• ‿ •", "sleepy": "- ﹏ -"}.get(mood, "• ‿ •")
        c.create_text(74, 116, text=face, font=("Segoe UI", 10, "bold"), fill="white")

    def update_window(self):
        s = self.state or {}
        child_name = s.get("child") or "bé"
        self.lbl_hello.config(text=f"Chào {child_name}! 🌱")
        if s.get("applies") is False:
            self.draw_plant("ok")
            self.lbl_time.config(text="Không bị giới hạn")
            self.lbl_sub.config(text="Tài khoản này không áp dụng giới hạn giờ dùng máy.")
            return
        garden = s.get("garden") or {}
        mood = garden.get("mood", "ok")
        self.draw_plant(mood)
        rem = s.get("remaining_sec")
        used = s.get("used_sec", 0)
        edu = garden.get("education_sec", 0)
        self.lbl_time.config(
            text=(f"Còn {fmt_min(rem)}" if rem is not None else "Không giới hạn"),
            fg=RED if (rem is not None and rem <= 0) else (SUN if (rem is not None and rem < 600) else TEXT),
        )
        msg = {
            "sleepy": "Bé ngồi máy hơi lâu rồi, đứng dậy vươn vai nhìn xa cho đỡ mỏi mắt nhé!",
            "happy": "Cây xanh mướt vì hôm nay bé học tập rất chăm chỉ nè!",
            "ok": "Cây nhỏ đang lớn lên cùng bé mỗi ngày!",
        }.get(mood, "Cây nhỏ đang lớn lên cùng bé!")
        if s.get("stale"):
            msg += " (Máy đang ngoại tuyến lâu ngày, một số nhóm giải trí tạm khóa.)"
        self.lbl_sub.config(text=msg)

        total = used + max(0, rem or 0)
        pct = min(1.0, used / total) if (rem is not None and total > 0) else 0.0
        pc = self.prog_canvas
        pc.delete("all")
        w = max(pc.winfo_width(), 440)
        bar_col = RED if (rem is not None and rem <= 0) else (SUN if (rem is not None and rem < 600) else GREEN)
        pc.create_rectangle(0, 0, int(w * pct), 14, fill=bar_col, outline="")
        self.lbl_stats.config(text=f"⏱ Đã dùng hôm nay: {fmt_min(used)}   ·   📚 Học tập: {fmt_min(edu)}")

        ltp = s.get("ltp") or {}
        avail = int(ltp.get("available_min", 0))
        if not ltp.get("enabled"):
            self.btn_exchange.config(text="⭐ Đổi điểm học (tắt)", bg="#ecefed", fg=MUTED)
        elif avail > 0:
            self.btn_exchange.config(text=f"⭐ Đổi ngay +{avail} phút!", bg=SUN, fg="white")
        else:
            self.btn_exchange.config(text="⭐ Đổi điểm học (0 phút)", bg=SUN_SOFT, fg="#7c5200")

        try:
            _, t = self.ipc.call("GET", "/v1/today")
            lines = []
            if t.get("apps"):
                lines.append("💻 Ứng dụng đã mở:")
                for n, v in t["apps"][:5]:
                    lines.append(f"   • {n.replace('.exe', '')}: {fmt_min(v)}")
            if t.get("domains"):
                if lines:
                    lines.append("")
                lines.append("🌐 Trang web đã xem:")
                for n, v in t["domains"][:5]:
                    lines.append(f"   • {n}: {fmt_min(v)}")
            groups = s.get("groups") or {}
            if groups:
                if lines:
                    lines.append("")
                lines.append("🎯 Giờ theo nhóm hôm nay:")
                for g in groups.values():
                    lines.append(f"   • {g['label']}: đã dùng {fmt_min(g['used_sec'])} / {fmt_min(g['budget_sec'])}")
            if not lines:
                lines = ["Hôm nay bé mới bắt đầu dùng máy. Chúc bé học tập vui vẻ nhé! 🌟"]
            self.lst.config(state="normal")
            self.lst.delete("1.0", "end")
            self.lst.insert("1.0", "\n".join(lines))
            self.lst.config(state="disabled")
        except Exception:
            pass

    def open_exchange_popup(self):
        tk = self.tk
        if self._exchange_win and self._exchange_win.winfo_exists():
            self._exchange_win.lift()
            return
        w = self._exchange_win = tk.Toplevel(self.root)
        w.title("⭐ Đổi giờ học lấy giờ chơi")
        w.configure(bg=BG, padx=22, pady=18)
        w.attributes("-topmost", True)
        ltp = (self.state or {}).get("ltp") or {}
        avail = int(ltp.get("available_min", 0))
        tk.Label(w, text="⭐ Học chăm được thưởng giờ chơi!", bg=BG, fg=GREEN, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(
            w,
            text="Khi bé học trên các trang giáo dục (Scratch, Khan Academy, Violympic…), bé sẽ tích lũy thêm phút chơi tự động!",
            bg=BG,
            fg=MUTED,
            wraplength=380,
            justify="left",
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(6, 10))
        lbl = tk.Label(
            w,
            text=(f"Bé đang có: {avail} phút thưởng để đổi 🎉" if ltp.get("enabled") else "Bố mẹ chưa bật tính năng này."),
            bg=CARD,
            fg=TEXT,
            font=("Segoe UI", 12, "bold"),
            padx=12,
            pady=10,
            highlightbackground=LINE,
            highlightthickness=1,
        )
        lbl.pack(fill="x", pady=(0, 12))
        status_lbl = tk.Label(w, text="", bg=BG, fg=GREEN, font=("Segoe UI", 10, "bold"), wraplength=380, justify="left")

        def do_ex(m):
            try:
                code, res = self.ipc.call("POST", "/v1/exchange", {"minutes": m})
                if code == 200:
                    status_lbl.config(text=f"Tuyệt vời! Bé vừa đổi thành công +{res['minutes']} phút chơi 🎉", fg=GREEN)
                    self.poll()
                    new_avail = int(((self.state or {}).get("ltp") or {}).get("available_min", max(0, avail - m)))
                    lbl.config(text=f"Bé còn lại: {new_avail} phút thưởng")
                else:
                    status_lbl.config(text=res.get("error", "Chưa đổi được."), fg=RED)
            except Exception:
                status_lbl.config(text="Không kết nối được, bé thử lại nhé.", fg=RED)

        row = tk.Frame(w, bg=BG)
        row.pack(fill="x", pady=(0, 8))
        for m in (5, 10, 15):
            tk.Button(
                row,
                text=f"Đổi +{m} phút",
                bg=GREEN if (ltp.get("enabled") and avail >= m) else "#d8e3dd",
                fg="white" if (ltp.get("enabled") and avail >= m) else MUTED,
                font=("Segoe UI", 11, "bold"),
                relief="flat",
                pady=9,
                cursor="hand2",
                command=lambda mins=m: do_ex(mins),
            ).pack(side="left", fill="x", expand=True, padx=4)
        status_lbl.pack(anchor="w", pady=(4, 8))
        tk.Button(w, text="Đóng", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold"), relief="flat", padx=16, pady=6, command=w.destroy).pack(anchor="e")

    def build_help(self, f):
        tk = self.tk
        self.kind = tk.StringVar(value="add-time")
        self.min_var = tk.IntVar(value=15)
        self.subject_var = tk.StringVar()

        mode_row = tk.Frame(f, bg=BG)
        mode_row.pack(fill="x", pady=(0, 10))
        self.btn_mode_time = tk.Button(
            mode_row, text="⏰ Xin thêm giờ", font=("Segoe UI", 11, "bold"), relief="flat", pady=9, cursor="hand2",
            command=lambda: self._set_req_kind("add-time"),
        )
        self.btn_mode_time.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.btn_mode_block = tk.Button(
            mode_row, text="🔓 Báo chặn nhầm", font=("Segoe UI", 11, "bold"), relief="flat", pady=9, cursor="hand2",
            command=lambda: self._set_req_kind("false-block"),
        )
        self.btn_mode_block.pack(side="left", fill="x", expand=True, padx=(4, 0))

        self.frm_minutes = tk.Frame(f, bg=CARD, highlightbackground=LINE, highlightthickness=1, padx=12, pady=10)
        self.frm_minutes.pack(fill="x", pady=(0, 10))
        tk.Label(self.frm_minutes, text="Bé muốn xin thêm bao nhiêu phút?", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        min_row = tk.Frame(self.frm_minutes, bg=CARD)
        min_row.pack(fill="x", pady=(6, 0))
        self.min_btns = {}
        for m in (10, 15, 30):
            b = tk.Button(
                min_row, text=f"+{m} phút", font=("Segoe UI", 11, "bold"), relief="flat", pady=8, cursor="hand2",
                command=lambda val=m: self._select_minutes(val),
            )
            b.pack(side="left", fill="x", expand=True, padx=4)
            self.min_btns[m] = b

        self.frm_subject = tk.Frame(f, bg=CARD, highlightbackground=LINE, highlightthickness=1, padx=12, pady=10)
        tk.Label(self.frm_subject, text="Tên trang web hoặc ứng dụng bị chặn nhầm:", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Entry(self.frm_subject, textvariable=self.subject_var, font=("Segoe UI", 11), relief="flat", bg=BG).pack(fill="x", ipady=5, pady=(6, 0))

        msg_card = tk.Frame(f, bg=CARD, highlightbackground=LINE, highlightthickness=1, padx=12, pady=10)
        msg_card.pack(fill="x", pady=(0, 10))
        tk.Label(msg_card, text="Bấm chọn nhanh lý do (hoặc tự gõ):", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        chips_top = tk.Frame(msg_card, bg=CARD)
        chips_top.pack(fill="x", pady=(6, 4))
        chips_bot = tk.Frame(msg_card, bg=CARD)
        chips_bot.pack(fill="x", pady=(0, 6))
        for idx, reason in enumerate(QUICK_REASONS):
            parent = chips_top if idx < 2 else chips_bot
            tk.Button(
                parent,
                text=reason,
                bg=GREEN_SOFT,
                fg=TEXT,
                font=("Segoe UI", 9),
                relief="flat",
                padx=8,
                pady=4,
                cursor="hand2",
                command=lambda r=reason: (self.msg.delete("1.0", "end"), self.msg.insert("1.0", r)),
            ).pack(side="left", fill="x", expand=True, padx=3)
        self.msg = tk.Text(msg_card, height=3, font=("Segoe UI", 10), relief="flat", bg=BG, padx=8, pady=6)
        self.msg.pack(fill="x")

        tk.Button(
            f,
            text="📨 Gửi cho bố mẹ",
            bg=GREEN,
            fg="white",
            font=("Segoe UI", 12, "bold"),
            relief="flat",
            pady=11,
            cursor="hand2",
            command=self.send_request,
        ).pack(fill="x", pady=(0, 6))
        self.help_status = tk.Label(f, text="", bg=BG, fg=GREEN, font=("Segoe UI", 10, "bold"), wraplength=460, justify="left")
        self.help_status.pack(anchor="w")

        tk.Label(f, text="📬 Phản hồi của bố mẹ gần đây:", bg=BG, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(8, 4))
        self.req_hist = tk.Text(f, height=5, state="disabled", relief="flat", bg=CARD, fg=TEXT, font=("Segoe UI", 9), padx=10, pady=6)
        self.req_hist.pack(fill="both", expand=True)

        self._set_req_kind("add-time")
        self._select_minutes(15)

    def _set_req_kind(self, kind):
        self.kind.set(kind)
        is_time = kind == "add-time"
        self.btn_mode_time.config(bg=GREEN if is_time else CARD, fg="white" if is_time else TEXT)
        self.btn_mode_block.config(bg=GREEN if not is_time else CARD, fg="white" if not is_time else TEXT)
        if is_time:
            self.frm_subject.pack_forget()
            self.frm_minutes.pack(fill="x", pady=(0, 10), after=self.btn_mode_time.master)
        else:
            self.frm_minutes.pack_forget()
            self.frm_subject.pack(fill="x", pady=(0, 10), after=self.btn_mode_time.master)

    def _select_minutes(self, val):
        self.min_var.set(val)
        for m, b in self.min_btns.items():
            b.config(bg=GREEN if m == val else GREEN_SOFT, fg="white" if m == val else TEXT)

    def send_request(self):
        try:
            code, res = self.ipc.call(
                "POST",
                "/v1/request",
                {
                    "kind": self.kind.get(),
                    "subject": self.subject_var.get().strip(),
                    "minutes": self.min_var.get(),
                    "message": self.msg.get("1.0", "end").strip(),
                },
                timeout=10,
            )
            ok = code in (200, 202)
            txt = res.get("message") or ("Đã gửi cho bố mẹ rồi nè! Chờ bố mẹ trả lời nhé 💚" if ok else res.get("error", "Có lỗi xảy ra."))
            self.help_status.config(text=txt, fg=GREEN if ok else RED)
            if ok:
                self.msg.delete("1.0", "end")
                self.load_my_requests()
        except Exception:
            self.help_status.config(text="Chưa gửi được lúc này, bé thử lại nhé.", fg=RED)

    def load_my_requests(self):
        st_vi = {"pending": "⏳ đang chờ bố mẹ", "approved": "✅ bố mẹ đồng ý!", "denied": "❌ bố mẹ chưa đồng ý"}
        try:
            code, res = self.ipc.call("GET", "/v1/requests", timeout=6)
            rows = res.get("items", []) if code == 200 else []
            lines = []
            for r in rows[:6]:
                t = datetime.datetime.fromtimestamp(r.get("created_at", 0)).strftime("%d/%m %H:%M")
                what = f"Xin +{r.get('minutes', 15)} phút" if r.get("kind") == "add-time" else f"Báo chặn nhầm ({r.get('subject')})"
                lines.append(f"• {t} — {what}: {st_vi.get(r.get('status'), r.get('status'))}")
            text = "\n".join(lines) if lines else "Bé chưa gửi yêu cầu nào."
        except Exception:
            text = "Chưa tải được danh sách yêu cầu."
        self.req_hist.config(state="normal")
        self.req_hist.delete("1.0", "end")
        self.req_hist.insert("1.0", text)
        self.req_hist.config(state="disabled")

    def build_audit(self, f):
        tk = self.tk
        tk.Label(f, text="📜 Bố mẹ đã chỉnh những gì? (bé luôn xem được)", bg=BG, fg=TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        tk.Label(
            f,
            text="Mọi thay đổi giờ chơi hoặc danh sách trang web đều hiện rõ ở đây để hai bên cùng biết.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", pady=(2, 8))
        self.audit_txt = tk.Text(f, height=20, state="disabled", relief="flat", bg=CARD, fg=TEXT, font=("Segoe UI", 10), padx=12, pady=10)
        self.audit_txt.pack(fill="both", expand=True, pady=(0, 8))
        tk.Button(f, text="🔄 Làm mới danh sách", bg=GREEN_SOFT, fg=TEXT, font=("Segoe UI", 10, "bold"), relief="flat", padx=14, pady=7, cursor="hand2", command=self.load_audit).pack(anchor="w")
        self.load_audit()

    def load_audit(self):
        try:
            code, res = self.ipc.call("GET", "/v1/audit", timeout=8)
            rows = res.get("items", []) if code == 200 else []
            text = "\n".join(_humanize_audit(a) for a in rows[:40]) or res.get("error", "Chưa có thay đổi nào.")
        except Exception:
            text = "Chưa tải được nhật ký lúc này (máy đang ngoại tuyến)."
        self.audit_txt.config(state="normal")
        self.audit_txt.delete("1.0", "end")
        self.audit_txt.insert("1.0", text)
        self.audit_txt.config(state="disabled")


def main():
    plat = get_platform()
    if plat.acquire_single_instance("Local\\OGK_Tray_SingleInstance") is None:
        return
    TrayApp(AgentConfig.load()).run()


if __name__ == "__main__":
    main()
````

## File: installer/core.py
````python
"""Các bước cài đặt / gỡ cài đặt Open Guardian Kids. Không có giao diện ở đây: wizard.py chỉ gọi các hàm này."""
from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


from agent.config import VERSION, default_home
from common.installcode import InstallCodeError, parse_install_code
from server.tls import ensure_cert, local_ips

from .pairing import PairingError, authenticate_server, discover, find_server, normalize_server
from .system import System

SERVICE_AGENT, SERVICE_SERVER = "OpenGuardKids", "OpenGuardKidsServer"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenGuardKids"
FW_RULES = ("OGK Server (TCP)", "OGK Server (UDP)")
Progress = Callable[[int, str], None]


class InstallError(Exception):
    """Thông điệp tiếng Việt cho người không rành kỹ thuật (có gợi ý cách xử lý)."""


@dataclass
class Paths:
    install_dir: Path
    server_data: Path
    agent_home: Path
    public_desktop: Path
    start_menu: Path
    port: int = 8443
    discovery_port: int | None = None

    @property
    def exe(self) -> Path: return self.install_dir / "ogk.exe"
    @property
    def downloads(self) -> Path: return self.server_data / "downloads"

    @classmethod
    def from_env(cls) -> "Paths":
        pd = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
        return cls(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "OpenGuardKids", pd / "OpenGuardKidsServer", default_home(),
                   Path(os.environ.get("PUBLIC", "C:/Users/Public")) / "Desktop", pd / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Open Guardian Kids")


def _need_admin(s: System):
    if not s.is_admin():
        raise InstallError("Cần quyền quản trị (Administrator). Hãy bấm chuột phải vào OGK-Setup.exe rồi chọn “Run as administrator”.")


def _scaled(progress: Progress, lo: int, hi: int) -> Progress:
    return lambda pct, text: progress(lo + (hi - lo) * pct // 100, text)


# ---------------------------------------------------------------- các bước dùng chung
def _service_stopped(s: System, name: str) -> bool:
    rc, out = s.run(["sc.exe", "query", name])
    return rc != 0 or "STOPPED" in out or not any(k in out for k in ("RUNNING", "PENDING"))


def stop_running(s: System, timeout: float = 20) -> list[str]:
    """Dừng dịch vụ và tiến trình ogk.exe của lần cài trước để Windows không khóa tệp khi chép đè. Trả về các dịch vụ đang chạy."""
    running = [n for n in (SERVICE_AGENT, SERVICE_SERVER) if "RUNNING" in s.run(["sc.exe", "query", n])[1]]
    for name in (SERVICE_AGENT, SERVICE_SERVER):
        s.run(["sc.exe", "stop", name])
    end = time.monotonic() + timeout
    while not all(_service_stopped(s, n) for n in (SERVICE_AGENT, SERVICE_SERVER)) and time.monotonic() < end:
        s.sleep(0.5)
    s.run(["taskkill", "/F", "/T", "/IM", "ogk.exe", "/FI", f"PID ne {os.getpid()}"])
    return running


def copy_program(s: System, p: Paths, reinstalling: str = "", attempts: int = 5):
    """Chép chương trình; dịch vụ của vai trò còn lại (máy vừa là máy bố mẹ vừa là máy con) được bật lại ngay sau khi chép."""
    src = s.payload_dir()
    if not s.exists(src):
        raise InstallError("Bộ cài bị thiếu tệp chương trình. Hãy tải lại OGK-Setup.exe rồi thử lại.")
    running = stop_running(s) if s.exists(p.install_dir) else []
    for i in range(attempts):
        try:
            s.copy_tree(src, p.install_dir)
            break
        except OSError as e:
            if i == attempts - 1:
                raise InstallError(f"Không chép được chương trình vào {p.install_dir} vì tệp đang bị chương trình khác dùng. "
                                   f"Hãy khởi động lại máy rồi chạy lại OGK-Setup.exe. ({str(e)[:160]})")
            s.sleep(2)
            stop_running(s, timeout=5)
    for name in running:
        if name != reinstalling:
            s.run(["sc.exe", "start", name])
    if SERVICE_SERVER in running and reinstalling != SERVICE_SERVER:
        s.wait_https(f"https://127.0.0.1:{p.port}/healthz", 45)


def public_networks(s: System) -> list[str]:
    """Tên các mạng Windows đang xếp loại “Công cộng”: tường lửa (chỉ mở cho mạng Private) sẽ chặn máy của con."""
    rc, out = s.run(["powershell", "-NoProfile", "-Command",
                     "Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Public' | ForEach-Object { $_.Name }"], timeout=30)
    return [line.strip() for line in out.splitlines() if line.strip()] if rc == 0 else []


def register_service(s: System, p: Paths, name: str, display: str, arg: str, desc: str):
    s.run(["sc.exe", "stop", name])
    s.run(["sc.exe", "delete", name])
    rc, out = s.run(["sc.exe", "create", name, "binPath=", f'"{p.exe}" {arg}', "start=", "auto", "obj=", "LocalSystem", "DisplayName=", display])
    if rc != 0:
        raise InstallError(f"Windows không cho tạo dịch vụ “{display}”. Hãy chắc chắn bạn đang chạy bằng quyền quản trị. ({out.strip()[:120]})")
    s.run(["sc.exe", "description", name, desc])
    s.run(["sc.exe", "failure", name, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000"])  # tự khởi động lại khi bị dừng


def start_service(s: System, name: str, display: str):
    rc, out = s.run(["sc.exe", "start", name])
    if rc != 0 and "1056" not in out:  # 1056 = đã chạy rồi
        raise InstallError(f"Dịch vụ “{display}” không khởi động được. ({out.strip()[:120]})")


def register_uninstall(s: System, p: Paths):
    """Hiện trong Settings → Apps để gỡ như phần mềm bình thường (công khai, không giấu)."""
    s.reg_set(UNINSTALL_KEY, "DisplayName", "Open Guardian Kids")
    s.reg_set(UNINSTALL_KEY, "DisplayVersion", VERSION)
    s.reg_set(UNINSTALL_KEY, "Publisher", "Open Guardian Kids")
    s.reg_set(UNINSTALL_KEY, "InstallLocation", str(p.install_dir))
    s.reg_set(UNINSTALL_KEY, "DisplayIcon", str(p.exe))
    s.reg_set(UNINSTALL_KEY, "UninstallString", f'"{p.exe}" uninstall')
    s.reg_set(UNINSTALL_KEY, "NoModify", 1, "DWORD")
    s.reg_set(UNINSTALL_KEY, "NoRepair", 1, "DWORD")


def _rollback(s: System, p: Paths, services: list[str], created_dir: bool):
    for name in services:
        s.run(["sc.exe", "stop", name])
        s.run(["sc.exe", "delete", name])
    if created_dir:
        s.remove_tree(p.install_dir)


def _cleanup_stray_agent_on_parent(s: System, p: Paths):
    """Nếu máy từng cài/chạy Agent của máy con, dừng dịch vụ Agent và khôi phục DNS/DoH/Task Manager."""
    s.run(["sc.exe", "stop", SERVICE_AGENT])
    s.run(["sc.exe", "delete", SERVICE_AGENT])
    s.reg_delete_value(RUN_KEY, "OpenGuardKidsTray")
    dns_state = p.agent_home / "run" / "dns_prev.json"
    if s.exists(p.exe):
        s.run([str(p.exe), "agent", "restore"])
    elif s.exists(dns_state):
        try:
            from agent.winapi import get_platform
            plat = get_platform()
            plat.restore_dns(dns_state)
            plat.set_browser_doh_policy(False)
            plat.set_taskmgr_policy(False)
            plat.flush_dns()
        except Exception:
            pass


# ---------------------------------------------------------------- máy của bố mẹ
def install_server(s: System, p: Paths, progress: Progress, copy_files: bool = True) -> dict:
    _need_admin(s)
    fresh = not s.exists(p.install_dir)
    try:
        if copy_files:
            progress(5, "Đang chép chương trình…")
            copy_program(s, p, SERVICE_SERVER)
        progress(15, "Đang đảm bảo máy bố mẹ không chạy bộ lọc/khóa của máy con…")
        _cleanup_stray_agent_on_parent(s, p)
        progress(25, "Đang tạo chứng chỉ bảo mật cho gia đình…")
        s.makedirs(p.server_data)
        s.secure_dir(p.server_data, users_read=False)  # dữ liệu và khóa chỉ SYSTEM/Administrators đọc được
        cert, _key, fp = ensure_cert(p.server_data / "certs")
        progress(40, "Đang cho phép máy của con trong mạng gia đình kết nối…")
        for rule in FW_RULES:
            s.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"])
        s.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={FW_RULES[0]}", "dir=in", "action=allow", "protocol=TCP",
               f"localport={p.port}", "profile=private"])   # chỉ mạng Private (nhà), không mở ra mạng công cộng
        s.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={FW_RULES[1]}", "dir=in", "action=allow", "protocol=UDP",
               "localport=48600", "profile=private"])
        s.run(["certutil", "-addstore", "-f", "Root", str(cert)])   # để trình duyệt trên máy này không cảnh báo
        progress(55, "Đang cài dịch vụ bảng điều khiển…")
        register_service(s, p, SERVICE_SERVER, "Open Guardian Kids - Bảng điều khiển phụ huynh", "server-service",
                         "Bảng điều khiển của Open Guardian Kids trong mạng gia đình.")
        own = s.own_exe()
        if own:  # chia sẻ bộ cài để phụ huynh tải về máy của con từ bảng điều khiển
            s.copy_file(own, p.downloads / "OGK-Setup.exe")
        progress(70, "Đang khởi động bảng điều khiển…")
        start_service(s, SERVICE_SERVER, "Bảng điều khiển")
        if not s.wait_https(f"https://127.0.0.1:{p.port}/healthz", 45):
            raise InstallError("Bảng điều khiển không khởi động được. Hãy khởi động lại máy rồi chạy lại OGK-Setup.exe.")
        progress(90, "Đang tạo lối tắt…")
        url = f"https://localhost:{p.port}"
        fallback_shortcut = f"[InternetShortcut]\nURL={url}\n"
        if s.exists(p.exe):
            cmd_path = p.install_dir / "open_dashboard.cmd"
            lnk_desktop = p.public_desktop / "Bảng điều khiển OGK.lnk"
            lnk_menu = p.start_menu / "Bảng điều khiển phụ huynh.lnk"
            s.write_text(cmd_path, f'@echo off\r\nnet start {SERVICE_SERVER} >nul 2>&1\r\ntimeout /t 1 /nobreak >nul\r\nstart "" "{url}"\r\n')
            s.write_text(p.public_desktop / "Bảng điều khiển OGK.url", fallback_shortcut)
            s.write_text(p.start_menu / "Bảng điều khiển phụ huynh.url", fallback_shortcut)
            ps_lnk = (
                f'$ws = New-Object -ComObject WScript.Shell; '
                f'$sc = $ws.CreateShortcut("{lnk_desktop}"); '
                f'$sc.TargetPath = "{cmd_path}"; '
                f'$sc.WorkingDirectory = "{p.install_dir}"; '
                f'$sc.IconLocation = "{p.exe},0"; '
                f'$sc.Save(); '
                f'$sm = New-Object -ComObject WScript.Shell; '
                f'$sc2 = $sm.CreateShortcut("{lnk_menu}"); '
                f'$sc2.TargetPath = "{cmd_path}"; '
                f'$sc2.WorkingDirectory = "{p.install_dir}"; '
                f'$sc2.IconLocation = "{p.exe},0"; '
                f'$sc2.Save()'
            )
            s.run(["powershell", "-NoProfile", "-Command", ps_lnk], timeout=20)
        else:
            s.write_text(p.public_desktop / "Bảng điều khiển OGK.url", fallback_shortcut)
            s.write_text(p.start_menu / "Bảng điều khiển phụ huynh.url", fallback_shortcut)
        register_uninstall(s, p)
        ip = (local_ips() or ["127.0.0.1"])[0]
        progress(100, "Xong!")
        return {"fingerprint": fp, "local_url": url, "lan_url": f"https://{ip}:{p.port}", "public_networks": public_networks(s)}
    except InstallError:
        _rollback(s, p, [SERVICE_SERVER], fresh)
        raise


# ---------------------------------------------------------------- máy của con
NO_PARENT_FOUND = ("Không tìm thấy máy của bố mẹ trong mạng (không máy nào trả lời). Thường do:\n"
                   "• Máy bố mẹ đang để mạng ở chế độ “Công cộng” (Public) nên tường lửa chặn. Trên máy bố mẹ: Settings → Network & internet → "
                   "Wi-Fi/Ethernet → chọn “Private network”.\n"
                   "• Hai máy không cùng Wi-Fi/mạng, hoặc dùng Wi-Fi khách (thường chặn các máy thấy nhau).\n"
                   "• Máy bố mẹ đang tắt hoặc chưa cài “Máy của bố mẹ”.\n"
                   "Hoặc bấm “Nâng cao” và nhập địa chỉ hiện trên bảng điều khiển của bố mẹ (ví dụ 192.168.1.10).")


def _friendly_enroll_error(msg: str) -> str:
    if "hết hạn" in msg or "không đúng" in msg:
        return "Mã cài đặt không đúng hoặc đã hết hạn (mã chỉ dùng được một lần trong 10 phút). Hãy tạo mã mới trên bảng điều khiển của bố mẹ."
    if "Thử quá nhiều" in msg:
        return "Bạn đã thử quá nhiều lần. Hãy đợi một phút rồi thử lại."
    return f"Ghép đôi không thành công: {msg}"


def create_child_resume_shortcut(s: System, p: Paths):
    """Tạo shortcut trên Desktop của máy con để bật lại OGK bất cứ lúc nào mà không hỏi mật khẩu."""
    if not s.exists(p.exe):
        return
    lnk_desktop = p.public_desktop / "Bật Open Guardian Kids.lnk"
    lnk_menu = p.start_menu / "Bật Open Guardian Kids.lnk"
    s.makedirs(p.start_menu)
    ps_lnk = (
        f'$ws = New-Object -ComObject WScript.Shell; '
        f'$sc = $ws.CreateShortcut("{lnk_desktop}"); '
        f'$sc.TargetPath = "{p.exe}"; '
        f'$sc.Arguments = "child-resume"; '
        f'$sc.WorkingDirectory = "{p.install_dir}"; '
        f'$sc.IconLocation = "{p.exe},0"; '
        f'$sc.Description = "Bật lại Open Guardian Kids"; '
        f'$sc.Save(); '
        f'$sc2 = $ws.CreateShortcut("{lnk_menu}"); '
        f'$sc2.TargetPath = "{p.exe}"; '
        f'$sc2.Arguments = "child-resume"; '
        f'$sc2.WorkingDirectory = "{p.install_dir}"; '
        f'$sc2.IconLocation = "{p.exe},0"; '
        f'$sc2.Description = "Bật lại Open Guardian Kids"; '
        f'$sc2.Save()'
    )
    s.run(["powershell", "-NoProfile", "-Command", ps_lnk], timeout=20)


def install_child(s: System, p: Paths, progress: Progress, install_code: str, server: str | None = None,
                  monitored_users: list[str] | None = None, accept: bool = False, copy_files: bool = True,
                  allow_insecure: bool = False, parent_pin: str = "") -> dict:
    from agent.bootstrap import enroll
    from agent.config import AgentConfig
    from agent.sync_client import Offline
    if not accept:
        raise InstallError("Cần tích xác nhận bạn là cha/mẹ hoặc người giám hộ hợp pháp và đồng ý trước khi cài đặt.")
    _need_admin(s)
    try:
        enroll_code, check = parse_install_code(install_code)
    except InstallCodeError as e:
        raise InstallError(str(e))
    progress(5, "Đang tìm máy của bố mẹ trong mạng…")
    try:
        if server:
            scheme, host, port = normalize_server(server)
            url, fp = f"{scheme}://{host}:{port}", authenticate_server(scheme, host, port, check, allow_insecure)
        else:
            kw = {"port": p.discovery_port} if p.discovery_port else {}
            found = find_server(check, discover(**kw), allow_insecure)
            if not found:
                raise InstallError(NO_PARENT_FOUND)
            url, fp = found
    except PairingError as e:
        raise InstallError(str(e))
    progress(25, f"Đã xác nhận đúng máy của bố mẹ ({url}) ✓")
    fresh = not s.exists(p.install_dir)
    try:
        if copy_files:
            progress(35, "Đang chép chương trình…")
            copy_program(s, p, SERVICE_AGENT)
        progress(55, "Đang kết nối với bố mẹ…")
        from agent.config import hash_pin
        pin_clean = (parent_pin or "").strip()
        cfg = AgentConfig(
            home=p.agent_home,
            allow_insecure=allow_insecure,
            monitored_users=list(monitored_users or []),
            parent_pin_hash=hash_pin(pin_clean) if pin_clean else "",
        )
        try:
            res = enroll(cfg, url, fp or "", enroll_code)
        except Offline:
            raise InstallError("Mất kết nối tới máy của bố mẹ giữa chừng. Hãy thử lại.")
        except RuntimeError as e:
            raise InstallError(_friendly_enroll_error(str(e)))
        progress(75, "Đang cài dịch vụ đồng hành…")
        register_service(s, p, SERVICE_AGENT, "Open Guardian Kids Agent", "agent-service",
                         "Công cụ đồng hành giúp trẻ dùng máy lành mạnh. Minh bạch: biểu tượng khay luôn hiển thị.")
        s.reg_set(RUN_KEY, "OpenGuardKidsTray", f'"{p.exe}" tray')   # biểu tượng khay chạy khi đăng nhập (luôn hiện diện)
        start_service(s, SERVICE_AGENT, "Open Guardian Kids")
        create_child_resume_shortcut(s, p)
        register_uninstall(s, p)
        progress(100, "Xong!")
        return {"child": res["child_name"], "server": url}
    except InstallError:
        _rollback(s, p, [SERVICE_AGENT], fresh and copy_files)
        raise


# ---------------------------------------------------------------- gỡ cài đặt
def uninstall(s: System, p: Paths, progress: Progress, keep_data: bool = False):
    _need_admin(s)
    progress(10, "Đang dừng các dịch vụ…")
    for name in (SERVICE_AGENT, SERVICE_SERVER):
        s.run(["sc.exe", "stop", name])
    progress(30, "Đang trả lại cấu hình mạng như ban đầu…")
    if s.exists(p.exe):
        s.run([str(p.exe), "agent", "restore"])   # trả DNS gốc, gỡ chính sách DoH
    for name in (SERVICE_AGENT, SERVICE_SERVER):
        s.run(["sc.exe", "delete", name])
    progress(55, "Đang gỡ các mục khỏi Windows…")
    s.reg_delete_value(RUN_KEY, "OpenGuardKidsTray")
    s.reg_delete_key(UNINSTALL_KEY)
    for rule in FW_RULES:
        s.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"])
    s.run(["certutil", "-delstore", "Root", socket.gethostname()])
    s.remove_file(p.public_desktop / "Bảng điều khiển OGK.url")
    s.remove_file(p.public_desktop / "Bảng điều khiển OGK.lnk")
    s.remove_file(p.public_desktop / "Bật Open Guardian Kids.lnk")
    s.remove_file(p.install_dir / "open_dashboard.cmd")
    s.remove_tree(p.start_menu)
    s.run(["ipconfig", "/flushdns"])
    progress(80, "Đang xóa tệp…")
    if not keep_data:
        s.remove_tree(p.agent_home)
        s.remove_tree(p.server_data)
    s.delete_later(p.install_dir)   # chương trình đang chạy không tự xóa mình ngay được
    progress(100, "Đã gỡ Open Guardian Kids.")
````

## File: server/routers/parent_api.py
````python
"""API JSON cho bảng điều khiển phụ huynh. Mọi truy vấn đều lọc theo quyền sở hữu (chống IDOR)."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import services
from ..deps import client_ip, csrf_check, get_db, owned_child, owned_device, require_role
from ..models import Child, ChildRequest, ChildTask, Device, EnrollCode, User, now
from common.installcode import make_install_code
from ..security import hash_password, new_enroll_code, password_problem, sha256hex

router = APIRouter(prefix="/api/parent")
parent_only = Depends(require_role("parent"))


class ChildIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    age: int = Field(default=9, ge=3, le=17)


class CommandIn(BaseModel):
    action: str
    minutes: int = Field(default=15, ge=1, le=240)
    device_id: str | None = None


class DecideIn(BaseModel):
    approve: bool
    minutes: int | None = Field(default=None, ge=1, le=240)
    response: str = Field(default="", max_length=300)


class ViewerIn(BaseModel):
    username: str = Field(min_length=3, max_length=60)
    password: str


class TaskIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    reward_minutes: int = Field(default=15, ge=1, le=180)


class TaskDecideIn(BaseModel):
    approve: bool


def _emit(request: Request, parent_id: int | None, child_id: int | None, event_type: str, **extra):
    hub = getattr(request.app.state, "parent_hub", None)
    if hub is not None:
        hub.notify({"type": event_type, "child_id": child_id, "ts": now(), **extra}, parent_id=parent_id, child_id=child_id)


def _child_status(request: Request, db: Session, c: Child) -> dict:
    devs = []
    pol_ver = services.get_policy_row(db, c).version
    for d in db.scalars(select(Device).where(Device.child_id == c.id, Device.status == "active")):
        devs.append({"id": d.id, "name": d.name, "online": services.is_online(request.app, d), "state": d.state, "ui_ok": d.ui_ok,
                     "used_today_sec": d.used_today_sec, "remaining_sec": d.remaining_sec, "last_seen": d.last_seen,
                     "policy_ok": d.policy_applied == pol_ver})
    pend_rows = list(db.scalars(select(ChildRequest).where(
        ChildRequest.child_id == c.id, ChildRequest.status == "pending").order_by(ChildRequest.id.desc()).limit(10)))
    pend = db.scalar(select(func.count()).select_from(ChildRequest).where(
        ChildRequest.child_id == c.id, ChildRequest.status == "pending")) or 0
    return {
        "id": c.id, "name": c.name, "age": c.age, "devices": devs, "pending_requests": pend,
        "pending_items": [{"id": r.id, "kind": r.kind, "subject": r.subject, "minutes": r.minutes,
                           "message": r.message or "", "created_at": r.created_at} for r in pend_rows],
    }


@router.get("/status")
def status(request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    kids = db.scalars(select(Child).where(Child.parent_id == user.id).order_by(Child.id))
    return {"children": [_child_status(request, db, c) for c in kids], "server_time": now()}


@router.post("/children", dependencies=[Depends(csrf_check)])
def add_child(body: ChildIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    c = Child(parent_id=user.id, name=body.name.strip(), age=body.age)
    db.add(c)
    db.flush()
    services.get_policy_row(db, c)
    services.audit(db, user.email, client_ip(request), c.id, "child_created", "child", "", c.name)
    db.commit()
    _emit(request, user.id, c.id, "child_created")
    return {"id": c.id}


@router.post("/children/{cid}/enroll-code", dependencies=[Depends(csrf_check)])
def enroll_code(cid: int, request: Request, consent: bool = False, user: User = parent_only, db: Session = Depends(get_db)):
    """Ghi nhận sự đồng ý của phụ huynh (Nghị định 13/2023) tại thời điểm tạo mã."""
    child = owned_child(db, user, cid)
    if not consent:
        raise HTTPException(422, "Cần xác nhận đồng ý trước khi tạo mã ghép đôi.")
    code = new_enroll_code()
    t = now()
    db.add(EnrollCode(code_hash=sha256hex(code), user_id=user.id, child_id=child.id,
                      expires_at=t + request.app.state.settings.enroll_ttl_min * 60, consent_at=t))
    services.audit(db, user.email, client_ip(request), child.id, "consent_and_enroll_code", "consent", "", "đã đồng ý")
    db.commit()
    return {"code": code, "install_code": make_install_code(code, request.app.state.settings.cert_fingerprint),
            "expires_at": t + request.app.state.settings.enroll_ttl_min * 60}


def _cmd_minutes(body: CommandIn) -> int:
    if body.action == "LOCK_NOW":
        return body.minutes if "minutes" in body.model_fields_set else 60
    if body.action == "UNLOCK":
        return body.minutes if "minutes" in body.model_fields_set else 15
    return body.minutes if body.action == "ADD_TIME" else 0


@router.post("/children/{cid}/command", dependencies=[Depends(csrf_check)])
def command(cid: int, body: CommandIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    if body.action not in ("LOCK_NOW", "UNLOCK", "ADD_TIME"):
        raise HTTPException(422, "Lệnh không hợp lệ.")
    child = owned_child(db, user, cid)
    devs = services.active_devices(db, child.id)
    if body.device_id:
        devs = [d for d in devs if d.id == body.device_id]
    if not devs:
        raise HTTPException(404, "Chưa có thiết bị nào được ghép đôi.")
    sent = 0
    for d in devs:
        cmd = services.create_command(request.app, db, d, body.action, _cmd_minutes(body), user.email)
        sent += bool(getattr(cmd, "delivered", False))
    services.audit(db, user.email, client_ip(request), child.id, f"command_{body.action}", "", "", str(body.minutes))
    db.commit()
    _emit(request, user.id, child.id, "command_sent", action=body.action)
    return {"devices": len(devs), "delivered_now": sent}


@router.put("/children/{cid}/policy", dependencies=[Depends(csrf_check)])
def put_policy(cid: int, data: dict, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    row = services.get_policy_row(db, child)
    try:
        new = services.validate_policy_update(json.loads(row.doc), data)
    except ValueError as e:
        raise HTTPException(422, str(e))
    row = services.save_policy(request.app, db, child, new, user.email, client_ip(request))
    db.commit()
    _emit(request, user.id, child.id, "policy_updated", version=row.version)
    return {"version": row.version}


@router.get("/children/{cid}/policy")
def get_policy(cid: int, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    row = services.get_policy_row(db, child)
    db.commit()
    return {"version": row.version, "policy": json.loads(row.doc)}


@router.get("/children/{cid}/report")
def report(cid: int, days: int = 7, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    return services.child_report(db, child.id, max(1, min(days, 90)))


@router.post("/requests/{rid}/decide", dependencies=[Depends(csrf_check)])
def decide(rid: int, body: DecideIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    r = db.get(ChildRequest, rid)
    if not r:
        raise HTTPException(404, "Không tìm thấy.")
    child = owned_child(db, user, r.child_id)
    if r.status != "pending":
        raise HTTPException(409, "Yêu cầu này đã được xử lý.")
    ip = client_ip(request)
    r.status = "approved" if body.approve else "denied"
    r.response, r.decided_at, r.decided_by = body.response or None, now(), user.email
    if body.approve and r.kind == "add-time":
        mins = body.minutes or r.minutes or 15
        for d in services.active_devices(db, child.id):
            services.create_command(request.app, db, d, "ADD_TIME", mins, user.email)
    if body.approve and r.kind == "false-block" and r.subject:
        row = services.get_policy_row(db, child)
        cur = json.loads(row.doc)
        new = json.loads(row.doc)
        if r.subject not in new["domains"]["allowed"]:
            new["domains"]["allowed"].append(r.subject)
        new = services.validate_policy_update(cur, {"domains": new["domains"]})
        services.save_policy(request.app, db, child, new, user.email, ip)
    services.audit(db, user.email, ip, child.id, "request_decided", r.kind, "pending", r.status)
    db.commit()
    _emit(request, user.id, child.id, "request_decided", request_id=r.id, status=r.status)
    return {"status": r.status}


@router.get("/children/{cid}/requests")
def list_requests(cid: int, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    rows = db.scalars(select(ChildRequest).where(ChildRequest.child_id == child.id).order_by(ChildRequest.id.desc()).limit(50))
    return [{"id": r.id, "kind": r.kind, "subject": r.subject, "minutes": r.minutes, "message": r.message,
             "status": r.status, "created_at": r.created_at} for r in rows]


# ---- Nhiệm vụ thưởng giờ (F1 - CÓ THÌ TỐT)
@router.post("/children/{cid}/tasks", dependencies=[Depends(csrf_check)])
def create_task(cid: int, body: TaskIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    t = ChildTask(child_id=child.id, title=body.title.strip(), reward_minutes=body.reward_minutes, created_by=user.email)
    db.add(t)
    db.flush()
    services.audit(db, user.email, client_ip(request), child.id, "task_created", "task", "", f"{t.title} (+{t.reward_minutes}p)")
    db.commit()
    _emit(request, user.id, child.id, "task_updated", task_id=t.id)
    return {"id": t.id, "title": t.title, "reward_minutes": t.reward_minutes, "status": t.status}


@router.get("/children/{cid}/tasks")
def list_tasks(cid: int, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    rows = db.scalars(select(ChildTask).where(ChildTask.child_id == child.id).order_by(ChildTask.id.desc()).limit(50))
    return [{"id": t.id, "title": t.title, "reward_minutes": t.reward_minutes, "status": t.status,
             "child_note": t.child_note, "created_at": t.created_at} for t in rows]


@router.post("/tasks/{tid}/decide", dependencies=[Depends(csrf_check)])
def decide_task(tid: int, body: TaskDecideIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    t = db.get(ChildTask, tid)
    if not t:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ.")
    child = owned_child(db, user, t.child_id)
    if t.status in ("approved", "rejected"):
        raise HTTPException(409, "Nhiệm vụ này đã được chốt kết quả.")
    t.status = "approved" if body.approve else "rejected"
    t.decided_at = now()
    if body.approve:
        for d in services.active_devices(db, child.id):
            services.create_command(request.app, db, d, "ADD_TIME", t.reward_minutes, user.email)
    services.audit(db, user.email, client_ip(request), child.id, "task_decided", t.title, "submitted", f"{t.status} (+{t.reward_minutes}p)")
    db.commit()
    _emit(request, user.id, child.id, "task_updated", task_id=t.id, status=t.status)
    return {"status": t.status, "reward_minutes": t.reward_minutes if body.approve else 0}


@router.delete("/children/{cid}/data", dependencies=[Depends(csrf_check)])
def delete_data(cid: int, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    services.wipe_child_data(request.app, db, child, user.email, client_ip(request))
    _emit(request, user.id, child.id, "data_wiped")
    return {"ok": True}


@router.delete("/children/{cid}", dependencies=[Depends(csrf_check)])
def delete_child(cid: int, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    """Xóa hẳn hồ sơ của con (khác với 'xóa dữ liệu' chỉ dọn hoạt động nhưng giữ hồ sơ)."""
    child = owned_child(db, user, cid)
    services.delete_child(request.app, db, child, user.email, client_ip(request))
    _emit(request, user.id, cid, "child_deleted")
    return {"ok": True}


@router.post("/devices/{did}/revoke", dependencies=[Depends(csrf_check)])
def revoke(did: str, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    dev = owned_device(db, user, did)
    dev.status, dev.refresh_hash = "revoked", ""
    services.audit(db, user.email, client_ip(request), dev.child_id, "device_revoked", "device", dev.id, "revoked")
    db.commit()
    request.app.state.manager.kick(dev.id)
    _emit(request, user.id, dev.child_id, "device_revoked", device_id=dev.id)
    return {"ok": True}


@router.post("/children/{cid}/viewer", dependencies=[Depends(csrf_check)])
def create_viewer(cid: int, body: ViewerIn, request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    """Tạo tài khoản child_view để trẻ xem cùng bộ báo cáo và nhật ký luật (NT5)."""
    child = owned_child(db, user, cid)
    prob = password_problem(body.password)
    if prob:
        raise HTTPException(422, prob)
    email = body.username.strip().lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "Tên đăng nhập đã tồn tại.")
    db.add(User(email=email, display_name=child.name, pw_hash=hash_password(body.password), role="child_view",
                child_id=child.id, owner_id=user.id))
    services.audit(db, user.email, client_ip(request), child.id, "viewer_created", "viewer", "", email)
    db.commit()
    return {"ok": True}


@router.post("/server/stop", dependencies=[Depends(csrf_check)])
def stop_server(request: Request, user: User = parent_only, db: Session = Depends(get_db)):
    """Dừng dịch vụ máy chủ bảng điều khiển trên máy bố mẹ (chỉ cho phép khi đang truy cập từ chính máy chủ đó)."""
    host = (request.client.host if request.client else "").strip().lower()
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(403, "Chỉ có thể tắt dịch vụ máy chủ trực tiếp trên máy tính của bố mẹ (localhost).")
    services.audit(db, user.email, client_ip(request), None, "server_stop_requested", "server", "running", "stopping")
    db.commit()
    _emit(request, user.id, None, "server_stopping")

    import os, signal, subprocess, sys, threading
    def _do_stop():
        import time
        time.sleep(0.4)
        if sys.platform == "win32":
            try:
                subprocess.run(["sc.exe", "stop", "OpenGuardKidsServer"], capture_output=True, creationflags=0x08000000, timeout=10)
            except Exception:
                pass
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:
            os._exit(0)

    threading.Thread(target=_do_stop, daemon=True).start()
    return {"ok": True, "message": "Máy chủ bảng điều khiển đang dừng lại. Bấm vào lối tắt ngoài Desktop để bật lại khi cần."}
````

## File: tests/test_agent_core.py
````python
import math
import os
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime

import pytest
from dnslib import A, DNSRecord, QTYPE, RR

from agent.classifier import DomainFilter
from agent.clock import TrustedClock
from agent.dns_proxy import DnsProxy, safesearch_target
from agent.policy_engine import Enforcer, Policy, UsageAccountant, local_dt
from agent.process_guard import ProcessGuard, sha256_file
from agent.store import AgentStore
from tests.helpers import FakeClock, lines, make_doc


# ------------------------------------------------------------------ lịch & hạn mức
def test_schedule_seconds_until_disallowed():
    p = Policy(make_doc())
    wed_10 = datetime(2026, 11, 18, 10, 15, 0)  # thứ 4, lịch mở 06:00–21:00
    assert p.seconds_until_disallowed(wed_10) == (21 * 3600) - (10 * 3600 + 15 * 60)
    assert p.seconds_until_disallowed(datetime(2026, 11, 18, 22, 0, 0)) == 0
    assert p.seconds_until_disallowed(datetime(2026, 11, 18, 5, 59, 59)) == 0


def test_quota_weekday_vs_weekend():
    p = Policy(make_doc(quota={"weekday_min": 90, "weekend_min": 120}))
    assert p.limit_sec(0) == 5400 and p.limit_sec(5) == 7200 and p.limit_sec(6) == 7200


def test_enforcer_quota_grace_lock_and_warnings():
    clk = FakeClock()
    p = Policy(make_doc(quota={"weekday_min": 3, "weekend_min": 3}))  # D1: hạn mức 3 phút
    enf = Enforcer(clk.mono)
    dt = datetime(2026, 11, 18, 10, 0, 0)
    seen = {"warn": [], "grace": None, "locked": None}
    used = 0.0
    for _ in range(400):
        d = enf.evaluate(p, dt, used, 0, False)
        seen["warn"] += d.warnings
        if d.state == "grace" and seen["grace"] is None:
            seen["grace"] = used
        if d.state == "locked" and seen["locked"] is None:
            seen["locked"] = used
            break
        clk.advance(1)
        used += 1
    assert seen["warn"] == [60]                      # còn 1 phút (10/5 phút đã qua ngay từ đầu)
    assert seen["grace"] == 180                      # hết hạn mức -> ân hạn
    assert seen["locked"] == 240                     # sau 60 giây ân hạn -> khóa


def test_enforcer_warning_thresholds_10_5_1():
    clk = FakeClock()
    p = Policy(make_doc(quota={"weekday_min": 20, "weekend_min": 20}))
    enf, warns, used = Enforcer(clk.mono), [], 0.0
    while used < 1200:
        warns += enf.evaluate(p, datetime(2026, 11, 18, 10, 0), used, 0, False).warnings
        used += 1
    assert warns == [600, 300, 60]


def test_enforcer_add_time_resets_lock_and_manual_lock():
    clk = FakeClock()
    p = Policy(make_doc(quota={"weekday_min": 1, "weekend_min": 1}))
    enf, dt = Enforcer(clk.mono), datetime(2026, 11, 18, 10, 0)
    enf.evaluate(p, dt, 0, 0, False)
    assert enf.evaluate(p, dt, 60, 0, False).state == "grace"
    clk.advance(61)
    assert enf.evaluate(p, dt, 60, 0, False).state == "locked"
    assert enf.evaluate(p, dt, 60, 900, False).state == "ok"        # +15 phút
    assert enf.evaluate(p, dt, 60, 900, True).reason == "manual"   # khóa tức thì từ phụ huynh


def test_schedule_lock_is_immediate_outside_window():
    clk = FakeClock()
    p = Policy(make_doc())
    d = Enforcer(clk.mono).evaluate(p, datetime(2026, 11, 18, 23, 0), 0, 0, False)
    assert d.state == "locked" and d.reason == "schedule"          # ngoài khung giờ: khóa ngay, không ân hạn


# ------------------------------------------------------------------ đếm giờ & chống chỉnh đồng hồ
def test_usage_counts_only_when_active_and_caps_step(tmp_path):
    clk = FakeClock()
    acc = UsageAccountant(AgentStore(tmp_path / "a.db"), clk.mono)
    for _ in range(60):
        clk.advance(1); acc.tick("d", True, {"game"})
    for _ in range(60):
        clk.advance(1); acc.tick("d", False)                         # khóa màn hình/không thao tác: không tính
    clk.advance(3600); acc.tick("d", True)                           # máy ngủ 1 giờ: chỉ tính tối đa 5 giây
    assert acc.get("d", "total") == pytest.approx(65, abs=0.01) and acc.get("d", "g:game") == pytest.approx(60, abs=0.01)


def test_usage_accuracy_within_30s_per_hour(tmp_path):
    clk = FakeClock()
    acc = UsageAccountant(AgentStore(tmp_path / "a.db"), clk.mono)
    for _ in range(3600):
        clk.advance(1.0); acc.tick("d", True)
    assert abs(acc.get("d", "total") - 3600) <= 30


def test_counters_survive_restart(tmp_path):
    clk, st = FakeClock(), AgentStore(tmp_path / "a.db")
    acc = UsageAccountant(st, clk.mono)
    for _ in range(100):
        clk.advance(1); acc.tick("d", True)
    acc.flush()
    assert UsageAccountant(AgentStore(tmp_path / "a.db"), clk.mono).get("d", "total") == pytest.approx(100)


def test_clock_rollback_does_not_change_trusted_time_and_is_reported(tmp_path):
    c = FakeClock()
    tc = TrustedClock(None, wall=c.wall, mono=c.mono)
    t0 = tc.now(); c.advance(600)
    c.w -= 2 * 3600                                                   # lùi đồng hồ Windows 2 giờ
    assert tc.now() == pytest.approx(t0 + 600)                        # giờ tin cậy vẫn đúng
    delta = tc.check_tamper()
    assert delta is not None and delta == pytest.approx(-2 * 3600 - 0, abs=1)
    assert tc.check_tamper() is None                                  # chỉ báo một lần mỗi đợt


def test_clock_rollback_across_reboot_uses_persisted_trusted_time(tmp_path):
    st, c = AgentStore(tmp_path / "a.db"), FakeClock()
    tc = TrustedClock(st, c.wall, c.mono); c.advance(500); tc.persist(st)
    c2 = FakeClock(wall=c.w - 3 * 3600, mono=5.0)                     # khởi động lại sau khi lùi đồng hồ 3 giờ
    tc2 = TrustedClock(st, c2.wall, c2.mono)
    assert tc2.now() >= tc.now() - 1 and tc2.check_tamper() is not None


def test_clock_server_sync():
    c = FakeClock(); tc = TrustedClock(None, c.wall, c.mono)
    tc.sync_server(c.w + 10); assert tc.now() == pytest.approx(c.w + 10)


# ------------------------------------------------------------------ lọc tên miền
def _filter(doc=None, **kw):
    pol = Policy(doc or make_doc())
    return DomainFilter(lambda: pol, **kw), pol


def test_block_set_of_50_and_no_false_positive_on_20_edu():
    doc = make_doc(domains={"blocked_categories": ["social", "game", "entertainment", "inappropriate"],
                            "blocked": [f"blocked-test-{i:02d}.example.net" for i in range(1, 11)]})
    f, _ = _filter(doc)
    block = lines("social_8.txt") + lines("games_7.txt") + lines("doh_5.txt") + lines("simulated_10.txt") + lines("entertainment_10.txt") + lines("inappropriate_10.txt")
    assert len(block) == 50
    blocked = sum(f.check(d).blocked for d in block)
    assert blocked / 50 >= 0.95 and blocked == 50
    assert not any(f.check(d).blocked for d in lines("edu_20.txt"))      # 0 dương tính giả
    assert len(lines("edu_20.txt")) == 20


def test_subdomains_are_matched_but_lookalikes_are_not():
    f, _ = _filter()
    assert f.check("www.facebook.com").blocked and f.check("a.b.c.tiktok.com").blocked
    assert f.check("FACEBOOK.COM.").blocked                         # chuẩn hoá hoa/thường, dấu chấm cuối
    assert not f.check("notfacebook.com").blocked and not f.check("facebook.com.vn.example.org").category == "social"


def test_exempt_list_is_immutable_even_if_parent_blocks_it():
    doc = make_doc(domains={"blocked": ["moet.gov.vn", "tongdai111.vn"], "blocked_categories": ["education", "social"]})
    f, _ = _filter(doc, is_stale=lambda: True)
    for d in ("moet.gov.vn", "truong-abc.edu.vn", "sub.hcm.gov.vn", "tongdai111.vn", "111.vn", "x.vnedu.vn"):
        assert not f.check(d).blocked and f.check(d).code == "exempt"


def test_system_vs_parent_reason_attribution():
    f, _ = _filter()
    v = f.check("tiktok.com")
    assert v.blocked and "Hệ thống" in v.by and "Mạng xã hội" in v.reason
    doc = make_doc(domains={"blocked": ["example.org"]})
    v2 = DomainFilter(lambda: Policy(doc)).check("x.example.org")
    assert v2.blocked and "Phụ huynh (Mẹ Bin)" in v2.by


def test_parent_allow_overrides_category_and_longest_match_wins():
    doc = make_doc(domains={"allowed": ["discord.com"], "blocked": ["bad.discord.com"], "blocked_categories": ["social"]})
    f, _ = _filter(doc)
    assert not f.check("discord.com").blocked and f.check("bad.discord.com").blocked


def test_group_budget_exhaustion_blocks_group_only():
    f, _ = _filter(group_exhausted=lambda g: g == "game")
    assert f.check("roblox.com").code == "group_budget" and not f.check("khanacademy.org").blocked


def test_smart_failsafe_stale_policy():
    stale = True
    f, _ = _filter(is_stale=lambda: stale)
    assert f.check("youtube.com").code == "stale"            # giải trí: fail-closed
    assert f.check("roblox.com").blocked                     # game: fail-closed
    assert not f.check("khanacademy.org").blocked            # giáo dục: fail-open
    assert not f.check("vnexpress.net").blocked              # chưa phân loại: theo chính sách đã lưu


def test_doh_endpoints_blocked():
    f, _ = _filter()
    assert all(f.check(d).code == "doh" for d in lines("doh_5.txt"))


def test_classification_table_has_200_entries_in_6_groups():
    from tests.helpers import CDB
    assert len(CDB.map) >= 200 and set(CDB.map.values()) == {"education", "entertainment", "social", "game", "inappropriate", "uncategorized"}


# ------------------------------------------------------------------ DNS proxy thật qua UDP
class FakeUpstream:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.sock.bind(("127.0.0.1", 0)); self.sock.settimeout(0.3)
        self.port, self.queries, self._stop = self.sock.getsockname()[1], [], False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            req = DNSRecord.parse(data); self.queries.append(str(req.q.qname).rstrip("."))
            r = req.reply(); r.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            self.sock.sendto(r.pack(), addr)

    def close(self):
        self._stop = True; self.sock.close()


@pytest.fixture
def dns():
    up = FakeUpstream(); pol = Policy(make_doc()); blocks, queries = [], []
    px = DnsProxy(DomainFilter(lambda: pol), [f"127.0.0.1:{up.port}"], port=0, get_policy=lambda: pol,
                  on_block=lambda v, q: blocks.append(q), on_query=queries.append, fallback_upstreams=())
    px.start()
    yield px, up, blocks, queries
    px.stop(); up.close()


def ask(px, name, qtype="A"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    s.sendto(DNSRecord.question(name, qtype).pack(), ("127.0.0.1", px.port))
    r = DNSRecord.parse(s.recv(4096)); s.close(); return r


def test_dns_blocked_returns_0_0_0_0_and_never_reaches_upstream(dns):
    px, up, blocks, _ = dns
    r = ask(px, "www.facebook.com")
    assert [str(x.rdata) for x in r.rr] == ["0.0.0.0"] and up.queries == [] and blocks == ["www.facebook.com"]
    assert [str(x.rdata) for x in ask(px, "tiktok.com", "AAAA").rr] == ["::"]


def test_dns_allowed_is_forwarded_untouched(dns):
    px, up, _, queries = dns
    r = ask(px, "khanacademy.org")
    assert [str(x.rdata) for x in r.rr] == ["93.184.216.34"] and up.queries == ["khanacademy.org"] and queries == ["khanacademy.org"]


def test_dns_safesearch_cname_rewrite(dns):
    px, up, _, _ = dns
    r = ask(px, "www.google.com")
    types = [QTYPE[x.rtype] for x in r.rr]
    assert types[0] == "CNAME" and str(r.rr[0].rdata).rstrip(".") == "forcesafesearch.google.com" and "A" in types
    assert up.queries == ["forcesafesearch.google.com"]
    assert str(ask(px, "www.bing.com").rr[0].rdata).rstrip(".") == "strict.bing.com"
    assert safesearch_target("google.com.vn") == "forcesafesearch.google.com" and safesearch_target("example.com") is None


def test_dns_exempt_domain_never_blocked_and_servfail_when_upstream_down():
    pol = Policy(make_doc(domains={"blocked": ["x.edu.vn"]}))
    px = DnsProxy(DomainFilter(lambda: pol), ["127.0.0.1:1"], port=0, get_policy=lambda: pol, timeout=0.3, fallback_upstreams=())
    px.start()
    try:
        assert ask(px, "x.edu.vn").header.rcode == 2   # không bị chặn (miễn chặn) -> chuyển tiếp; upstream chết -> SERVFAIL
    finally:
        px.stop()


# ------------------------------------------------------------------ giám sát tiến trình (D2) - tiến trình thật
def test_renamed_binary_is_detected_by_sha256_and_terminated(tmp_path):
    from agent.process_guard import ProcInfo
    exe = tmp_path / "winword.exe"                                   # tệp bị đổi tên giả làm Word
    exe.write_bytes(b"MZ-fake-game-binary-payload-for-sha256-test")
    digest = sha256_file(str(exe))
    doc = make_doc(apps={"blocked": [{"name": "game.exe", "sha256": digest, "group": "game"}]})
    pol = Policy(doc)
    killed = []
    g = ProcessGuard(
        lambda: pol,
        source=lambda: iter([ProcInfo(9999, "winword.exe", str(exe), 1.0)]),
        killer=lambda pid: killed.append(pid) or True,
    )
    vs = g.scan()
    assert len(vs) == 1 and vs[0].reason == "blocklist" and vs[0].sha256 == digest and vs[0].killed
    assert killed == [9999]


def test_guard_name_match_allowlist_group_budget_and_protected():
    from agent.process_guard import ProcInfo
    procs = [ProcInfo(100, "robloxplayerbeta.exe", None, 1), ProcInfo(101, "notepad.exe", None, 2),
             ProcInfo(102, "explorer.exe", None, 3), ProcInfo(103, "evil.exe", None, 4)]
    killed = []
    pol = Policy(make_doc(apps={"blocked": [{"name": "evil.exe"}]}))
    g = ProcessGuard(lambda: pol, group_exhausted=lambda x: x == "game", source=lambda: iter(procs), killer=lambda pid: killed.append(pid) or True)
    vs = {v.name: v.reason for v in g.scan()}
    assert vs == {"robloxplayerbeta.exe": "group_budget", "evil.exe": "blocklist"} and sorted(killed) == [100, 103]
    assert g.scan() == []                                            # không báo lại cùng một tiến trình
    allow = Policy(make_doc(apps={"mode": "allowlist", "allowed": [{"name": "notepad.exe"}]}))
    g2 = ProcessGuard(lambda: allow, source=lambda: iter(procs), killer=lambda pid: True)
    assert {v.name for v in g2.scan()} == {"robloxplayerbeta.exe", "evil.exe"}   # explorer được bảo vệ, notepad được phép


def test_guard_does_nothing_when_suspended_or_no_policy():
    from agent.process_guard import ProcInfo
    src = lambda: iter([ProcInfo(100, "evil.exe", None, 1)])
    assert ProcessGuard(lambda: None, source=src).scan() == []
    pol = Policy(make_doc(apps={"blocked": [{"name": "evil.exe"}]}))
    assert ProcessGuard(lambda: pol, is_suspended=lambda: True, source=src).scan() == []


# ------------------------------------------------------------------ kho cục bộ / hàng đợi
def test_offline_queue_idempotency_keys_and_wipe(tmp_path):
    st = AgentStore(tmp_path / "a.db")
    k1 = st.add_event("app_stop", "a.exe", 10, 1, 1000); k2 = st.add_event("app_stop", "b.exe", 20, 1, 1001)
    assert k1 != k2 and len(k1) == 36 and [e["subject"] for e in st.pending_events()] == ["a.exe", "b.exe"]
    st.delete_events([k1]); assert st.queue_size() == 1
    st.set_counters("2026-11-17", {"total": 500, "app:x.exe": 30, "g:game": 10, "bonus": 900})
    st.set_counters("2026-11-10", {"total": 100})
    st.wipe_activity("2026-11-17")
    assert st.queue_size() == 0 and st.counters("2026-11-10") == {} and st.counters("2026-11-17") == {"total": 500, "g:game": 10, "bonus": 900}
````

## File: tests/test_engine_extra.py
````python
import json
import urllib.request

import pytest

from agent.clock import TrustedClock
from agent.config import AgentConfig
from agent.engine import Engine
from agent.process_guard import ProcInfo
from agent.store import AgentStore
from agent.sync_client import Offline, ServerClient
from common.signing import sign
from tests.helpers import FakeClock, FakePlatform, make_doc

KEY = b"K" * 32
OPEN = [[1] * 48 for _ in range(7)]


def local_engine(tmp_path, fc=None, procs=(), require_tray=False, server=None, killed=None, **updates):
    fc = fc or FakeClock()
    cfg = AgentConfig(home=tmp_path / "ag", device_id="dev-1", child_name="Bin", enable_dns=False, ipc_port=0,
                      manage_system_dns=False, require_tray=require_tray, tick_interval=1.0)
    store = AgentStore(cfg.db_path)
    plat = FakePlatform()
    eng = Engine(cfg, store=store, platform=plat, clock=TrustedClock(store, fc.wall, fc.mono), mono=fc.mono, policy_key=KEY, server=server,
                 process_source=lambda: iter(list(procs)), killer=(lambda pid: killed.append(pid) or True) if killed is not None else None)
    updates.setdefault("schedule", OPEN)
    doc = make_doc(device_id="dev-1", **updates)
    assert eng.apply_envelope({"policy": doc, "sig": sign(doc, KEY)})
    return eng, plat, fc


def ticks(eng, fc, n):
    for _ in range(n):
        fc.advance(1)
        eng.tick()


def test_idle_and_locked_screen_pause_usage(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    ticks(eng, fc, 100)
    plat.idle = 301.0                                  # không thao tác quá 5 phút
    ticks(eng, fc, 100)
    plat.idle = 0.0
    eng.telemetry = {"ts": fc.mono(), "idle": 0.0, "locked": True, "fg": None}
    eng.cfg.require_tray = True
    ticks(eng, fc, 0)
    plat.session = False                               # không có người dùng đăng nhập
    ticks(eng, fc, 100)
    assert eng.acc.get(eng._parts()[1], "total") == pytest.approx(100, abs=1)


def test_two_independent_group_budgets_education_unlimited_game_45min(tmp_path):
    procs = [ProcInfo(500, "robloxplayerbeta.exe", None, 1)]
    killed = []
    eng, plat, fc = local_engine(tmp_path, procs=[], killed=killed)
    plat.fg = "scratch 3.exe"
    ticks(eng, fc, 600)                                 # 10 phút học: nhóm giáo dục không giới hạn
    plat.fg = "robloxplayerbeta.exe"
    ticks(eng, fc, 2699)
    day = eng._parts()[1]
    assert eng.acc.get(day, "g:education") == pytest.approx(600, abs=1) and eng.acc.get(day, "g:game") == pytest.approx(2699, abs=1)
    assert not eng.group_exhausted("game") and eng.domain_filter.check("roblox.com").blocked is False
    ticks(eng, fc, 2)                                   # chạm 45 phút
    assert eng.group_exhausted("game") and not eng.group_exhausted("education")
    v = eng.domain_filter.check("roblox.com")
    assert v.blocked and v.code == "group_budget" and not eng.domain_filter.check("khanacademy.org").blocked
    eng.guard._source = lambda: iter(procs)
    eng.tick()
    assert killed == [500] and any(n["kind"] == "blocked" and "ngân sách" in n["body"] for n in eng.notes)


def test_learn_to_play_exchange_without_parent_approval(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    plat.fg = "scratch 3.exe"
    ticks(eng, fc, 1200)                                # 20 phút học × 0,25 = 5 phút thưởng
    assert eng.state_view()["ltp"] == {"enabled": True, "available_min": 5}
    before = eng.decision.limit_sec
    assert eng.exchange(6)[0] == 409
    assert eng.exchange(5) == (200, {"ok": True, "minutes": 5, "unlocked": True, "groups": ["game"]})
    assert eng.decision.limit_sec == before + 300 and eng.exchange(1)[0] == 409
    assert any(e["type"] == "override_granted" and e["subject"] == "learn_to_play" for e in eng.store.pending_events(100))


def test_learn_to_play_respects_daily_cap_and_parent_switch(tmp_path):
    eng, plat, fc = local_engine(tmp_path, learn_to_play={"enabled": True, "earn_ratio": 1.0, "daily_cap_min": 10})
    plat.fg = "scratch 3.exe"
    ticks(eng, fc, 3600)
    assert eng.state_view()["ltp"]["available_min"] == 10
    off, _, fc2 = local_engine(tmp_path / "off", learn_to_play={"enabled": False, "earn_ratio": 1, "daily_cap_min": 10})
    assert off.exchange(5)[0] == 403


def test_tray_missing_relaunch_then_agent_stops_enforcing_and_reports(tmp_path):
    eng, plat, fc = local_engine(tmp_path, require_tray=True, quota={"weekday_min": 1, "weekend_min": 1})
    ticks(eng, fc, 30)
    assert plat.launched >= 1 and not eng.suspended                       # thử bật lại khay
    assert eng.acc.get(eng._parts()[1], "total") >= 29                     # chưa có khay: vẫn tính giờ (không thành cách né giờ)
    ticks(eng, fc, 70)                                                     # quá hạn ân hạn UI (90s)
    assert eng.suspended and eng.snapshot()["state"] == "suspended" and eng.snapshot()["ui_ok"] is False
    assert eng.domain_filter.check("tiktok.com").blocked is False          # tự dừng chặn
    locks = plat.locks
    ticks(eng, fc, 10)
    assert plat.locks == locks
    eng.ipc_dispatch("POST", "/v1/telemetry", {}, {"idle": 0, "locked": False, "fg": "chrome.exe"})   # khay quay lại
    ticks(eng, fc, 1)
    assert not eng.suspended and eng.domain_filter.check("tiktok.com").blocked


def test_smart_failsafe_after_stale_days(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    eng.store.kv_set("last_sync", f"{eng.clock.now():.0f}")
    assert not eng.is_stale() and not eng.domain_filter.check("youtube.com").blocked
    fc.advance(8 * 86400)                                                  # mất kết nối 8 ngày (> 7)
    assert eng.is_stale()
    assert eng.domain_filter.check("youtube.com").code == "stale" and eng.domain_filter.check("roblox.com").blocked
    assert not eng.domain_filter.check("khanacademy.org").blocked and not eng.domain_filter.check("truong.edu.vn").blocked


def test_manual_lock_survives_restart_and_commands_are_deduplicated(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    assert eng.handle_command({"id": 7, "action": "ADD_TIME", "minutes": 15})
    assert eng.handle_command({"id": 7, "action": "ADD_TIME", "minutes": 15})   # đến lần 2 (WS + heartbeat) không cộng thêm
    assert eng.acc.get(eng._parts()[1], "bonus") == 900
    eng.handle_command({"id": 8, "action": "LOCK_NOW"})
    assert eng.decision.state == "locked" and plat.locks == 1
    eng2 = Engine(eng.cfg, store=eng.store, platform=FakePlatform(), clock=eng.clock, mono=fc.mono, policy_key=KEY,
                  process_source=lambda: iter(()))
    eng2.load_cached_policy()
    ticks(eng2, fc, 1)
    assert eng2.decision.state == "locked" and eng2.decision.reason == "manual"
    eng2.handle_command({"id": 9, "action": "UNLOCK"})
    assert eng2.decision.state == "ok"


def test_wipe_local_keeps_todays_quota_counter(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    plat.fg = "chrome.exe"
    ticks(eng, fc, 120)
    eng.event("app_stop", "chrome.exe", 100)
    eng.handle_command({"id": 1, "action": "WIPE_LOCAL"})
    day = eng._parts()[1]
    assert eng.store.queue_size() == 0 and eng.acc.get(day, "total") == pytest.approx(120, abs=1) and eng.acc.get(day, "app:chrome.exe") == 0


def test_eye_break_reminder_after_60_minutes_and_sleepy_garden(tmp_path):
    eng, plat, fc = local_engine(tmp_path, quota={"weekday_min": 600, "weekend_min": 600})
    plat.fg = "chrome.exe"
    ticks(eng, fc, 3601)
    assert any(n["kind"] == "eye_break" for n in eng.notes)
    assert eng.state_view()["garden"]["mood"] == "sleepy" and eng.state_view()["garden"]["eye_break_due"]


def test_domain_and_app_usage_aggregated_without_urls(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    plat.fg = "chrome.exe"
    for i in range(5):
        fc.advance(20)
        eng.tick()
        eng._on_dns_query("www.khanacademy.org")
    ticks(eng, fc, 70)
    eng.flush_all()
    ev = eng.store.pending_events(200)
    dom = [e for e in ev if e["type"] == "domain_query"]
    assert dom and {e["subject"] for e in dom} == {"khanacademy.org"} and sum(e["duration_sec"] for e in dom) >= 80   # 4 khoảng × 20s
    assert any(e["type"] == "app_stop" and e["subject"] == "chrome.exe" for e in ev)
    assert all("/" not in e["subject"] and "http" not in e["subject"] for e in ev)
    plat.idle = 999                                          # truy vấn nền khi trẻ không thao tác không bị tính
    ticks(eng, fc, 100)
    n = eng._dom_agg.get("windowsupdate.com", [0, 0])[1]
    eng._on_dns_query("windowsupdate.com")
    assert eng._dom_agg.get("windowsupdate.com", [0, 0])[1] == n


# ------------------------------------------------------------------ yêu cầu của trẻ
class CaptureServer:
    def __init__(self, fail=None): self.sent, self.fail = [], fail
    def post_request(self, kind, body):
        if self.fail: raise self.fail
        self.sent.append((kind, body)); return {"ok": True}


def test_false_block_request_strips_url_to_domain_only(tmp_path):
    srv = CaptureServer()
    eng, *_ = local_engine(tmp_path, server=srv)
    assert eng.send_request("false-block", "https://HocVui.example.org/bai-hoc?id=3#x", 0, "Trang học")[0] == 200
    assert srv.sent[0] == ("false-block", {"subject": "hocvui.example.org", "minutes": 0, "message": "Trang học"})
    assert eng.send_request("false-block", "", 0, "")[0] == 422
    assert any(e["type"] == "unlock_request" for e in eng.store.pending_events(10))


def test_request_queued_offline_and_flushed_later(tmp_path):
    eng, *_ = local_engine(tmp_path, server=CaptureServer(fail=Offline("x")))
    code, res = eng.send_request("add-time", "", 20, "Em cần thêm giờ")
    assert code == 202 and res["queued"] and len(json.loads(eng.store.kv_get("outbox"))) == 1
    ok = CaptureServer()
    eng.server = ok
    eng._flush_outbox()
    assert ok.sent[0][0] == "add-time" and json.loads(eng.store.kv_get("outbox")) == []


# ------------------------------------------------------------------ IPC có token
def test_ipc_requires_secret_token_and_serves_state(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    from agent.ipc import IpcServer, load_or_create_token
    tok = load_or_create_token(eng.cfg.ipc_token_path, plat)
    srv = IpcServer(eng.ipc_dispatch, tok, port=0)
    srv.start()
    try:
        url = f"http://127.0.0.1:{srv.port}/v1/state"
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(urllib.request.Request(url), timeout=3)
        assert ei.value.code == 401
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(urllib.request.Request(url, headers={"X-OGK-Token": "sai"}), timeout=3)
        with urllib.request.urlopen(urllib.request.Request(url, headers={"X-OGK-Token": tok}), timeout=3) as r:
            st = json.loads(r.read())
        assert st["child"] == "Bin" and st["policy_version"] == 1 and st["state"] == "ok"
    finally:
        srv.stop()


# ------------------------------------------------------------------ máy dùng chung: chỉ tài khoản của con bị quản lý
def test_shared_pc_only_childs_windows_account_is_limited(tmp_path):
    procs = [ProcInfo(900, "evil.exe", None, 1)]
    killed = []
    eng, plat, fc = local_engine(tmp_path, procs=procs, killed=killed, quota={"weekday_min": 1, "weekend_min": 1},
                                 apps={"blocked": [{"name": "evil.exe"}]})
    eng.cfg.monitored_users = ["Bin"]
    plat.user = "Mẹ"                                           # bố mẹ đang dùng máy
    ticks(eng, fc, 300)
    day = eng._parts()[1]
    assert eng.acc.get(day, "total") == 0 and plat.locks == 0 and killed == []   # không tính giờ, không khóa, không đóng ứng dụng
    assert eng.domain_filter.check("tiktok.com").blocked is False                 # DNS cũng không chặn tài khoản bố mẹ
    assert eng.state_view()["applies"] is False
    plat.user = "PC-NHA\\bin"                                   # con đăng nhập (so khớp không phân biệt hoa/thường, bỏ tên miền)
    ticks(eng, fc, 61)
    assert eng.state_view()["applies"] is True and eng.acc.get(day, "total") >= 60
    assert killed and eng.domain_filter.check("tiktok.com").blocked
    ticks(eng, fc, 70)
    assert eng.decision.state == "locked" and plat.locks >= 1
    plat.user = "Mẹ"                                            # bố mẹ quay lại: hết khóa ngay, không bị ảnh hưởng
    locks = plat.locks
    ticks(eng, fc, 20)
    assert eng.decision.state == "ok" and plat.locks == locks


def test_manual_lock_expires_by_itself_so_the_pc_never_stays_stuck(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    eng.handle_command({"id": 1, "action": "LOCK_NOW", "minutes": 30})
    until = float(eng.store.kv_get("manual_lock_until"))
    assert eng.decision.state == "locked" and 29 * 60 <= until - eng.clock.now() <= 30 * 60 + 1
    assert eng.state_view()["lock_text"] and eng.state_view()["manual_until"] == int(until)
    eng.store.kv_set("manual_lock_until", f"{eng.clock.now() - 1:.0f}")         # hết thời hạn khóa
    eng.enforce_now()
    assert eng.decision.state == "ok"
    eng.store.kv_set("manual_lock", "1")                                         # trạng thái kẹt của bản cũ không còn tác dụng
    eng.enforce_now()
    assert eng.decision.state == "ok"
    eng.handle_command({"id": 2, "action": "LOCK_NOW"})
    assert abs(float(eng.store.kv_get("manual_lock_until")) - eng.clock.now() - 3600) <= 1   # mặc định 60 phút


def test_time_behind_the_lock_screen_does_not_consume_quota(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    plat.fg = "chrome.exe"
    eng.handle_command({"id": 1, "action": "LOCK_NOW", "minutes": 1})
    assert 59 <= float(eng.store.kv_get("manual_lock_until")) - eng.clock.now() <= 61   # khóa ngắn giữ đúng thời lượng bố mẹ chọn
    before = eng.acc.get(eng._parts()[1], "total")
    ticks(eng, fc, 30)
    assert eng.decision.state == "locked" and eng.acc.get(eng._parts()[1], "total") == before


def test_stale_lock_arriving_after_unlock_is_ignored(tmp_path):
    """Lỗi gốc: Khóa(id 5) rồi Mở khóa(id 6) bấm nhanh; lệnh Khóa đến muộn (qua heartbeat) không được khóa lại máy."""
    eng, plat, fc = local_engine(tmp_path)
    assert eng.handle_command({"id": 6, "action": "UNLOCK"})
    assert eng.handle_command({"id": 5, "action": "LOCK_NOW", "minutes": 60})      # lệnh cũ đến muộn
    assert eng.decision.state == "ok" and float(eng.store.kv_get("manual_lock_until", "0")) == 0
    assert eng.handle_command({"id": 7, "action": "LOCK_NOW", "minutes": 60})      # lệnh mới hơn vẫn có tác dụng
    assert eng.decision.state == "locked"
    assert eng.handle_command({"id": 6, "action": "UNLOCK"})                       # trùng id: bỏ qua
    assert eng.decision.state == "locked"


def test_unlock_overrides_quota_lock_and_unknown_command_is_not_acked(tmp_path):
    eng, plat, fc = local_engine(tmp_path)
    eng.acc.add(eng._parts()[1], "total", 10 * 3600)                               # đã quá hạn mức
    eng.enforce_now()
    assert eng.decision.state == "locked" and eng.decision.reason in ("quota", "schedule")
    assert eng.handle_command({"id": 3, "action": "UNLOCK", "minutes": 10})
    assert eng.decision.state == "ok"                                               # "Mở khóa" có tác dụng thật
    assert eng.handle_command({"id": 4, "action": "LOCK_NOW", "minutes": 5})
    assert eng.decision.state == "locked" and eng.decision.reason == "manual"
    assert eng.handle_command({"id": 99, "action": "KHONG_CO"}) is False           # lệnh lạ: không ack
````

## File: README.md
````markdown
# Open Guardian Kids (OGK)

Hệ thống **đồng hành và quản lý thời gian dùng máy tính của trẻ em**: minh bạch tuyệt đối, không theo dõi lén. Chỉ ghi *thời lượng, tên ứng dụng, tên miền*; không chụp màn hình, không keylogger, không đọc tin nhắn. Xem [PRIVACY.md](PRIVACY.md).

| Phân hệ | Thư mục | Công nghệ |
|---|---|---|
| Máy con: Service nền (LocalSystem) + Tray UI (User) | `agent/` | Python, psutil, dnslib, pywin32, tkinter + pystray |
| Máy chủ trung tâm + WebSocket lệnh khẩn | `server/` | FastAPI, SQLAlchemy, SQLite WAL (hoặc PostgreSQL) |
| Bảng điều khiển phụ huynh + trang xem của trẻ | `web/` | React (Vite), responsive; chạy ngay trên máy bố mẹ hoặc deploy lên Netlify |
| Dùng chung (lược đồ, chữ ký HMAC) | `common/` | |
| Bộ phân loại ≥200 tên miền, 6 nhóm + bộ dữ liệu kiểm thử | `data/` | CSV |

## 🧑‍👩‍👧 Dành cho phụ huynh: cài đặt trong 5 phút, không cần gõ lệnh

1. Mở **`OGK-Setup.exe`** trên máy của bố mẹ → chọn **“Máy của bố mẹ”** → *Cài đặt*.
2. Mở “Bảng điều khiển OGK” → tạo tài khoản → thêm con → bấm **“Tạo mã cài đặt”** (mã dạng `ABCD-2345-XXXX-XXXX`).
3. Mở `OGK-Setup.exe` trên máy của con → chọn **“Máy của con”** → dán mã → *Cài đặt*.

Hướng dẫn đầy đủ kèm xử lý sự cố: **[HUONG_DAN_CAI_DAT.md](HUONG_DAN_CAI_DAT.md)**.

Vì sao dễ: máy con **tự tìm** máy bố mẹ trong mạng; chứng chỉ bảo mật, tường lửa (chỉ mạng nhà), dịch vụ, lối tắt đều **tự động**; mã cài đặt đã **kèm xác thực chứng chỉ** (không phải sao chép mã ghim 64 ký tự); gỡ cài đặt ở **Settings → Apps** như phần mềm bình thường.

### Lấy `OGK-Setup.exe` ở đâu?
Đây là tệp do lập trình viên build một lần, rồi gửi cho các gia đình:
- **Không cần cài gì:** đẩy mã lên GitHub → tab **Actions → “Build Windows installer” → Run workflow** → tải `OGK-Setup` ở mục *Artifacts* (hoặc ở *Releases* nếu gắn tag `v1.0.0`).
- **Hoặc build ở máy Windows:** `.\scripts\build_windows.ps1` → `dist\OGK-Setup.exe`.

> Tệp chưa có chữ ký số nên Windows SmartScreen sẽ hỏi một lần (More info → Run anyway). Muốn bỏ cảnh báo này khi phát hành rộng cần mua chứng chỉ ký mã (code signing).

## 👩‍💻 Dành cho lập trình viên

```bash
pip install -r requirements-dev.txt
python -m server --data-dir ./ogk-data            # HTTPS :8443, tự tạo chứng chỉ + khóa + CSDL, tự được máy con tìm thấy
python scripts/seed_demo.py --server https://127.0.0.1:8443   # (tuỳ chọn) dữ liệu mẫu
```
Mở https://127.0.0.1:8443/register, tạo con, “Tạo mã cài đặt”, rồi trên “máy con” (cùng máy cũng được):
```bash
python -m agent enroll --server https://127.0.0.1:8443 --pin <SHA-256 chứng chỉ> --code ABCD2345 --home ./agent-home
python -m agent run --dev --home ./agent-home      # DNS proxy cổng 5353, không đổi DNS hệ thống
```
(Hoặc `python -m installer --silent --mode child --code ABCD-2345-XXXX-XXXX --accept` trên Windows để chạy đúng đường cài đặt thật.) Chạy thử nhanh không TLS: `python -m server --insecure-http --port 8000`.

**Cài im lặng cho IT**: `OGK-Setup.exe --silent --mode parent` · `--mode child --code <mã> [--server <ip>] [--users bin,an] --accept` · `--mode uninstall [--keep-data]`.

**Cấu trúc**: `installer/` (wizard Tk, lõi cài đặt, ghép đôi), `agent/` (service + tray), `server/`, `common/`, `scripts/launch_ogk.py` (điểm vào duy nhất của `ogk.exe`), `scripts/build_windows.ps1`, `.github/workflows/`.

## Kiểm thử

```bash
xvfb-run -a pytest           # ~110 test, ~1 phút (bỏ `xvfb-run -a`
 trên Windows/Mac: test giao diện cài đặt sẽ tự bỏ qua nếu không có màn hình)
pytest tests/test_e2e_demos.py -v -s   # D1–D5 end-to-end
```
Xem [docs/DEMO.md](docs/DEMO.md) cho kịch bản D1–D5 và [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) cho giao thức, quyết định thiết kế, mô hình mối đe dọa.

## Giới hạn đã biết (đọc trước khi demo)

1. **Phần chỉ chạy trên Windows chưa được chạy thử thật.** Môi trường phát triển là Linux. Logic lõi (luật, đồng hồ, DNS, tiến trình, đồng bộ, WebSocket, ghép đôi, tìm máy chủ trong LAN, toàn bộ quy trình cài/gỡ) được kiểm thử tự động; giao diện cài đặt được chạy bằng tkinter thật dưới Xvfb. Còn các phần sau **chưa được thực thi trên Windows**: `agent/winapi.py` (`WindowsPlatform`: idle, khóa phiên, DPAPI, đổi DNS, ACL), `agent/service.py` và `server/service.py`, `agent/tray_ui.py`, và các lệnh hệ thống mà trình cài đặt gọi (`sc.exe`, `netsh`, `certutil`, registry, UAC). Bản build PyInstaller (`scripts/build_windows.ps1`) cũng chưa được chạy; có thể cần bổ sung `--hidden-import` nếu thiếu module. Cách font/emoji hiển thị trên Windows có thể khác ảnh chụp trên Linux. Hãy chạy danh sách kiểm tra dưới đây trên máy Windows thật.
2. Bộ phân loại là **bộ khởi đầu** (224 mục, tên miền công khai). Cần rà soát/bổ sung; nhóm "không phù hợp lứa tuổi" hiện chỉ có cờ bạc/hẹn hò/chat ẩn danh, không có nội dung người lớn. Hãy nạp thêm từ danh sách chặn có uy tín.
3. Thời lượng theo **tên miền là ước lượng** (xem ARCHITECTURE §3.6). Thời lượng theo ứng dụng chính xác hơn.
4. Chặn web dựa trên DNS: ứng dụng tự mang DNS/DoH/VPN vẫn né được; DoH của Firefox chưa có chính sách đi kèm. Bù bằng luật chặn tiến trình.
5. Trẻ có quyền Administrator thì vô hiệu mọi biện pháp (dừng dịch vụ, đổi DNS). Cần tài khoản User thường.
6. Chỉ hỗ trợ IPv4 cho DNS proxy; TLS tối thiểu theo mặc định của Python/OpenSSL trên máy chủ (cần ≥ 1.2, kiểm tra bằng `openssl s_client`).
7. Không có đăng nhập 2 bước (TOTP) và **chưa có “quên mật khẩu”** cho phụ huynh (có khóa tài khoản, giới hạn IP, Argon2id, CSRF). Phụ huynh quên mật khẩu hiện phải nhờ người có kỹ thuật đặt lại trực tiếp trong CSDL.
8. Chứng chỉ của máy chủ do chính máy bố mẹ tạo nên trình duyệt trên điện thoại sẽ cảnh báo một lần. Muốn hết cảnh báo cần tên miền thật và chứng chỉ công khai, ngoài phạm vi bản này.
9. Máy chủ chạy trên máy bố mẹ: tắt máy bố mẹ thì không xem/ra lệnh được (máy con vẫn áp dụng luật đã lưu). Chưa hỗ trợ dùng ngoài mạng nhà.

### Danh sách kiểm tra trên Windows thật
- [ ] Build `OGK-Setup.exe` thành công (GitHub Actions hoặc `build_windows.ps1`); mở ra thấy UAC rồi trình cài đặt; SmartScreen chỉ hỏi một lần.
- [ ] **Máy bố mẹ**: “Cài đặt” chạy hết; dịch vụ `OpenGuardKidsServer` Running; lối tắt “Bảng điều khiển OGK” mở được **không cảnh báo chứng chỉ**; điện thoại cùng Wi-Fi mở được địa chỉ LAN (sau cảnh báo một lần).
- [ ] **Máy con**: dán mã → tìm thấy máy bố mẹ tự động → cài xong; dịch vụ `OpenGuardKids` Running; đăng nhập tài khoản con thấy biểu tượng lá xanh; “Open Guardian Kids” có trong Settings → Apps.
- [ ] **Một máy dùng chung**: chỉ tài khoản Windows của con bị tính giờ/khóa; tài khoản bố mẹ không bị ảnh hưởng, kể cả khi con vừa bị khóa.
- [ ] `nslookup tiktok.com` t
rả `0.0.0.0` khi nhóm mạng xã hội bị chặn; hết hạn mức → popup đếm ngược 60 giây → màn hình khóa toàn màn hình (vẫn có nút Đăng xuất/Tắt máy, tự mở khi được cộng giờ).
- [ ] Tắt `ogk.exe` (tray) trong Task Manager → service mở lại khay trong ≤10 giây; kill service bằng tài khoản thường bị từ chối, bằng Admin thì tự khởi động lại sau 5 giây.
- [ ] Gỡ ở Settings → Apps: dịch vụ biến mất, DNS về như cũ (`Get-DnsClientServerAddress`), lối tắt và tường lửa được xóa.


## Giao diện web (React) và Netlify

- Phát triển: `cd web && npm ci && npm run dev` (chuyển `/api` tới máy chủ OGK, mặc định `https://127.0.0.1:8443`, đổi bằng biến `OGK_API`).
- Build: `npm run build` → `web/dist`. Máy chủ FastAPI tự phục vụ thư mục này, bộ cài Windows nhúng sẵn.
- Netlify: kết nối repo, Netlify đọc `netlify.toml` (base `web`, publish `dist`, `VITE_REMOTE=1`). Lần đầu mở trang, bố mẹ nhập địa chỉ máy bố mẹ
  (ví dụ `192.168.1.10`), mở địa chỉ đó một lần để chấp nhận chứng chỉ, rồi đăng nhập. Trang Netlify gọi API bằng Bearer token, không dùng cookie khác nguồn;
  máy chủ chỉ cho phép CORS từ `*.netlify.app` (đổi bằng biến môi trường `OGK_CORS_ORIGINS`, là một regex). Dữ liệu vẫn nằm trên máy bố mẹ,
  nên trình duyệt phải ở cùng mạng với máy đó.
````

## File: scripts/launch_ogk.py
````python
"""Điểm vào DUY NHẤT của chương trình đóng gói (ogk.exe / OGK-Setup.exe).
   (không tham số)      mở trình cài đặt
   uninstall            gỡ cài đặt (tự xin quyền quản trị)
   agent-service        dịch vụ trên máy của con (do Windows khởi động)
   server-service       dịch vụ bảng điều khiển trên máy bố mẹ (do Windows khởi động)
   server-tray          chạy máy chủ ngầm trên máy bố mẹ, chỉ hiện icon khay
   tray                 biểu tượng khay của con
   agent <lệnh>         dòng lệnh: status | hash <tệp> | restore | enroll ..."""
import io
import os
import sys
from pathlib import Path

# Fix UnicodeEncodeError ('charmap' / cp1252) khi chạy bản đóng gói --windowed trên Windows
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
for _name in ("stdout", "stderr"):
    _st = getattr(sys, _name, None)
    if _st is None:
        setattr(sys, _name, open(os.devnull, "w", encoding="utf-8", errors="replace"))
    elif hasattr(_st, "reconfigure"):
        try:
            _st.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    elif hasattr(_st, "buffer"):
        try:
            setattr(sys, _name, io.TextIOWrapper(_st.buffer, encoding="utf-8", errors="replace", line_buffering=True))
        except Exception:
            pass

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def resolve(argv: list[str]) -> tuple[str, list[str]]:
    """Trả (tên lệnh, đối số còn lại). Tách riêng để dễ kiểm thử."""
    if not argv or argv[0].startswith("-"):
        return "setup", argv
    return argv[0], argv[1:]


def main(argv=None) -> int:
    cmd, rest = resolve(list(sys.argv[1:] if argv is None else argv))
    if cmd == "setup":
        from installer.system import System
        if not rest and getattr(sys, "frozen", False) and not System().payload_dir().exists():
            import tkinter
            from tkinter import messagebox
            tkinter.Tk().withdraw()
            messagebox.showinfo("Open Guardian Kids", "Open Guardian Kids đã được cài đặt trên máy này.\n\nĐể gỡ: Settings → Apps → Open Guardian Kids.")
            return 0
        from installer.wizard import main as wizard
        return wizard(rest)
    if cmd == "uninstall":
        from installer.system import ensure_admin_or_relaunch
        if not ensure_admin_or_relaunch(["uninstall"] + rest):
            return 0
        from installer.wizard import main as wizard
        return wizard(["--uninstall"] + rest)
    if cmd == "agent-service":
        from agent.service import run_dispatcher
        run_dispatcher()
        return 0
    if cmd == "server-service":
        from server.service import run_dispatcher
        run_dispatcher()
        return 0
    if cmd == "server-tray":
        from server.tray_icon import run_with_tray_icon
        data_dir = Path(rest[0]) if rest else (Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "OpenGuardKidsServer")
        run_with_tray_icon(data_dir)
        return 0
    if cmd == "child-resume":
        import subprocess, time
        if sys.platform == "win32":
            try:
                subprocess.run(["sc.exe", "start", "OpenGuardKids"], capture_output=True, creationflags=0x08000000, timeout=10)
            except Exception:
                pass
            time.sleep(0.6)
        from agent.tray_ui import main as tray
        tray()
        return 0
    if cmd == "set-parent-pin":
        from agent.config import AgentConfig, hash_pin
        pin = rest[0].strip() if rest else ""
        if not pin:
            print("Cách dùng: ogk.exe set-parent-pin <MA_PIN_MOI>")
            return 2
        cfg = AgentConfig.load()
        cfg.parent_pin_hash = hash_pin(pin)
        cfg.save()
        print("Đã cập nhật mã PIN phụ huynh thành công.")
        return 0
    if cmd == "tray":
        from agent.tray_ui import main as tray
        tray()
        return 0
    if cmd == "agent":
        from agent.__main__ import main as agent
        return agent(rest)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
````

## File: tests/test_server.py
````python
import base64
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from common.schema import is_valid_subject
from common.signing import verify
from server import services
from server.models import ChildRequest, Command, DailyUsage, Device, Event, User, now
from tests.conftest import PW, Parent, bearer

PW_VALID = "Thu-nghiem-10"


# ---------------------------------------------------------------- xác thực & phiên
def test_unauthenticated_api_401_and_spa_served(client):
    assert client.get("/api/parent/status").status_code == 401
    assert client.get("/api/auth/me").status_code == 401
    for path in ("/", "/login", "/child/3"):
        r = client.get(path)
        assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert client.get("/api/khong-co").status_code == 404


def register(c, login, pw, **kw):
    return c.post("/api/auth/register", json={"login": login, "password": pw, **kw})


def login(c, login_, pw, **kw):
    return c.post("/api/auth/login", json={"login": login_, "password": pw, **kw})


def test_register_rejects_short_password(client):
    r = register(client, "a@b.co", "short9ch", name="A")
    assert r.status_code == 422 and "10 ký tự" in r.json()["detail"]


def test_register_with_short_username_and_no_name(client):
    r = register(client, "  Tester1 ", PW_VALID)
    assert r.status_code == 201 and r.json()["user"]["login"] == "tester1" and r.json()["user"]["display_name"] == "tester1"
    assert "token" not in r.json() and client.get("/api/auth/me").status_code == 200
    client.cookies.clear()
    assert login(client, "tester1", PW_VALID).status_code == 200


@pytest.mark.parametrize(
    "login_,pw,msg",
    [
        ("ab", PW_VALID, "không hợp lệ"),
        ("x y@z", PW_VALID, "không hợp lệ"),
        ("tester2", "1234567890", "dễ đoán"),
        ("tester3", "aaaaaaaaaa", "dễ đoán"),
    ],
)
def test_register_rejects_bad_login_or_weak_password(client, login_, pw, msg):
    r = register(client, login_, pw)
    assert r.status_code == 422 and msg in r.json()["detail"]


def test_password_is_argon2id(app, parent):
    with app.state.SessionLocal() as db:
        assert db.scalar(select(User.pw_hash)).startswith("$argon2id$")


def test_login_lockout_after_5_failures(app, parent):
    with TestClient(app) as c:
        for _ in range(5):
            assert login(c, parent.email, "sai-mat-khau-1").status_code == 401
        assert login(c, parent.email, PW).status_code == 401   # đúng mật khẩu nhưng đang bị khóa 15 phút


def test_auth_only_accepts_json_so_foreign_html_forms_cannot_post(app, parent):
    with TestClient(app) as c:
        r = c.post("/api/auth/login", data={"login": parent.email, "password": PW})
        assert r.status_code == 415 and "ogk_session" not in r.cookies


def test_session_cookie_flags_and_logout_revokes(app, parent):
    with TestClient(app) as c:
        r = login(c, parent.email, PW)
        sc = r.headers["set-cookie"].lower()
        assert "httponly" in sc and "samesite=lax" in sc
        tok, csrf = r.cookies.get("ogk_session"), r.json()["csrf"]
        assert c.post("/api/auth/logout").status_code == 403            # thiếu CSRF
        assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        c.cookies.set("ogk_session", tok)  # phiên cũ phải vô hiệu phía máy chủ
        assert c.get("/api/parent/status").status_code == 401


def test_bearer_session_for_netlify_frontend(app, parent):
    with TestClient(app) as c:
        r = login(c, parent.email, PW, token=True)
        assert r.status_code == 200 and "set-cookie" not in r.headers
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        assert c.post("/api/parent/children", json={"name": "Na", "age": 8}, headers=h).status_code == 200   # không cần CSRF
        assert [k["name"] for k in c.get("/api/parent/status", headers=h).json()["children"]] == ["Na"]
        assert c.post("/api/auth/logout", headers=h).status_code == 200
        assert c.get("/api/parent/status", headers=h).status_code == 401
        assert c.get("/api/parent/status", headers={"Authorization": "Bearer sai"}).status_code == 401


def test_cors_allows_netlify_only_and_never_credentials(client):
    pre = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,authorization",
           "Access-Control-Request-Private-Network": "true"}
    r = client.options("/api/auth/login", headers={"Origin": "https://ogk-kids.netlify.app", **pre})
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "https://ogk-kids.netlify.app"
    assert r.headers.get("access-control-allow-private-network") == "true" and "access-control-allow-credentials" not in r.headers
    r = client.options("/api/auth/login", headers={"Origin": "https://evil.example", **pre})
    assert "access-control-allow-origin" not in r.headers


def test_idor_between_parents(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    rid = device_client.post("/api/v1/requests/add-time", json={"minutes": 10}, headers=bearer(d["access_token"])).json()["id"]
    other = Parent(app, "other@example.com")
    try:
        assert other.c.get(f"/api/parent/children/{cid}/policy").status_code == 404
        assert other.c.get(f"/api/parent/children/{cid}/report").status_code == 404
        assert other.c.get(f"/api/parent/children/{cid}/overview").status_code == 404
        assert other.put(f"/api/parent/children/{cid}/policy", json={"quota": {"weekday_min": 1}}).status_code == 404
        assert other.post(f"/api/parent/children/{cid}/command", json={"action": "LOCK_NOW"}).status_code == 404
        assert other.post(f"/api/parent/requests/{rid}/decide", json={"approve": True}).status_code == 404
        assert other.post(f"/api/parent/devices/{d['device_id']}/revoke").status_code == 404
        assert other.delete(f"/api/parent/children/{cid}/data").status_code == 404
        assert other.post(f"/api/parent/children/{cid}/enroll-code?consent=true").status_code == 404
        assert other.c.get("/api/parent/status").json()["children"] == []
    finally:
        other.c.__exit__(None, None, None)


def test_child_view_role_is_read_only_and_scoped(app, parent):
    c1, c2 = parent.add_child("Bin"), parent.add_child("Bon")
    assert parent.post(f"/api/parent/children/{c1}/viewer", json={"username": "bin-xem", "password": PW}).status_code == 200
    with TestClient(app) as kid:
        r = login(kid, "bin-xem", PW)
        assert r.status_code == 200 and r.json()["user"]["role"] == "child_view"
        assert kid.get("/api/kid/overview").json()["child"]["name"] == "Bin"
        assert kid.get("/api/parent/status").status_code == 403
        assert kid.get(f"/api/parent/children/{c1}/overview").status_code == 403
        assert kid.get("/api/admin/overview").status_code == 403


# ---------------------------------------------------------------- nhật ký kiểm toán (NT5)
def test_audit_records_who_when_ip_old_new_and_child_can_read(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    assert parent.put(f"/api/parent/children/{cid}/policy", json={"quota": {"weekday_min": 45, "weekend_min": 120}}).status_code == 200
    log = device_client.get("/api/v1/audit", headers=bearer(d["access_token"])).json()
    row = next(a for a in log if a["field"] == "quota.weekday_min")
    assert row["actor"] == parent.email and row["old"] == "90" and row["new"] == "45" and row["ip"] and row["ts"] > 0


def test_policy_validation_rejects_bad_input(parent):
    cid = parent.add_child()
    for bad in ({"domains": {"blocked": ["https://x.com/a"]}}, {"quota": {"weekday_min": 99999}}, {"schedule": [[1] * 48]},
                {"apps": {"blocked": [{"name": "a.exe", "sha256": "xyz"}]}}, {"group_budgets_min": {"khong-co": 5}}):
        assert parent.put(f"/api/parent/children/{cid}/policy", json=bad).status_code == 422


def test_policy_version_bumps_only_on_change(parent):
    cid = parent.add_child()
    v1 = parent.c.get(f"/api/parent/children/{cid}/policy").json()["version"]
    same = parent.c.get(f"/api/parent/children/{cid}/policy").json()["policy"]
    assert parent.put(f"/api/parent/children/{cid}/policy", json={"quota": same["quota"]}).json()["version"] == v1
    assert parent.put(f"/api/parent/children/{cid}/policy", json={"quota": {"weekday_min": 3, "weekend_min": 3}}).json()["version"] == v1 + 1


# ---------------------------------------------------------------- WebSocket lệnh khẩn
def test_websocket_command_push_and_ack(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    with pytest.raises(Exception):
        with device_client.websocket_connect(f"/ws/agent/{d['device_id']}", headers={"Authorization": "Bearer bad"}):
            pass
    with device_client.websocket_connect(f"/ws/agent/{d['device_id']}", headers=bearer(d["access_token"])) as ws:
        t0 = time.monotonic()
        r = parent.post(f"/api/parent/children/{cid}/command", json={"action": "LOCK_NOW"})
        assert r.json()["delivered_now"] == 1
        frame = ws.receive_json()
        assert frame["action"] == "LOCK_NOW" and time.monotonic() - t0 < 5
        ws.send_json({"ack": frame["id"]})
        time.sleep(0.3)
    with app.state.SessionLocal() as db:
        assert db.get(Command, frame["id"]).status == "acked"


def test_pending_commands_delivered_by_heartbeat_when_offline(parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    parent.post(f"/api/parent/children/{cid}/command", json={"action": "ADD_TIME", "minutes": 15})
    hb = {"policy_version": 0, "day": "2026-11-16", "used_today_sec": 0, "remaining_sec": 0}
    cmds = device_client.post("/api/v1/heartbeat", json=hb, headers=bearer(d["access_token"])).json()["commands"]
    assert [c["action"] for c in cmds if c["action"] == "ADD_TIME"] == ["ADD_TIME"]


# ---------------------------------------------------------------- lưu trữ & xóa dữ liệu
def test_retention_purges_after_90_days(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    with app.state.SessionLocal() as db:
        db.add(Event(idem_key="old-event-0001", ts=now() - 91 * 86400, device_id=d["device_id"], child_id=cid, type="app_stop", subject="a.exe"))
        db.add(Event(idem_key="new-event-0001", ts=now() - 5 * 86400, device_id=d["device_id"], child_id=cid, type="app_stop", subject="b.exe"))
        db.commit()
        res = services.purge_old(db, app.state.settings)
        assert res["events"] == 1 and [e.subject for e in db.scalars(select(Event))] == ["b.exe"]


def test_wipe_child_data_server_and_queue_local_wipe(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    h = bearer(d["access_token"])
    device_client.post("/api/v1/events/sync", json={"events": [{"idem_key": "key-wipe-0001", "ts": now(), "type": "app_stop", "subject": "a.exe", "duration_sec": 5}]}, headers=h)
    device_client.post("/api/v1/heartbeat", json={"policy_version": 1, "day": "2026-11-16", "used_today_sec": 10, "remaining_sec": 1}, headers=h)
    assert parent.delete(f"/api/parent/children/{cid}/data").status_code == 200
    with app.state.SessionLocal() as db:
        assert not list(db.scalars(select(Event))) and not list(db.scalars(select(DailyUsage)))
        assert db.scalar(select(Command).where(Command.action == "WIPE_LOCAL")) is not None


def test_child_overview_api(parent, device_client):
    cid = parent.add_child()
    parent.enroll(cid, device_client)
    o = parent.c.get(f"/api/parent/children/{cid}/overview").json()
    assert o["child"]["name"] == "Bin" and len(o["policy"]["schedule"]) == 7 and len(o["report"]["usage"]) == 7
    assert o["devices"][0]["status"] == "active" and "social" in o["categories"]


def test_child_page_shows_recent_security_events(parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    ev = [{"idem_key": "key-rec-0001", "ts": now(), "type": "quota_warning", "subject": "clock_tamper:-7200s"},
          {"idem_key": "key-rec-0002", "ts": now(), "type": "locked", "subject": "manual"},
          {"idem_key": "key-rec-0003", "ts": now(), "type": "override_granted", "subject": "learn_to_play", "duration_sec": 300}]
    assert device_client.post("/api/v1/events/sync", json={"events": ev}, headers=bearer(d["access_token"])).json()["accepted"] == 3
    html = " ".join(e["text"] for e in parent.c.get(f"/api/parent/children/{cid}/overview").json()["recent"])
    assert "Đồng hồ máy bị chỉnh lệch" in html and "phụ huynh bấm khóa" in html and "đổi giờ học lấy giờ chơi" in html


def test_privacy_page_is_public(client):
    assert client.get("/privacy").status_code == 200


# ---------------------------------------------------------------- thứ tự lệnh & xóa hồ sơ
def test_newer_lock_unlock_supersedes_older_pending_commands(app, parent, device_client):
    cid = parent.add_child()
    d = parent.enroll(cid, device_client)
    parent.post(f"/api/parent/children/{cid}/command", json={"action": "LOCK_NOW"})
    parent.post(f"/api/parent/children/{cid}/command", json={"action": "UNLOCK"})
    hb = device_client.post("/api/v1/heartbeat", headers=bearer(d["access_token"]),
                            json={"policy_version": 0, "day": "2026-01-01", "used_today_sec": 0}).json()
    assert [c["action"] for c in hb["commands"]] == ["UNLOCK"]        # LOCK cũ không bị phát lại sau UNLOCK


def test_delete_child_removes_profile_and_everything_linked(app, parent, device_client):
    cid = parent.add_child()
    other = parent.add_child()
    d = parent.enroll(cid, device_client)
    parent.post(f"/api/parent/children/{cid}/viewer", json={"username": "beyeu", "password": PW_VALID})
    parent.post(f"/api/parent/children/{cid}/command", json={"action": "LOCK_NOW"})
    assert parent.delete(f"/api/parent/children/{cid}").json() == {"ok": True}
    kids = [c["id"] for c in parent.c.get("/api/parent/status").json()["children"]]
    assert cid not in kids and other in kids
    assert parent.c.get(f"/api/parent/children/{cid}/policy").status_code == 404
    assert device_client.post("/api/v1/heartbeat", headers=bearer(d["access_token"]),
                              json={"policy_version": 0, "day": "2026-01-01", "used_today_sec": 0}).status_code == 401
    with app.state.SessionLocal() as db:
        assert db.scalar(select(User).where(User.email == "beyeu")) is None
        assert db.scalar(select(Device).where(Device.child_id == cid)) is None
        assert db.scalar(select(Command)) is None
````

## File: agent/winapi.py
````python
"""Lớp truy cập hệ điều hành. `Platform` là bản an toàn (không làm gì) dùng cho dev/test;
`WindowsPlatform` hiện thực bằng ctypes/pywin32. Cố ý KHÔNG có: chụp màn hình, keylogger, đọc tiêu đề cửa sổ."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000

SID_SYSTEM, SID_ADMINS, SID_USERS = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"
DNS_BYPASS_FW_RULES = ("OGK Block DoT 853", "OGK Block Public DNS", "OGK Allow Upstream DNS", "OGK Allow Upstream DNS TCP")
PUBLIC_DNS_IPS = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,208.67.222.222,208.67.220.220"


class Platform:
    def idle_seconds(self) -> float: return 0.0
    def session_locked(self) -> bool: return False
    def foreground_process(self) -> str | None: return None
    def active_user(self) -> str: return "user"
    def has_user_session(self) -> bool: return bool(self.active_user())
    def lock_session(self) -> None: pass
    def flush_dns(self) -> None: pass
    def set_dns_loopback(self, state_file: Path) -> bool: return False
    def restore_dns(self, state_file: Path) -> None: pass
    def set_browser_doh_policy(self, block: bool) -> None: pass
    def set_taskmgr_policy(self, block: bool, username: str = "") -> None: pass
    def launch_tray(self) -> bool: return False
    def acquire_single_instance(self, name: str): return object()
    def is_window_on_current_desktop(self, hwnd: int) -> bool: return True
    def is_window_foreground(self, hwnd: int) -> bool: return True
    def bring_window_to_front(self, hwnd: int) -> None: pass
    def virtual_screen_rect(self) -> tuple[int, int, int, int] | None: return None
    def secure_dir(self, path: Path, users_read: bool = True) -> None:
        try:
            Path(path).mkdir(parents=True, exist_ok=True)
            os.chmod(path, 0o755 if users_read else 0o700)
        except OSError:
            pass
    def protect(self, data: bytes) -> bytes: return data
    def unprotect(self, data: bytes) -> bytes: return data
    def is_admin(self) -> bool: return hasattr(os, "geteuid") and os.geteuid() == 0


class WindowsPlatform(Platform):
    def __init__(self):
        import ctypes
        import ctypes.wintypes as wt
        self.ct, self.wt = ctypes, wt
        self.user32, self.kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        self.wts = ctypes.windll.wtsapi32
        self.kernel32.GetTickCount.restype = wt.DWORD
        self.kernel32.WTSGetActiveConsoleSessionId.restype = wt.DWORD
        self.user32.OpenInputDesktop.restype = ctypes.c_void_p
        self.user32.OpenInputDesktop.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        self.user32.SwitchDesktop.argtypes = [ctypes.c_void_p]
        self.user32.CloseDesktop.argtypes = [ctypes.c_void_p]
        self._vdm = None
        self._vdm_inited = False
        self._mutex_handles: list = []

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", wt.UINT), ("dwTime", wt.DWORD)]
        self._LII = LASTINPUTINFO

    def acquire_single_instance(self, name: str):
        try:
            self.kernel32.SetLastError(0)
            h = self.kernel32.CreateMutexW(None, False, name)
            if not h:
                return object()
            if self.kernel32.GetLastError() == 183:
                self.kernel32.CloseHandle(h)
                return None
            self._mutex_handles.append(h)
            return h
        except Exception:
            return object()

    def _root_hwnd(self, hwnd: int) -> int:
        try:
            GA_ROOT = 2
            r = self.user32.GetAncestor(self.wt.HWND(int(hwnd)), GA_ROOT)
            return int(r) if r else int(hwnd)
        except Exception:
            return int(hwnd)

    def _get_vdm(self):
        if self._vdm_inited:
            return self._vdm
        self._vdm_inited = True
        try:
            ct = self.ct
            ole32 = ct.windll.ole32

            class GUID(ct.Structure):
                _fields_ = [("Data1", ct.c_uint32), ("Data2", ct.c_uint16),
                            ("Data3", ct.c_uint16), ("Data4", ct.c_ubyte * 8)]

            def make_guid(s: str) -> GUID:
                import uuid
                return GUID.from_buffer_copy(uuid.UUID(s).bytes_le)

            ole32.CoInitializeEx(None, 2)
            clsid = make_guid("{AA509086-5CA9-4C25-8F95-589D3C07B48A}")
            iid = make_guid("{A5CD92FF-29BE-454C-8D04-D82879FB3F1B}")
            ptr = ct.c_void_p()
            hr = ole32.CoCreateInstance(ct.byref(clsid), None, 1, ct.byref(iid), ct.byref(ptr))
            if hr == 0 and ptr.value:
                self._vdm = ptr
        except Exception:
            self._vdm = None
        return self._vdm

    def is_window_on_current_desktop(self, hwnd: int) -> bool:
        vdm = self._get_vdm()
        if not vdm:
            return True
        try:
            ct, wt = self.ct, self.wt
            vtable = ct.cast(vdm, ct.POINTER(ct.POINTER(ct.c_void_p))).contents
            fn_type = ct.WINFUNCTYPE(ct.c_long, ct.c_void_p, wt.HWND, ct.POINTER(wt.BOOL))
            is_on_cur = fn_type(vtable[3])
            out = wt.BOOL(1)
            hr = is_on_cur(vdm, wt.HWND(self._root_hwnd(hwnd)), ct.byref(out))
            if hr == 0:
                return bool(out.value)
        except Exception:
            pass
        return True

    def is_window_foreground(self, hwnd: int) -> bool:
        try:
            fg = self.user32.GetForegroundWindow()
            if not fg:
                return False
            return int(fg) in (int(hwnd), self._root_hwnd(hwnd))
        except Exception:
            return True

    def bring_window_to_front(self, hwnd: int) -> None:
        try:
            rh = self._root_hwnd(hwnd)
            HWND_TOPMOST = -1
            SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW = 0x0002, 0x0001, 0x0040
            self.user32.ShowWindow(rh, 9)
            self.user32.SetWindowPos(rh, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            self.user32.SetForegroundWindow(rh)
        except Exception:
            pass

    def virtual_screen_rect(self) -> tuple[int, int, int, int] | None:
        try:
            x = int(self.user32.GetSystemMetrics(76))
            y = int(self.user32.GetSystemMetrics(77))
            w = int(self.user32.GetSystemMetrics(78))
            h = int(self.user32.GetSystemMetrics(79))
            if w > 0 and h > 0:
                return (x, y, w, h)
        except Exception:
            pass
        return None

    def idle_seconds(self) -> float:
        lii = self._LII()
        lii.cbSize = self.ct.sizeof(lii)
        if not self.user32.GetLastInputInfo(self.ct.byref(lii)):
            return 0.0
        return ((self.kernel32.GetTickCount() - lii.dwTime) & 0xFFFFFFFF) / 1000.0

    def session_locked(self) -> bool:
        h = self.user32.OpenInputDesktop(0, False, 0x0100)
        if not h:
            return True
        ok = self.user32.SwitchDesktop(h)
        self.user32.CloseDesktop(h)
        return not ok

    def foreground_process(self) -> str | None:
        import psutil
        hwnd = self.user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = self.wt.DWORD()
        self.user32.GetWindowThreadProcessId(hwnd, self.ct.byref(pid))
        try:
            return psutil.Process(pid.value).name().lower()
        except Exception:
            return None

    def _console_session(self):
        sid = self.kernel32.WTSGetActiveConsoleSessionId()
        return None if sid == 0xFFFFFFFF else int(sid)

    def active_user(self) -> str:
        sid = self._console_session()
        if sid is None:
            return ""
        buf, n = self.ct.c_wchar_p(), self.wt.DWORD()
        if not self.wts.WTSQuerySessionInformationW(None, sid, 5, self.ct.byref(buf), self.ct.byref(n)):
            return ""
        user = buf.value or ""
        self.wts.WTSFreeMemory(buf)
        return user

    def list_local_users(self) -> list[str]:
        out = self._ps("Get-LocalUser | Where-Object { $_.Enabled } | Select-Object -ExpandProperty Name")
        return [l.strip() for l in out.splitlines() if l.strip() and l.strip().lower() not in ("administrator", "defaultaccount", "wdagutilityaccount", "guest")]

    def lock_session(self) -> None:
        pass

    def flush_dns(self) -> None:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15)

    def _ps(self, script: str) -> str:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                           creationflags=CREATE_NO_WINDOW, timeout=60)
        return r.stdout

    def _set_dns_firewall(self, block: bool) -> None:
        for rule in DNS_BYPASS_FW_RULES:
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"],
                           capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15)
        if block:
            # Chặn DoT (TCP 853); KHÔNG chặn UDP 53 toàn cục vì Windows Firewall outbound block rule
            # luôn thắng allow rule, dễ làm chính OGK DNS proxy không gửi được truy vấn upstream ra mạng.
            subprocess.run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={DNS_BYPASS_FW_RULES[0]}", "dir=out", "action=block", "protocol=TCP", "remoteport=853",
            ], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15)

    def set_dns_loopback(self, state_file: Path) -> bool:
        if not Path(state_file).exists():
            out = self._ps("Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses | ConvertTo-Json -Compress")
            Path(state_file).write_text(out or "[]", encoding="utf-8")
        self._ps(
            "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
            "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses 127.0.0.1 -ErrorAction SilentlyContinue; "
            "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses '::1' -ErrorAction SilentlyContinue }"
        )
        self._set_dns_firewall(True)
        return True

    def restore_dns(self, state_file: Path) -> None:
        self._set_dns_firewall(False)
        sf = Path(state_file)
        try:
            data = json.loads(sf.read_text(encoding="utf-8") or "[]") if sf.exists() else []
        except ValueError:
            data = []
        if isinstance(data, dict):
            data = [data]
        for e in data:
            idx = int(e["InterfaceIndex"])
            addrs = e.get("ServerAddresses") or []
            if not addrs or all(a in ("127.0.0.1", "::1") for a in addrs):
                self._ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses -ErrorAction SilentlyContinue")
            else:
                self._ps(
                    f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses "
                    + ",".join(f"'{a}'" for a in addrs)
                    + " -ErrorAction SilentlyContinue"
                )
        if not data:
            self._ps("Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }")
        sf.unlink(missing_ok=True)

    def set_browser_doh_policy(self, block: bool) -> None:
        import winreg
        keys = [
            (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off"),
            (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off"),
            (r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode", "off"),
            (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", 0),
            (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", 1),
        ]
        for path, name, val in keys:
            try:
                if block:
                    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
                        kind = winreg.REG_DWORD if isinstance(val, int) else winreg.REG_SZ
                        winreg.SetValueEx(k, name, 0, kind, val)
                else:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
                        winreg.DeleteValue(k, name)
            except OSError:
                pass

    def set_taskmgr_policy(self, block: bool, username: str = "") -> None:
        import winreg
        subpath = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
        if not block:
            try:
                i = 0
                while True:
                    sid = winreg.EnumKey(winreg.HKEY_USERS, i)
                    i += 1
                    try:
                        with winreg.OpenKey(winreg.HKEY_USERS, f"{sid}\\{subpath}", 0, winreg.KEY_SET_VALUE) as k:
                            winreg.DeleteValue(k, "DisableTaskMgr")
                    except OSError:
                        pass
            except OSError:
                pass
            return

        user = (username or self.active_user()).split("\\")[-1].strip()
        if not user:
            return
        ps = (
            f"$u = '{user.replace(chr(39), chr(39)*2)}'; "
            "$acc = New-Object System.Security.Principal.NTAccount($u); "
            "$sid = $acc.Translate([System.Security.Principal.SecurityIdentifier]).Value; "
            "$isAdm = (Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid }) -ne $null; "
            "if (-not $isAdm) { Write-Output $sid }"
        )
        sid = self._ps(ps).strip()
        if not sid or not sid.startswith("S-1-5-21-"):
            return
        try:
            with winreg.CreateKeyEx(winreg.HKEY_USERS, f"{sid}\\{subpath}", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "DisableTaskMgr", 0, winreg.REG_DWORD, 1)
        except OSError:
            pass

    def launch_tray(self) -> bool:
        try:
            import win32con, win32process, win32profile, win32ts
            sid = win32ts.WTSGetActiveConsoleSessionId()
            token = win32ts.WTSQueryUserToken(sid)
            env = win32profile.CreateEnvironmentBlock(token, False)
            si = win32process.STARTUPINFO()
            si.lpDesktop = "winsta0\\default"
            if getattr(sys, "frozen", False):
                cmd = f'"{sys.executable}" tray'
            else:
                cmd = f'"{sys.executable.replace("python.exe", "pythonw.exe")}" -m agent tray'
            win32process.CreateProcessAsUser(token, None, cmd, None, None, False,
                                             win32con.CREATE_UNICODE_ENVIRONMENT, env, None, si)
            return True
        except Exception:
            return False

    def secure_dir(self, path: Path, users_read: bool = True) -> None:
        Path(path).mkdir(parents=True, exist_ok=True)
        grants = [f"{SID_SYSTEM}:(OI)(CI)F", f"{SID_ADMINS}:(OI)(CI)F"] + ([f"{SID_USERS}:(OI)(CI)RX"] if users_read else [])
        args = ["icacls", str(path), "/inheritance:r"] + [x for g in grants for x in ("/grant:r", g)]
        subprocess.run(args, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=30)

    def _blob(self, data: bytes):
        class BLOB(self.ct.Structure):
            _fields_ = [("cbData", self.wt.DWORD), ("pbData", self.ct.POINTER(self.ct.c_char))]
        buf = self.ct.create_string_buffer(data, len(data))
        return BLOB(len(data), self.ct.cast(buf, self.ct.POINTER(self.ct.c_char))), BLOB(), buf

    def _dpapi(self, data: bytes, protect: bool) -> bytes:
        crypt32 = self.ct.windll.crypt32
        bin_, bout, _keep = self._blob(data)
        fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        flags = 0x5 if protect else 0x1
        if not fn(self.ct.byref(bin_), None, None, None, None, flags, self.ct.byref(bout)):
            raise self.ct.WinError()
        try:
            return self.ct.string_at(bout.pbData, bout.cbData)
        finally:
            self.kernel32.LocalFree(self.ct.cast(bout.pbData, self.ct.c_void_p))

    def protect(self, data: bytes) -> bytes: return self._dpapi(data, True)
    def unprotect(self, data: bytes) -> bytes: return self._dpapi(data, False)

    def is_admin(self) -> bool:
        try:
            return bool(self.ct.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False


def get_platform() -> Platform:
    return WindowsPlatform() if IS_WIN else Platform()
````

## File: server/routers/web.py
````python
"""API JSON cho giao diện web React: đăng nhập/đăng ký, dữ liệu trang phụ huynh, trang của trẻ, quản trị.
Phiên = cookie HttpOnly (khi giao diện chạy cùng máy chủ) hoặc Bearer token (khi giao diện chạy trên Netlify)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from common.installcode import make_install_code
from common.schema import CATEGORIES

from .. import services
from ..deps import SESSION_COOKIE, client_ip, csrf_check, get_db, owned_child, require_role, web_session
from ..models import AuditLog, Child, ChildRequest, Device, EnrollCode, User, WebSession, now
from ..security import hash_password, new_enroll_code, login_problem, new_token, password_problem, sha256hex, verify_password

router = APIRouter()
ACTION_VI = {
    "policy_change": "Đổi quy định",
    "child_created": "Thêm hồ sơ của bé",
    "consent_and_enroll_code": "Xác nhận & tạo mã kết nối máy",
    "device_enrolled": "Đã kết nối máy của bé",
    "device_revoked": "Đã ngắt kết nối máy",
    "request_decided": "Trả lời lời nhắn của bé",
    "wipe_child_data": "Xóa nhật ký hoạt động",
    "viewer_created": "Tạo tài khoản xem cho bé",
    "child_deleted": "Xóa hồ sơ của bé",
    "command_LOCK_NOW": "Tạm khóa máy cho bé nghỉ",
    "command_UNLOCK": "Mở khóa cho bé dùng",
    "command_ADD_TIME": "Thưởng thêm giờ cho bé",
    "login_locked": "Khóa đăng nhập tạm thời (15 phút)",
}


def event_vi(e) -> str:
    sub = e.subject or ""
    if e.type == "quota_warning":
        if sub.startswith("clock_tamper"):
            return "Đồng hồ máy bị chỉnh lệch; máy vẫn tính đúng giờ thực tế"
        if sub.startswith("grace"):
            return "Hết giờ: máy cho 1 phút để bé lưu bài trước khi nghỉ"
        return f"Nhắc bé sắp hết giờ (còn khoảng {sub.replace('min', '')} phút)"
    if e.type == "locked":
        return "Máy tạm nghỉ: " + {
            "manual": "phụ huynh bấm khóa",
            "quota": "hết giờ dùng trong ngày",
            "schedule": "ngoài khung giờ cho phép",
        }.get(sub, "tới giờ nghỉ")
    if e.type == "override_granted":
        mins = f" ({e.duration_sec // 60} phút)" if e.duration_sec else ""
        return {
            "parent_add_time": "Bố mẹ cho thêm giờ",
            "learn_to_play": "đổi giờ học lấy giờ chơi",
            "parent_unlock": "Bố mẹ mở khóa cho bé dùng thêm",
        }.get(sub, "Bố mẹ cho thêm giờ") + mins
    return "Bé gửi lời nhắn cho bố mẹ" + (f" ({sub})" if sub and sub not in ("add-time", "false-block") else "")


def _json_only(request: Request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "Cần gửi JSON.")


class AuthIn(BaseModel):
    login: str = Field(max_length=255)
    password: str = Field(max_length=200)
    name: str = Field(default="", max_length=100)
    token: bool = False


def user_json(u: User) -> dict:
    return {"id": u.id, "login": u.email, "display_name": u.display_name or u.email, "role": u.role, "child_id": u.child_id}


def _start_session(request: Request, db: Session, user: User, want_token: bool, status: int = 200):
    s = request.app.state.settings
    tok, csrf = new_token(32), new_token(24)
    db.add(WebSession(token_hash=sha256hex(tok), user_id=user.id, csrf=csrf, created_at=now(), expires_at=now() + s.session_hours * 3600))
    db.commit()
    body = {"user": user_json(user), "csrf": csrf}
    if want_token:
        body["token"] = tok
    resp = JSONResponse(body, status_code=status)
    if not want_token:
        resp.set_cookie(SESSION_COOKIE, tok, httponly=True, secure=s.cookie_secure, samesite="lax", max_age=s.session_hours * 3600)
    return resp


@router.post("/api/auth/login", dependencies=[Depends(_json_only)])
def login(body: AuthIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    generic = "Tài khoản hoặc mật khẩu chưa đúng, hoặc đang tạm khóa đăng nhập."
    if not request.app.state.rl_login.allow(ip):
        raise HTTPException(429, "Thử quá nhiều lần. Vui lòng đợi một phút rồi thử lại.")
    user = db.scalar(select(User).where(User.email == body.login.strip().lower()))
    locked = bool(user and user.locked_until > now())
    ok = verify_password(user.pw_hash if user else None, body.password) and user is not None and not locked and not user.disabled
    if not ok:
        if user and not locked:
            user.failed_attempts += 1
            if user.failed_attempts >= request.app.state.settings.lockout_attempts:
                user.locked_until = now() + request.app.state.settings.lockout_minutes * 60
                user.failed_attempts = 0
                services.audit(db, user.email, ip, None, "login_locked", "account", "", f"khóa {request.app.state.settings.lockout_minutes} phút")
            db.commit()
        raise HTTPException(401, generic)
    user.failed_attempts = 0
    return _start_session(request, db, user, body.token)


@router.post("/api/auth/register", dependencies=[Depends(_json_only)])
def register(body: AuthIn, request: Request, db: Session = Depends(get_db)):
    if not request.app.state.rl_login.allow(client_ip(request)):
        raise HTTPException(429, "Thử quá nhiều lần. Vui lòng đợi một phút rồi thử lại.")
    login_ = body.login.strip().lower()
    err = login_problem(login_) or password_problem(body.password)
    if not err and db.scalar(select(User.id).where(User.email == login_)):
        err = "Tài khoản này đã được đăng ký."
    if err:
        raise HTTPException(422, err)
    user = User(email=login_, display_name=(body.name.strip() or login_.split("@")[0])[:100], pw_hash=hash_password(body.password), role="parent")
    db.add(user)
    try:
        db.commit()
    except IntegrityError:  # hai yêu cầu đăng ký cùng tên cùng lúc: tránh lỗi 500
        db.rollback()
        raise HTTPException(422, "Tài khoản này đã được đăng ký.")
    return _start_session(request, db, user, body.token, status=201)


@router.get("/api/auth/me")
def me(request: Request, user: User = Depends(web_session)):
    return {"user": user_json(user), "csrf": request.state.session.csrf}


@router.post("/api/auth/logout", dependencies=[Depends(csrf_check)])
def logout(request: Request, user: User = Depends(web_session), db: Session = Depends(get_db)):
    s = db.get(WebSession, request.state.session.token_hash)
    if s:
        db.delete(s)
        db.commit()
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


def _req_json(r: ChildRequest) -> dict:
    return {"id": r.id, "kind": r.kind, "subject": r.subject, "minutes": r.minutes, "message": r.message or "", "status": r.status,
            "response": r.response or "", "created_at": r.created_at}


def _audit_json(a: AuditLog, with_ip: bool) -> dict:
    d = {"id": a.id, "ts": a.ts, "actor": a.actor, "action": ACTION_VI.get(a.action, a.action), "field": a.field or "",
         "old": a.old_value or "", "new": a.new_value or ""}
    if with_ip:
        d["ip"] = a.actor_ip
    return d


@router.get("/api/parent/children/{cid}/overview")
def child_overview(cid: int, request: Request, user: User = Depends(require_role("parent")), db: Session = Depends(get_db)):
    child = owned_child(db, user, cid)
    row = services.get_policy_row(db, child)
    db.commit()
    reqs = db.scalars(select(ChildRequest).where(ChildRequest.child_id == child.id).order_by(ChildRequest.id.desc()).limit(30))
    audit = db.scalars(select(AuditLog).where(AuditLog.child_id == child.id).order_by(AuditLog.id.desc()).limit(100))
    devs = db.scalars(select(Device).where(Device.child_id == child.id))
    return {"child": {"id": child.id, "name": child.name, "age": child.age}, "policy": json.loads(row.doc), "version": row.version,
            "report": services.child_report(db, child.id), "requests": [_req_json(r) for r in reqs],
            "audit": [_audit_json(a, True) for a in audit],
            "devices": [{"id": d.id, "name": d.name, "status": d.status, "enrolled_at": d.enrolled_at} for d in devs],
            "recent": [{"ts": e.ts, "text": event_vi(e)} for e in services.recent_events(db, child.id)],
            "categories": CATEGORIES, "lan_url": request.app.state.settings.public_url or str(request.base_url).rstrip("/")}


@router.get("/api/kid/overview")
def kid_overview(user: User = Depends(require_role("child_view")), db: Session = Depends(get_db)):
    child = owned_child(db, user, user.child_id or -1)
    audit = db.scalars(select(AuditLog).where(AuditLog.child_id == child.id, AuditLog.action.in_(
        ("policy_change", "request_decided", "command_ADD_TIME", "command_LOCK_NOW", "command_UNLOCK"))).order_by(AuditLog.id.desc()).limit(50))
    reqs = db.scalars(select(ChildRequest).where(ChildRequest.child_id == child.id).order_by(ChildRequest.id.desc()).limit(10))
    return {"child": {"id": child.id, "name": child.name}, "report": services.child_report(db, child.id),
            "audit": [_audit_json(a, False) for a in audit], "requests": [_req_json(r) for r in reqs]}


@router.get("/api/admin/overview")
def admin_overview(user: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(User.id))
    return {"users": [{**user_json(u), "disabled": u.disabled} for u in users],
            "stats": {"children": db.scalar(select(func.count()).select_from(Child)), "devices": db.scalar(select(func.count()).select_from(Device))}}


@router.post("/api/admin/users/{uid}/toggle", dependencies=[Depends(csrf_check)])
def admin_toggle(uid: int, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    target = db.get(User, uid)
    if not target or target.id == user.id:
        raise HTTPException(404, "Không tìm thấy.")
    target.disabled = not target.disabled
    db.commit()
    return {"disabled": target.disabled}


class LocalSetupIn(BaseModel):
    parent_name: str = Field(default="", max_length=100)
    email: str = Field(max_length=255)
    password: str = Field(max_length=200)
    child_name: str = Field(min_length=1, max_length=100)
    child_age: int = Field(default=9, ge=3, le=17)
    consent: bool = False


@router.post("/api/setup/local")
def local_setup(body: LocalSetupIn, request: Request, db: Session = Depends(get_db)):
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1"):
        raise HTTPException(403, "Chức năng này chỉ dùng được trực tiếp trên máy chủ.")
    if db.scalar(select(func.count()).select_from(User)):
        raise HTTPException(409, "Máy chủ này đã được thiết lập. Hãy đăng nhập vào bảng điều khiển.")
    email = body.email.strip().lower()
    if login_problem(email):
        raise HTTPException(422, login_problem(email))
    if password_problem(body.password):
        raise HTTPException(422, password_problem(body.password))
    if not body.consent:
        raise HTTPException(422, "Cần xác nhận bạn là cha/mẹ hoặc người giám hộ và đồng ý trước khi cài đặt.")
    parent = User(email=email, display_name=body.parent_name.strip() or email.split("@")[0], pw_hash=hash_password(body.password), role="parent")
    db.add(parent)
    db.flush()
    child = Child(parent_id=parent.id, name=body.child_name.strip(), age=body.child_age)
    db.add(child)
    db.flush()
    services.get_policy_row(db, child)
    code, t = new_enroll_code(), now()
    st = request.app.state.settings
    db.add(EnrollCode(code_hash=sha256hex(code), user_id=parent.id, child_id=child.id, expires_at=t + st.enroll_ttl_min * 60, consent_at=t))
    services.audit(db, email, host, child.id, "consent_and_enroll_code", "consent", "", "đã đồng ý (cài đặt trên cùng máy)")
    db.commit()
    return {"code": code, "install_code": make_install_code(code, st.cert_fingerprint), "child_id": child.id}


@router.get("/download/OGK-Setup.exe")
def download_setup(request: Request):
    d = request.app.state.settings.data_dir
    f = (Path(d) / "downloads" / "OGK-Setup.exe") if d else None
    if not f or not f.exists():
        raise HTTPException(404, "Máy chủ chưa có bộ cài để chia sẻ. Hãy chạy OGK-Setup.exe từ máy của con.")
    return FileResponse(f, filename="OGK-Setup.exe", media_type="application/octet-stream")


@router.websocket("/ws/events")
async def web_events_ws(ws: WebSocket):
    app = ws.app
    tok = ws.query_params.get("token") or ""
    if not tok:
        auth = ws.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
    if not tok:
        tok = ws.cookies.get(SESSION_COOKIE) or ""

    def _auth_user():
        if not tok:
            return None
        with app.state.SessionLocal() as db:
            sess = db.get(WebSession, sha256hex(tok))
            if not sess or sess.expires_at < now():
                return None
            u = db.get(User, sess.user_id)
            if not u or u.disabled:
                return None
            return (u.id, u.role, u.child_id)

    info = await run_in_threadpool(_auth_user)
    if not info:
        await ws.close(code=4401)
        return
    uid, role, cid = info
    parent_id = uid if role == "parent" else None
    child_id = cid if role == "child_view" else None
    await ws.accept()
    hub = getattr(app.state, "parent_hub", None)
    if hub is not None:
        await hub.connect(ws, parent_id=parent_id, child_id=child_id)
    try:
        await ws.send_json({"type": "connected", "ts": now()})
        while True:
            msg = await asyncio.wait_for(ws.receive_json(), timeout=75)
            if isinstance(msg, dict) and msg.get("ping"):
                await ws.send_json({"type": "pong", "ts": now()})
    except (WebSocketDisconnect, RuntimeError, ValueError, asyncio.TimeoutError):
        pass
    finally:
        if hub is not None:
            hub.disconnect(ws, parent_id=parent_id, child_id=child_id)
````

## File: server/services.py
````python
"""Nghiệp vụ: chính sách, nhật ký kiểm toán, lệnh khẩn, báo cáo, lưu trữ 90 ngày."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from common.schema import CATEGORIES, COMMAND_ACTIONS, DEFAULT_APP_GROUPS, friendly_app_name
from common.signing import sign

from .models import (AuditLog, Child, ChildRequest, ChildTask, Command, DailyUsage, Device, EnrollCode, Event,
                     PolicyRow, User, WebSession, now)

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[^\\/:*?\"<>|]{1,80}$")
GROUPS = tuple(CATEGORIES)
DAYS_VI = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"]
CMD_TTL = {"LOCK_NOW": 600, "UNLOCK": 600, "ADD_TIME": 86400, "WIPE_LOCAL": 7 * 86400, "POLICY_UPDATED": 600}

DOMAIN_FRIENDLY_LABELS = {
    "khanacademy.org": "Khan Academy (Học trực tuyến)",
    "scratch.mit.edu": "Scratch (Lập trình cho bé)",
    "code.org": "Code.org (Học lập trình)",
    "duolingo.com": "Duolingo (Học ngoại ngữ)",
    "wikipedia.org": "Wikipedia (Bách khoa toàn thư)",
    "olm.vn": "OLM (Học & luyện tập)",
    "hocmai.vn": "Hocmai (Học trực tuyến)",
    "vnedu.vn": "vnEdu (Cổng học tập & sổ liên lạc)",
    "youtube.com": "YouTube (Video)",
    "youtu.be": "YouTube (Video)",
    "youtubekids.com": "YouTube Kids (Video thiếu nhi)",
    "tiktok.com": "TikTok (Video ngắn)",
    "facebook.com": "Facebook (Mạng xã hội)",
    "fb.com": "Facebook (Mạng xã hội)",
    "roblox.com": "Roblox (Trò chơi)",
    "minecraft.net": "Minecraft (Trò chơi)",
    "poki.com": "Poki (Trò chơi web)",
    "zingmp3.vn": "Zing MP3 (Nghe nhạc)",
    "nhaccuatui.com": "Nhaccuatui (Nghe nhạc)",
    "vnexpress.net": "VnExpress (Báo đọc)",
    "tuoitre.vn": "Tuổi Trẻ (Báo đọc)",
}


def _display_subject(subject: str, etype: str = "") -> str:
    s = (subject or "").strip()
    if not s:
        return s
    if etype in ("app_start", "app_stop", "blocked_app") or s.lower().endswith(".exe"):
        return friendly_app_name(s)
    low = s.lower()
    if low in DOMAIN_FRIENDLY_LABELS:
        return DOMAIN_FRIENDLY_LABELS[low]
    return low


# ---------------------------------------------------------------- chính sách
def default_policy(child: Child) -> dict:
    young = child.age <= 11
    wd = [1 if 12 <= s < 42 else 0 for s in range(48)]
    we = [1 if 14 <= s < 43 else 0 for s in range(48)]
    blocked = ["social", "inappropriate"] if young else ["inappropriate"]
    return {
        "tz_offset_min": 420,
        "quota": {"weekday_min": 90, "weekend_min": 120},
        "schedule": [list(wd) for _ in range(5)] + [list(we) for _ in range(2)],
        "idle_seconds": 300, "grace_seconds": 60, "warn_minutes": [10, 5, 1],
        "group_budgets_min": {"game": 45, "entertainment": 60} if young else {"game": 60, "social": 45},
        "apps": {"mode": "blocklist", "blocked": [], "allowed": []},
        "domains": {"blocked": [], "allowed": [], "blocked_categories": list(blocked),
                    "block_doh": True, "safesearch": True},
        "learn_to_play": {"enabled": True, "earn_ratio": 0.25, "daily_cap_min": 30},
        "failsafe": {"stale_after_days": 7},
        "meta": {"system_categories": list(blocked), "profile": "6-11" if young else "12+"},
    }


def _int(v, lo, hi, label):
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise ValueError(f"{label} phải là số nguyên.")
    if not lo <= v <= hi:
        raise ValueError(f"{label} phải nằm trong khoảng {lo}–{hi}.")
    return v


def _domains(lst, label):
    out = []
    for raw in lst or []:
        d = str(raw).strip().lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not d:
            continue
        if "://" in d or any(ch in d for ch in ("/", "?", "#", ":")):
            raise ValueError(f"{label}: '{raw}' không phải tên miền hợp lệ (không nhập URL đầy đủ).")
        if not DOMAIN_RE.match(d):
            raise ValueError(f"{label}: '{raw}' không phải tên miền hợp lệ (không nhập URL đầy đủ).")
        if d not in out:
            out.append(d)
    return out


def validate_policy_update(cur: dict, data: dict) -> dict:
    new = json.loads(json.dumps(cur))
    if "quota" in data:
        q = data["quota"] or {}
        new["quota"] = {"weekday_min": _int(q.get("weekday_min", cur["quota"]["weekday_min"]), 0, 1440, "Hạn mức ngày thường"),
                        "weekend_min": _int(q.get("weekend_min", cur["quota"]["weekend_min"]), 0, 1440, "Hạn mức cuối tuần")}
    if "schedule" in data:
        s = data["schedule"]
        if not (isinstance(s, list) and len(s) == 7 and all(isinstance(r, list) and len(r) == 48 for r in s)):
            raise ValueError("Lịch tuần phải là ma trận 7×48.")
        new["schedule"] = [[1 if int(x) else 0 for x in r] for r in s]
    if "group_budgets_min" in data:
        gb = {}
        for g, v in (data["group_budgets_min"] or {}).items():
            if g not in GROUPS:
                raise ValueError(f"Nhóm '{g}' không tồn tại.")
            if v in (None, ""):
                continue
            gb[g] = _int(v, 0, 1440, f"Ngân sách nhóm {CATEGORIES[g]}")
        new["group_budgets_min"] = gb
    if "apps" in data:
        a = data["apps"] or {}
        mode = a.get("mode", cur["apps"]["mode"])
        if mode not in ("blocklist", "allowlist"):
            raise ValueError("Chế độ ứng dụng không hợp lệ.")

        def entries(lst, label):
            out = []
            for e in lst or []:
                name = (e.get("name") or "").strip().lower()
                sha = (e.get("sha256") or "").strip().lower()
                grp = e.get("group") or DEFAULT_APP_GROUPS.get(name)
                if not name and not sha:
                    continue
                if name and not NAME_RE.match(name):
                    raise ValueError(f"{label}: tên tiến trình '{name}' không hợp lệ.")
                if sha and not SHA_RE.match(sha):
                    raise ValueError(f"{label}: SHA-256 của '{name or sha[:8]}' phải gồm 64 ký tự hex.")
                if grp and grp not in GROUPS:
                    raise ValueError(f"{label}: nhóm '{grp}' không hợp lệ.")
                out.append({k: v for k, v in (("name", name), ("sha256", sha), ("group", grp)) if v})
            return out
        new["apps"] = {"mode": mode, "blocked": entries(a.get("blocked", cur["apps"]["blocked"]), "Ứng dụng bị chặn"),
                       "allowed": entries(a.get("allowed", cur["apps"]["allowed"]), "Ứng dụng được phép")}
    if "domains" in data:
        d = data["domains"] or {}
        cats = d.get("blocked_categories", cur["domains"]["blocked_categories"])
        if any(c not in GROUPS for c in cats):
            raise ValueError("Nhóm tên miền không hợp lệ.")
        new["domains"] = {"blocked": _domains(d.get("blocked", cur["domains"]["blocked"]), "Tên miền chặn"),
                          "allowed": _domains(d.get("allowed", cur["domains"]["allowed"]), "Tên miền cho phép"),
                          "blocked_categories": list(dict.fromkeys(cats)),
                          "block_doh": bool(d.get("block_doh", cur["domains"]["block_doh"])),
                          "safesearch": bool(d.get("safesearch", cur["domains"]["safesearch"]))}
        if set(new["domains"]["blocked_categories"]) != set(cur["domains"]["blocked_categories"]):
            new["meta"]["system_categories"] = []
    if "learn_to_play" in data:
        l = data["learn_to_play"] or {}
        try:
            ratio = float(l.get("earn_ratio", cur["learn_to_play"]["earn_ratio"]))
        except (TypeError, ValueError):
            raise ValueError("Tỉ lệ đổi giờ phải là số.")
        if not 0 <= ratio <= 2:
            raise ValueError("Tỉ lệ đổi giờ phải trong khoảng 0–2.")
        new["learn_to_play"] = {"enabled": bool(l.get("enabled", cur["learn_to_play"]["enabled"])), "earn_ratio": ratio,
                                "daily_cap_min": _int(l.get("daily_cap_min", cur["learn_to_play"]["daily_cap_min"]), 0, 600, "Trần đổi giờ")}
    if "failsafe" in data:
        new["failsafe"] = {"stale_after_days": _int((data["failsafe"] or {}).get("stale_after_days", cur["failsafe"]["stale_after_days"]), 1, 90, "Số ngày mất kết nối")}
    return new


def _flatten(d, prefix=""):
    out = {}
    for k, v in d.items():
        if k == "meta":
            continue
        if isinstance(v, dict):
            out.update(_flatten(v, f"{prefix}{k}."))
        else:
            out[f"{prefix}{k}"] = v
    return out


def _fmt(key, v):
    if key == "schedule":
        return " | ".join("".join(str(x) for x in r) for r in v)
    return json.dumps(v, ensure_ascii=False)


def get_policy_row(db: Session, child: Child) -> PolicyRow:
    row = db.get(PolicyRow, child.id)
    if row is None:
        row = PolicyRow(child_id=child.id, version=1, doc=json.dumps(default_policy(child)), updated_at=now(), updated_by="system")
        db.add(row)
        db.flush()
    return row


def save_policy(app, db: Session, child: Child, new_doc: dict, actor: str, ip: str) -> PolicyRow:
    row = get_policy_row(db, child)
    cur = json.loads(row.doc)
    old_f, new_f = _flatten(cur), _flatten(new_doc)
    changed = [k for k in sorted(set(old_f) | set(new_f)) if old_f.get(k) != new_f.get(k)]
    if not changed:
        return row
    for k in changed:
        audit(db, actor, ip, child.id, "policy_change", k, _fmt(k.split(".")[0], old_f.get(k)), _fmt(k.split(".")[0], new_f.get(k)))
    row.doc = json.dumps(new_doc)
    row.version += 1
    row.updated_at, row.updated_by = now(), actor
    db.flush()
    for dev in active_devices(db, child.id):
        create_command(app, db, dev, "POLICY_UPDATED", 0, actor)
    return row


def policy_envelope(app, db: Session, device: Device) -> dict:
    child = db.get(Child, device.child_id)
    row = get_policy_row(db, child)
    doc = json.loads(row.doc)
    cdb = app.state.categories
    doc.update(version=row.version, child_id=child.id, device_id=device.id, issued_at=now(),
               set_by=db.get(User, child.parent_id).display_name or "Phụ huynh",
               categories=cdb.map, doh_domains=cdb.doh, app_groups=DEFAULT_APP_GROUPS)
    return {"policy": doc, "sig": sign(doc, device.policy_key)}


# ---------------------------------------------------------------- kiểm toán / thiết bị / lệnh
def audit(db: Session, actor: str, ip: str, child_id, action: str, field: str = "", old: str = "", new: str = ""):
    db.add(AuditLog(ts=now(), actor=actor, actor_ip=ip, child_id=child_id, action=action, field=field, old_value=old, new_value=new))


def active_devices(db: Session, child_id: int) -> list[Device]:
    return list(db.scalars(select(Device).where(Device.child_id == child_id, Device.status == "active")))


def is_online(app, dev: Device) -> bool:
    return app.state.manager.is_connected(dev.id) or (now() - dev.last_seen) <= app.state.settings.online_window_sec


STATE_CMDS = ("LOCK_NOW", "UNLOCK")


def create_command(app, db: Session, device: Device, action: str, minutes: int, actor: str) -> Command:
    assert action in COMMAND_ACTIONS
    if action in STATE_CMDS:
        db.execute(update(Command).where(Command.device_id == device.id, Command.action.in_(STATE_CMDS),
                                         Command.status != "acked").values(status="acked", acked_at=now()))
    cmd = Command(device_id=device.id, action=action, minutes=minutes, created_by=actor, created_at=now())
    db.add(cmd)
    db.flush()
    frame = command_frame(cmd)
    db.commit()
    cmd.delivered = False
    if app.state.manager.push(device.id, frame):
        cmd.delivered = True
        db.execute(update(Command).where(Command.id == frame["id"], Command.status == "pending").values(status="sent"))
        db.commit()
    return cmd


def command_frame(cmd: Command) -> dict:
    return {"id": cmd.id, "action": cmd.action, "minutes": cmd.minutes}


def pending_commands(db: Session, device: Device) -> list[Command]:
    cutoff = now()
    rows = db.scalars(select(Command).where(Command.device_id == device.id, Command.status != "acked").order_by(Command.id))
    return [c for c in rows if cutoff - c.created_at <= CMD_TTL.get(c.action, 600)]


def wipe_child_data(app, db: Session, child: Child, actor: str, ip: str):
    db.execute(delete(Event).where(Event.child_id == child.id))
    db.execute(delete(DailyUsage).where(DailyUsage.child_id == child.id))
    db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id))
    audit(db, actor, ip, child.id, "wipe_child_data", "events,usage,requests", "", "deleted")
    db.commit()
    for dev in active_devices(db, child.id):
        create_command(app, db, dev, "WIPE_LOCAL", 0, actor)


def delete_child(app, db: Session, child: Child, actor: str, ip: str):
    cid, name = child.id, child.name
    dev_ids = list(db.scalars(select(Device.id).where(Device.child_id == cid)))
    for did in dev_ids:
        app.state.manager.kick(did, [{"action": "WIPE_LOCAL", "minutes": 0}])
    if dev_ids:
        db.execute(delete(Command).where(Command.device_id.in_(dev_ids)))
    db.execute(delete(Event).where(Event.child_id == cid))
    db.execute(delete(DailyUsage).where(DailyUsage.child_id == cid))
    db.execute(delete(ChildRequest).where(ChildRequest.child_id == cid))
    db.execute(delete(ChildTask).where(ChildTask.child_id == cid))
    db.execute(delete(EnrollCode).where(EnrollCode.child_id == cid))
    db.execute(delete(AuditLog).where(AuditLog.child_id == cid))
    db.execute(delete(PolicyRow).where(PolicyRow.child_id == cid))
    viewer_ids = list(db.scalars(select(User.id).where(User.child_id == cid, User.role == "child_view")))
    if viewer_ids:
        db.execute(delete(WebSession).where(WebSession.user_id.in_(viewer_ids)))
        db.execute(delete(User).where(User.id.in_(viewer_ids)))
    if dev_ids:
        db.execute(delete(Device).where(Device.id.in_(dev_ids)))
    db.execute(delete(Child).where(Child.id == cid))
    audit(db, actor, ip, None, "child_deleted", "child", name, "đã xóa hồ sơ")
    db.commit()


# ---------------------------------------------------------------- báo cáo
def local_today(tz_min: int = 420) -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=tz_min)


def usage_by_day(db: Session, child_id: int, days: int = 7, tz_min: int = 420) -> list[dict]:
    today = local_today(tz_min).date()
    want = [(today - timedelta(days=i)) for i in range(days - 1, -1, -1)]
    rows = db.execute(select(DailyUsage.day, func.sum(DailyUsage.seconds)).where(
        DailyUsage.child_id == child_id, DailyUsage.day >= want[0].isoformat()).group_by(DailyUsage.day)).all()
    m = {d: int(s or 0) for d, s in rows}
    return [{"day": d.isoformat(), "label": ["T2", "T3", "T4", "T5", "T6", "T7", "CN"][d.weekday()], "seconds": m.get(d.isoformat(), 0)} for d in want]


def top_subjects(db: Session, child_id: int, etype: str, days: int = 7, limit: int = 10) -> list[dict]:
    since = now() - days * 86400
    rows = db.execute(select(Event.subject, func.sum(Event.duration_sec), func.count()).where(
        Event.child_id == child_id, Event.type == etype, Event.ts >= since).group_by(Event.subject)
        .order_by(func.sum(Event.duration_sec).desc(), func.count().desc()).limit(limit * 2)).all()
    merged: dict[str, dict] = {}
    for raw_s, d, c in rows:
        disp = _display_subject(raw_s, etype)
        if disp not in merged:
            merged[disp] = {"subject": disp, "raw_subject": raw_s, "seconds": 0, "count": 0}
        merged[disp]["seconds"] += int(d or 0)
        merged[disp]["count"] += int(c or 0)
    return sorted(merged.values(), key=lambda x: (-x["seconds"], -x["count"]))[:limit]


def blocked_summary(db: Session, child_id: int, days: int = 7) -> dict:
    since = now() - days * 86400
    out = {}
    for t in ("blocked_app", "blocked_domain"):
        out[t] = db.scalar(select(func.count()).select_from(Event).where(Event.child_id == child_id, Event.type == t, Event.ts >= since)) or 0
    out["top"] = top_subjects_blocked(db, child_id, since)
    return out


def top_subjects_blocked(db: Session, child_id: int, since: int, limit: int = 5):
    rows = db.execute(select(Event.subject, Event.type, func.count()).where(
        Event.child_id == child_id, Event.type.in_(("blocked_app", "blocked_domain")),
        Event.ts >= since).group_by(Event.subject, Event.type).order_by(func.count().desc()).limit(limit * 2)).all()
    merged: dict[str, dict] = {}
    for raw_s, etype, c in rows:
        disp = _display_subject(raw_s, etype)
        if disp not in merged:
            merged[disp] = {"subject": disp, "raw_subject": raw_s, "count": 0}
        merged[disp]["count"] += int(c or 0)
    return sorted(merged.values(), key=lambda x: -x["count"])[:limit]


def recent_events(db: Session, child_id: int, limit: int = 20) -> list[Event]:
    types = ("quota_warning", "locked", "override_granted", "unlock_request")
    return list(db.scalars(select(Event).where(Event.child_id == child_id, Event.type.in_(types)).order_by(Event.ts.desc(), Event.id.desc()).limit(limit)))


def garden_today(db: Session, child_id: int, tz_min: int = 420) -> dict:
    day = local_today(tz_min).date().isoformat()
    total, groups = 0, {}
    for du in db.scalars(select(DailyUsage).where(DailyUsage.child_id == child_id, DailyUsage.day == day)):
        total += int(du.seconds or 0)
        try:
            for g, v in json.loads(du.groups or "{}").items():
                groups[g] = groups.get(g, 0) + int(v)
        except (ValueError, TypeError, AttributeError):
            pass
    return {"total_sec": total, "education_sec": groups.get("education", 0),
            "play_sec": groups.get("game", 0) + groups.get("entertainment", 0) + groups.get("social", 0)}


def child_report(db: Session, child_id: int, days: int = 7) -> dict:
    return {"usage": usage_by_day(db, child_id, days), "apps": top_subjects(db, child_id, "app_stop", days),
            "domains": top_subjects(db, child_id, "domain_query", days), "blocked": blocked_summary(db, child_id, days),
            "garden": garden_today(db, child_id)}


# ---------------------------------------------------------------- lưu trữ 90 ngày
def purge_old(db: Session, settings) -> dict:
    t = now()
    cut = t - settings.retention_days * 86400
    day_cut = (local_today().date() - timedelta(days=settings.retention_days)).isoformat()
    res = {
        "events": db.execute(delete(Event).where(Event.ts < cut)).rowcount,
        "usage": db.execute(delete(DailyUsage).where(DailyUsage.day < day_cut)).rowcount,
        "requests": db.execute(delete(ChildRequest).where(ChildRequest.created_at < cut)).rowcount,
        "tasks": db.execute(delete(ChildTask).where(ChildTask.created_at < cut)).rowcount,
        "audit": db.execute(delete(AuditLog).where(AuditLog.ts < t - settings.audit_retention_days * 86400)).rowcount,
        "sessions": db.execute(delete(WebSession).where(WebSession.expires_at < t)).rowcount,
        "codes": db.execute(delete(EnrollCode).where(EnrollCode.expires_at < t - 86400)).rowcount,
        "commands": db.execute(delete(Command).where(Command.created_at < cut)).rowcount,
    }
    db.commit()
    return res
````

## File: agent/engine.py
````python
"""Engine: điều phối toàn bộ Agent (đếm giờ, cưỡng chế, DNS, tiến trình, đồng bộ, IPC).
Chạy trong Windows Service (LocalSystem); cũng chạy được ở chế độ console để phát triển/kiểm thử."""
from __future__ import annotations

import json
import logging
import math
import threading
import time
from collections import deque
from urllib.parse import urlparse

from common.schema import BROWSER_PROCESSES, CATEGORIES, friendly_app_name, is_valid_subject, second_level_domain
from common.signing import verify

from .classifier import DomainFilter
from .clock import TrustedClock
from .config import VERSION, AgentConfig
from .dns_proxy import DnsProxy
from .ipc import IpcServer, load_or_create_token
from .policy_engine import Decision, Enforcer, Policy, UsageAccountant, local_dt
from .process_guard import ProcessGuard
from .store import AgentStore
from .sync_client import AuthLost, Offline

log = logging.getLogger("ogk")
IGNORED_APPS = {"explorer.exe", "searchhost.exe", "lockapp.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
                "pythonw.exe", "ogk.exe", "ogk-tray.exe", "applicationframehost.exe", "textinputhost.exe"}
DOMAIN_WINDOW = 120.0         # giây: hai truy vấn cùng tên miền cách nhau < 120s được coi là đang xem liên tục
BROWSER_ACTIVE_WINDOW = 90.0  # giây: duy trì đếm tên miền gần nhất khi trình duyệt vẫn đang ở tiền cảnh & có thao tác
RESTORE_BREAK = 300.0         # nghỉ >= 5 phút thì tính lại thời gian dùng liên tục
EYE_BREAK = 3600.0
MANUAL_LOCK_MIN = 60          # phút: "Khóa ngay" tự mở sau thời gian này để máy không bao giờ bị kẹt khóa


class Engine:
    def __init__(self, cfg: AgentConfig, store: AgentStore | None = None, platform=None, clock=None, mono=time.monotonic,
                 server=None, policy_key: bytes | None = None, process_source=None, killer=None):
        from .winapi import get_platform
        self.cfg, self.mono, self.server, self.policy_key = cfg, mono, server, policy_key
        self.store = store or AgentStore(cfg.db_path)
        if cfg.device_id and self.store.kv_get("cmd_device_id") != cfg.device_id:
            self.store.reset_commands()
            self.store.kv_set("cmd_device_id", cfg.device_id)
        self.platform = platform or get_platform()
        self.clock = clock or TrustedClock(self.store, mono=mono)
        self.lock = threading.RLock()
        self.policy: Policy | None = None
        self.acc = UsageAccountant(self.store, mono)
        self.enforcer = Enforcer(mono)
        self.decision = Decision()
        self.enrolled = bool(cfg.device_id)
        self.online = False
        self.notes: deque = deque(maxlen=100)
        self._nid = 0
        self._rl: dict = {}
        self.telemetry = {"ts": None, "idle": 0.0, "locked": False, "fg": None}
        self._ui_missing_since = None
        self._last_tray_launch = -1e9
        self.suspended = False
        self.applies = True
        self._last_active = -1e9
        self._dom_groups: dict = {}
        self._dom_last: dict = {}
        self._dom_agg: dict = {}
        self._active_dom: str | None = None
        self._active_dom_ts: float = -1e9
        self._app_cur, self._app_seg = None, 0.0
        self._cont, self._inactive, self._eye_t = 0.0, 0.0, 0.0
        self._last_flush = self._last_slow = mono()
        self._pruned_day = None
        self._stop, self._wake = threading.Event(), threading.Event()
        self._threads: list = []
        host = urlparse(cfg.server_url).hostname if cfg.server_url else None
        self.domain_filter = DomainFilter(lambda: self.policy, self.group_exhausted, self.is_stale,
                                          extra_exempt={host} if host else set(), suspended=lambda: self.suspended or not self.applies)
        kw = {k: v for k, v in (("source", process_source), ("killer", killer)) if v}
        self.guard = ProcessGuard(lambda: self.policy, self.group_exhausted, lambda: self.suspended or not self.applies, **kw)
        self.dns = DnsProxy(self.domain_filter, cfg.upstream_dns, cfg.dns_host, cfg.dns_port, lambda: self.policy,
                            self._on_dns_block, self._on_dns_query)
        self.ipc: IpcServer | None = None
        self.ws = None
        self._dns_state = cfg.home / "run" / "dns_prev.json"

    # ================================================================= tiện ích
    def _parts(self):
        tz = self.policy.tz if self.policy else 420
        dt = local_dt(self.clock.now(), tz)
        return dt, dt.date().isoformat()

    def event(self, type_, subject="", duration=0):
        if subject and not is_valid_subject(subject):
            subject = subject.replace("/", "_").replace("?", "_")[:120]
        self.store.add_event(type_, subject, duration, self.policy.version if self.policy else 0, int(self.clock.now()))

    def notify(self, kind, title, body, **extra):
        with self.lock:
            self._nid += 1
            self.notes.append({"id": self._nid, "kind": kind, "title": title, "body": body, "ts": time.time(), **extra})

    def _rate_ok(self, key, secs) -> bool:
        now = self.mono()
        if now - self._rl.get(key, -1e9) < secs:
            return False
        self._rl[key] = now
        return True

    def _group_bonus_sec(self, day: str, g: str) -> float:
        return self.acc.get(day, f"gbonus:{g}") + self.acc.get(day, "gbonus")

    def group_exhausted(self, g) -> bool:
        p = self.policy
        if not p or g not in p.group_budget:
            return False
        _, day = self._parts()
        return self.acc.get(day, f"g:{g}") >= p.group_budget[g] + self._group_bonus_sec(day, g)

    def is_stale(self) -> bool:
        if not self.policy:
            return False
        last = float(self.store.kv_get("last_sync", 0) or 0)
        return last > 0 and self.clock.now() - last > self.policy.stale_days * 86400

    # ================================================================= chính sách
    def load_cached_policy(self):
        raw = self.store.kv_get("policy_env")
        if raw and self.policy_key:
            env = json.loads(raw)
            if verify(env["policy"], env["sig"], self.policy_key):
                self.policy = Policy(env["policy"])

    def apply_envelope(self, env: dict) -> bool:
        """Từ chối chính sách sai chữ ký, sai thiết bị hoặc phiên bản cũ hơn (chống phát lại)."""
        with self.lock:
            doc = env.get("policy", {})
            if not self.policy_key or not verify(doc, env.get("sig", ""), self.policy_key):
                self.notify("integrity", "Chính sách không hợp lệ", "Máy từ chối một chính sách có chữ ký sai và tiếp tục dùng bản trước.")
                log.warning("policy signature rejected")
                return False
            if doc.get("device_id") != self.cfg.device_id or (self.policy and doc["version"] < self.policy.version):
                return False
            self.store.kv_set("policy_env", json.dumps(env))
            self.policy = Policy(doc)
            self.dns.flush_cache()
            if getattr(self, "_dns6", None):
                self._dns6.flush_cache()
            self.platform.flush_dns()
            self._wake.set()
            self.notify("policy", "Luật mới đã được áp dụng", f"Phiên bản luật {self.policy.version}. Bạn có thể xem ai đã đổi gì trong mục “Nhật ký luật”.")
            return True

    # ================================================================= vòng lặp chính
    def tick(self):
        with self.lock:
            mono = self.mono()
            self._check_clock()
            self.applies = self._user_is_monitored()
            ui_ok = self._ui_state()
            self.suspended = (not ui_ok) and self._ui_missing_since is not None and mono - self._ui_missing_since > self.cfg.ui_grace_sec
            dt_local, day = self._parts()
            active = self._user_active() and self.decision.state != "locked"
            fg = self._foreground() if active else None
            groups = self._active_groups(active, fg, mono)
            dt = self.acc.tick(day, active, groups)
            if active:
                self._last_active = mono
            self._track(day, active, fg, dt, mono)
            self._enforce(day, dt_local)
            if self.enrolled and not self.suspended:
                self._scan_processes()
                if self.cfg.block_taskmgr and self.applies and self._rate_ok("taskmgr_pol", 15):
                    self.platform.set_taskmgr_policy(True, self.platform.active_user())
                elif (not self.applies or not self.cfg.block_taskmgr) and self._rate_ok("taskmgr_pol", 15):
                    self.platform.set_taskmgr_policy(False)
            self._housekeeping(mono, day)

    def _check_clock(self):
        d = self.clock.check_tamper()
        if d is not None:
            self.event("quota_warning", f"clock_tamper:{int(d)}s")
            self.notify("clock", "Đồng hồ máy bị chỉnh lệch",
                        f"Đồng hồ Windows lệch khoảng {abs(int(d)) // 60} phút. Thời gian dùng máy vẫn được tính bằng đồng hồ phần cứng nên chỉnh giờ không có tác dụng.")

    def _fresh_tel(self) -> bool:
        return self.telemetry["ts"] is not None and self.mono() - self.telemetry["ts"] < 10

    def _user_is_monitored(self) -> bool:
        users = {u.split("\\")[-1].lower() for u in self.cfg.monitored_users}
        return not users or self.platform.active_user().split("\\")[-1].lower() in users

    def _ui_state(self) -> bool:
        if not self.applies or not self.cfg.require_tray or not self.platform.has_user_session():
            self._ui_missing_since = None
            return True
        if self._fresh_tel():
            if self._ui_missing_since is not None:
                self.notify("resumed", "Open Guardian Kids đã hoạt động trở lại", "Biểu tượng khay đã hiển thị lại.")
            self._ui_missing_since = None
            return True
        now = self.mono()
        if self._ui_missing_since is None:
            self._ui_missing_since = now
        if now - self._last_tray_launch > 10:
            self._last_tray_launch = now
            self.platform.launch_tray()
        return False

    def _user_active(self) -> bool:
        if not self.applies or not self.platform.has_user_session():
            return False
        if self._fresh_tel():
            locked, idle = self.telemetry["locked"], self.telemetry["idle"]
        elif self.cfg.require_tray:
            locked, idle = False, 0.0
        else:
            locked, idle = self.platform.session_locked(), self.platform.idle_seconds()
        limit = self.policy.idle_seconds if self.policy else 300
        return (not locked) and idle < limit

    def _foreground(self):
        fg = self.telemetry["fg"] if self._fresh_tel() else (None if self.cfg.require_tray else self.platform.foreground_process())
        return fg

    def _active_groups(self, active, fg, mono) -> set:
        if not active or not self.policy:
            return set()
        g = set()
        if fg:
            grp = self.policy.app_group(fg)
            if grp:
                g.add(grp)
        g |= {c for c, t in self._dom_groups.items() if mono - t < DOMAIN_WINDOW}
        return g

    def _track(self, day, active, fg, dt, mono=None):
        mono = self.mono() if mono is None else mono
        name = fg if (active and fg and fg not in IGNORED_APPS) else None
        if name != self._app_cur:
            self._flush_app()
            self._app_cur = name
            if name:
                self.event("app_start", name)
        if name and dt:
            self._app_seg += dt
            self.acc.add(day, f"app:{name}", dt)

        # Kết hợp tín hiệu DNS với ngữ cảnh trình duyệt đang ở tiền cảnh để tính thời lượng web chính xác hơn
        if active and dt and fg and fg.lower() in BROWSER_PROCESSES:
            if self._active_dom and (mono - self._active_dom_ts) <= BROWSER_ACTIVE_WINDOW:
                agg = self._dom_agg.setdefault(self._active_dom, [0.0, 0])
                agg[0] += dt
                self.acc.add(day, f"dom:{self._active_dom}", dt)
                self._dom_last[self._active_dom] = mono

        if active:
            self._cont += dt
            self._inactive = 0.0
            if self._cont - self._eye_t >= EYE_BREAK:
                self._eye_t = self._cont
                self.notify("eye_break", "Nghỉ mắt một chút nhé", "Em đã dùng máy liên tục 60 phút. Hãy nhìn ra xa 20 giây và đứng dậy vận động.")
        else:
            self._inactive += max(0.0, self.cfg.tick_interval)
            if self._inactive >= RESTORE_BREAK:
                self._cont = self._eye_t = 0.0

    def _flush_app(self):
        if self._app_cur and self._app_seg >= 1:
            self.event("app_stop", self._app_cur, int(self._app_seg))
        self._app_seg = 0.0

    def _flush_domains(self):
        for sld, (sec, cnt) in list(self._dom_agg.items()):
            if cnt or sec >= 1:
                self.event("domain_query", sld, int(sec))
        self._dom_agg.clear()

    # ----------------------------------------------------------------- cưỡng chế thời gian
    def _enforce(self, day, dt_local):
        if not (self.policy and self.enrolled) or self.suspended or not self.applies:
            prev, self.decision = self.decision, Decision(state="suspended" if self.suspended else "ok")
            return
        manual = float(self.store.kv_get("manual_lock_until", "0") or 0) > self.clock.now()
        prev = self.decision
        ov_left = float(self.store.kv_get("unlock_override_until", "0") or 0) - self.clock.now()
        if not manual and ov_left > 0:
            self.enforcer.reset("ok")
            limit = self.policy.limit_sec(dt_local.weekday()) + self.acc.get(day, "bonus")
            self.decision = Decision(state="ok", remaining_sec=ov_left, limit_sec=limit)
            return
        dec = self.enforcer.evaluate(self.policy, dt_local, self.acc.get(day, "total"), self.acc.get(day, "bonus"), manual)
        self.decision = dec
        for _ in dec.warnings:
            mins = max(1, math.ceil(dec.remaining_sec / 60))
            self.event("quota_warning", f"{mins}min")
            self.notify("warning", "Sắp hết giờ", f"Còn khoảng {mins} phút. Hãy lưu bài và chuẩn bị nghỉ nhé.", remaining_sec=int(dec.remaining_sec))
        if dec.state == "grace" and prev.state != "grace":
            self.event("quota_warning", f"grace_{self.policy.grace}s")
            self.notify("grace", "Hết giờ rồi!", f"Em có {self.policy.grace} giây để lưu bài trước khi máy khóa.",
                        grace_sec=self.policy.grace, reason=dec.reason, can_request=True)
        if dec.state == "locked":
            if prev.state != "locked":
                self.event("locked", dec.reason or "quota")
                self.notify("locked", "Máy đang khóa", self._lock_text(dec.reason), reason=dec.reason, can_request=True,
                            emergency="Cần giúp đỡ khẩn cấp? Gọi Tổng đài quốc gia bảo vệ trẻ em 111 hoặc nhờ người lớn.")
                if self.platform.has_user_session():
                    self.platform.lock_session()

    @staticmethod
    def _lock_text(reason):
        return {"manual": "Bố mẹ đã khóa máy. Em có thể nhắn xin thêm giờ.",
                "schedule": "Hiện đang ngoài khung giờ dùng máy do bố mẹ đặt trong lịch tuần.",
                }.get(reason, "Hôm nay em đã dùng hết thời gian. Em có thể xin bố mẹ thêm giờ.")

    def enforce_now(self):
        with self.lock:
            dt_local, day = self._parts()
            self._enforce(day, dt_local)

    # ----------------------------------------------------------------- tiến trình & DNS
    def _scan_processes(self):
        for v in self.guard.scan():
            label = CATEGORIES.get(v.group or "", None)
            disp = v.display_name or friendly_app_name(v.name)
            if v.reason == "allowlist":
                why, by = "Chỉ các ứng dụng trong danh sách cho phép mới được mở.", f"Phụ huynh ({self.policy.set_by})"
            elif v.reason == "group_budget":
                why, by = f"Em đã dùng hết ngân sách hôm nay của nhóm “{label or v.group}”.", f"Phụ huynh ({self.policy.set_by})"
            else:
                why, by = "Ứng dụng này nằm trong danh sách chặn.", f"Phụ huynh ({self.policy.set_by})"
            self.event("blocked_app", v.name)
            if self._rate_ok(("app", v.name), 10):
                self.notify("blocked", "Ứng dụng đã bị đóng", why, subject=v.name, display_subject=disp,
                            category=label or "Chưa phân loại", by=by, kind_of="app", can_request=True, killed=v.killed)

    def _on_dns_block(self, v, qname):
        sld = second_level_domain(qname)
        with self.lock:
            if self._rate_ok(("dom", sld), 30):
                self.event("blocked_domain", sld)
            if self._rate_ok("popup", 8):
                self.notify("blocked", "Trang web bị chặn", v.reason, subject=sld, category=CATEGORIES.get(v.category or "", "—"),
                            by=v.by, kind_of="domain", can_request=True)

    def _on_dns_query(self, qname):
        with self.lock:
            mono = self.mono()
            sld = second_level_domain(qname)
            cat = self.policy.category_of(qname) if self.policy else "uncategorized"
            if mono - self._last_active > 60:
                return
            self._dom_groups[cat] = mono
            self._active_dom = sld
            self._active_dom_ts = mono
            agg = self._dom_agg.setdefault(sld, [0.0, 0])
            agg[1] += 1
            fg = (self._foreground() or "").lower()
            if fg not in BROWSER_PROCESSES:
                last = self._dom_last.get(sld)
                if last is not None and mono - last < DOMAIN_WINDOW:
                    agg[0] += mono - last
                    self.acc.add(self._parts()[1], f"dom:{sld}", mono - last)
            self._dom_last[sld] = mono

    def _housekeeping(self, mono, day):
        if mono - self._last_flush >= 10:
            self._last_flush = mono
            self.acc.flush()
            self.clock.persist(self.store)
        if mono - self._last_slow >= 60:
            self._last_slow = mono
            if self._app_cur:
                self._flush_app()
            self._flush_domains()
            self.store.kv_set("flush_day", day)
        if day != self._pruned_day:
            self._pruned_day = day
            from datetime import date, timedelta
            d0 = date.fromisoformat(day)
            self.store.prune_counters({(d0 - timedelta(days=i)).isoformat() for i in range(14)})

    # ================================================================= lệnh khẩn
    def handle_command(self, cmd: dict) -> bool:
        with self.lock:
            cid, act = cmd.get("id"), cmd.get("action")
            if cid is not None and self.store.command_applied(cid):
                return True
            _, day = self._parts()
            if act in ("LOCK_NOW", "UNLOCK") and cid is not None:
                last = int(self.store.kv_get("state_cmd_seq", "0") or 0)
                if int(cid) < last:
                    self.store.mark_command(cid)
                    return True
                self.store.kv_set("state_cmd_seq", int(cid))
            if act == "LOCK_NOW":
                mins = max(1, min(int(cmd.get("minutes") or MANUAL_LOCK_MIN), 240))
                self.store.kv_set("manual_lock_until", f"{self.clock.now() + mins * 60:.0f}")
                self.store.kv_set("unlock_override_until", "0")
                self.event("locked", "manual")
            elif act == "UNLOCK":
                self.store.kv_set("manual_lock_until", "0")
                self.store.kv_set("unlock_override_until", "0")
                self.enforce_now()
                if self.decision.state in ("locked", "grace") and self.decision.reason in ("quota", "schedule"):
                    mins = max(1, min(int(cmd.get("minutes") or 15), 240))
                    self.store.kv_set("unlock_override_until", f"{self.clock.now() + mins * 60:.0f}")
                    self.event("override_granted", "parent_unlock", mins * 60)
                    self.notify("bonus", "Bố mẹ đã mở khóa", f"Em được dùng máy thêm {mins} phút.")
            elif act == "ADD_TIME":
                m = max(0, min(int(cmd.get("minutes", 15)), 240))
                self.acc.add(day, "bonus", m * 60)
                if m > 0:
                    self.store.kv_set("manual_lock_until", "0")
                    cur_ov = float(self.store.kv_get("unlock_override_until", "0") or 0)
                    new_ov = self.clock.now() + m * 60
                    if new_ov > cur_ov:
                        self.store.kv_set("unlock_override_until", f"{new_ov:.0f}")
                    self.enforcer.reset("ok")
                self.event("override_granted", "parent_add_time", m * 60)
                self.notify("bonus", "Bố mẹ cộng thêm giờ", f"Em được thêm {m} phút. Máy đã sẵn sàng để em dùng!")
            elif act == "WIPE_LOCAL":
                self.flush_all()
                self.store.wipe_activity(day)
                self.acc.reload()
                self.notify("wipe", "Dữ liệu đã được xóa", "Bố mẹ đã xóa dữ liệu hoạt động của em trên máy này.")
            elif act == "POLICY_UPDATED":
                if self.server and self.enrolled:
                    threading.Thread(target=self.sync_once, name="ogk-policy-sync", daemon=True).start()
            else:
                return False
            if cid is not None:
                self.store.mark_command(cid)
            self.enforce_now()
            self._wake.set()
            return True

    def flush_all(self):
        with self.lock:
            self._flush_app()
            self._flush_domains()
            self.acc.flush()
            self.clock.persist(self.store)

    # ================================================================= học-để-chơi
    def ltp_available(self, day) -> float:
        l = self.policy.ltp if self.policy else {}
        if not l.get("enabled"):
            return 0.0
        earned = min(self.acc.get(day, "g:education") * float(l.get("earn_ratio", 0.25)), float(l.get("daily_cap_min", 30)) * 60)
        return max(0.0, earned - self.acc.get(day, "ltp_spent"))

    def exchange(self, minutes: int, target_group: str | None = None):
        with self.lock:
            _, day = self._parts()
            if not (self.policy and self.policy.ltp.get("enabled")):
                return 403, {"error": "Bố mẹ chưa bật tính năng đổi giờ học lấy giờ chơi."}
            avail = self.ltp_available(day)
            want = minutes * 60
            if minutes <= 0 or want > avail + 1e-6:
                return 409, {"error": f"Em mới tích lũy được {int(avail // 60)} phút để đổi."}
            self.acc.add(day, "ltp_spent", want)
            self.acc.add(day, "bonus", want)

            # Xác định đúng nhóm giải trí cần cộng bù thay vì cộng tràn tất cả các nhóm
            budgets = (self.policy.group_budget or {}) if self.policy else {}
            if target_group and target_group in budgets:
                chosen = [target_group]
            else:
                exhausted = [g for g in budgets if self.group_exhausted(g)]
                chosen = exhausted if exhausted else (["game"] if "game" in budgets else list(budgets.keys())[:1])
            for grp in chosen:
                self.acc.add(day, f"gbonus:{grp}", want)

            if want > 0:
                self.store.kv_set("manual_lock_until", "0")
                cur_ov = float(self.store.kv_get("unlock_override_until", "0") or 0)
                new_ov = self.clock.now() + want
                if new_ov > cur_ov:
                    self.store.kv_set("unlock_override_until", f"{new_ov:.0f}")
                self.enforcer.reset("ok")
            self.event("override_granted", "learn_to_play", want)
            self.enforce_now()
            return 200, {"ok": True, "minutes": minutes, "unlocked": self.decision.state != "locked", "groups": chosen}

    # ================================================================= đồng bộ máy chủ
    def snapshot(self) -> dict:
        with self.lock:
            _, day = self._parts()
            d = self.decision
            rem = d.remaining_sec if math.isfinite(d.remaining_sec) else 10_000_000
            return {"policy_version": self.policy.version if self.policy else 0, "day": day,
                    "used_today_sec": int(self.acc.get(day, "total")), "remaining_sec": int(max(-86400, min(rem, 10_000_000))),
                    "group_usage": {k[2:]: int(v) for k, v in self.acc.counters_view(day) if k.startswith("g:")},
                    "state": "suspended" if self.suspended else d.state, "ui_ok": not self.suspended, "agent_version": VERSION}

    def sync_once(self):
        if not self.server or not self.enrolled:
            return
        try:
            self.flush_all()
            hb = self.server.heartbeat(self.snapshot())
            self.online = True
            self.clock.sync_server(hb["server_time"])
            self.store.kv_set("last_sync", f"{self.clock.now():.0f}")
            if hb["policy_version"] != (self.policy.version if self.policy else 0):
                self.apply_envelope(self.server.get_policy())
            for c in hb.get("commands", []):
                if self.handle_command(c) and c.get("id") is not None:
                    try:
                        self.server.ack(c["id"])
                    except Offline:
                        pass
            self._flush_outbox()
            self._flush_events()
        except Offline:
            self.online = False
        except AuthLost:
            self.unenroll()
        except Exception:
            log.exception("sync failed")

    def _flush_events(self):
        while True:
            batch = self.store.pending_events(200)
            if not batch:
                return
            self.server.post_events(batch)
            self.store.delete_events([e["idem_key"] for e in batch])

    def _flush_outbox(self):
        box = json.loads(self.store.kv_get("outbox", "[]"))
        left = []
        for item in box:
            try:
                self.server.post_request(item["kind"], item["body"])
            except RuntimeError:
                continue
            except Offline:
                left.append(item)
        self.store.kv_set("outbox", json.dumps(left))

    def unenroll(self):
        with self.lock:
            if not self.enrolled:
                return
            self.enrolled, self.policy = False, None
            self.store.kv_set("policy_env", "")
            self.store.kv_set("manual_lock_until", "0")
            self.store.kv_set("unlock_override_until", "0")
            self.store.reset_commands()
            self.notify("unenrolled", "Máy không còn được quản lý", "Bố mẹ đã gỡ thiết bị này. Open Guardian Kids ngừng áp dụng luật.")
        self._restore_system()

    # ================================================================= IPC với Tray UI
    def state_view(self) -> dict:
        with self.lock:
            dt_local, day = self._parts()
            d, p = self.decision, self.policy
            total = self.acc.get(day, "total")
            edu = self.acc.get(day, "g:education")
            groups = {}
            if p:
                for g, b in p.group_budget.items():
                    groups[g] = {"label": CATEGORIES.get(g, g), "used_sec": int(self.acc.get(day, f"g:{g}")), "budget_sec": int(b + self._group_bonus_sec(day, g))}
            mood = "sleepy" if self._cont >= EYE_BREAK else ("happy" if total > 0 and edu / total >= 0.5 else "ok")
            return {"child": self.cfg.child_name, "enrolled": self.enrolled, "applies": self.applies, "state": "suspended" if self.suspended else d.state, "reason": d.reason,
                    "lock_text": self._lock_text(d.reason) if d.state == "locked" else None,
                    "manual_until": int(float(self.store.kv_get("manual_lock_until", "0") or 0)) or None,
                    "remaining_sec": int(d.remaining_sec) if math.isfinite(d.remaining_sec) else None, "limit_sec": int(d.limit_sec),
                    "used_sec": int(total), "grace_left": None if d.grace_left is None else int(d.grace_left), "online": self.online,
                    "policy_version": p.version if p else 0, "stale": self.is_stale(), "groups": groups,
                    "garden": {"mood": mood, "education_sec": int(edu), "continuous_sec": int(self._cont), "eye_break_due": self._cont >= EYE_BREAK},
                    "ltp": {"enabled": bool(p and p.ltp.get("enabled")), "available_min": int(self.ltp_available(day) // 60)}}

    def today_view(self) -> dict:
        with self.lock:
            _, day = self._parts()
            c = self.acc.counters_view(day)
            top_apps = sorted(
                ((friendly_app_name(k[4:]), int(v)) for k, v in c if k.startswith("app:") and v >= 1),
                key=lambda x: -x[1],
            )[:10]
            top_doms = sorted(
                ((k[4:], int(v)) for k, v in c if k.startswith("dom:") and v >= 1),
                key=lambda x: -x[1],
            )[:10]
            return {"day": day, "apps": top_apps, "domains": top_doms, "total_sec": int(self.acc.get(day, "total"))}

    def send_request(self, kind: str, subject: str, minutes: int, message: str):
        if kind not in ("add-time", "false-block"):
            return 404, {"error": "Loại yêu cầu không hợp lệ."}
        subject = (subject or "").strip()
        if subject:
            subject = (urlparse(subject if "://" in subject else "//" + subject).hostname or "").lower() or subject.split("/")[0]
            if not is_valid_subject(subject):
                return 422, {"error": "Chỉ nhập tên miền hoặc tên ứng dụng."}
        if kind == "false-block" and not subject:
            return 422, {"error": "Em cho bố mẹ biết trang hoặc ứng dụng nào bị chặn nhầm nhé."}
        body = {"subject": subject, "minutes": max(0, min(int(minutes or 0), 240)), "message": (message or "")[:500]}
        self.event("unlock_request", subject or kind)
        try:
            self.server.post_request(kind, body)
            return 200, {"ok": True}
        except Offline:
            box = json.loads(self.store.kv_get("outbox", "[]"))
            box.append({"kind": kind, "body": body})
            self.store.kv_set("outbox", json.dumps(box))
            return 202, {"ok": True, "queued": True, "message": "Chưa có mạng. Yêu cầu sẽ được gửi khi có kết nối."}
        except RuntimeError as e:
            return 429, {"error": str(e)}
        except AttributeError:
            return 503, {"error": "Máy chưa được ghép đôi."}

    def ipc_dispatch(self, method, path, q, body):
        if method == "GET" and path == "/v1/state":
            return 200, self.state_view()
        if method == "GET" and path == "/v1/today":
            return 200, self.today_view()
        if method == "GET" and path == "/v1/notifications":
            after = int(q.get("after", 0))
            with self.lock:
                return 200, {"items": [n for n in self.notes if n["id"] > after]}
        if method == "POST" and path == "/v1/telemetry":
            with self.lock:
                self.telemetry = {"ts": self.mono(), "idle": float(body.get("idle", 0)), "locked": bool(body.get("locked", False)),
                                  "fg": (body.get("fg") or None)}
            return 200, {"ok": True}
        if method == "POST" and path == "/v1/request":
            return self.send_request(body.get("kind", ""), body.get("subject", ""), body.get("minutes", 0), body.get("message", ""))
        if method == "POST" and path == "/v1/exchange":
            return self.exchange(int(body.get("minutes", 0)), body.get("group"))
        if method == "GET" and path in ("/v1/requests", "/v1/audit"):
            try:
                return 200, {"items": self.server.list_requests() if path.endswith("requests") else self.server.audit()}
            except Offline:
                return 503, {"error": "Chưa kết nối được máy chủ."}
            except AttributeError:
                return 503, {"error": "Máy chưa được ghép đôi."}
        if method == "POST" and path == "/v1/parent-stop":
            return self.parent_stop_agent(
                pin=(body.get("pin") or "").strip(),
                login=(body.get("login") or "").strip(),
                password=(body.get("password") or ""),
            )
        return 404, {"error": "not found"}

    def _verify_parent_on_server(self, login: str, password: str) -> tuple[bool, str]:
        if not self.server or not self.cfg.server_url:
            return False, "Chưa cấu hình địa chỉ máy chủ của bố mẹ."
        try:
            r = self.server._send(
                "POST",
                "/api/auth/login",
                json={"login": login, "password": password, "token": True},
                auth=False,
            )
            if r.status_code == 200:
                data = r.json()
                role = (data.get("user") or {}).get("role", "")
                if role in ("parent", "admin"):
                    return True, ""
                return False, "Tài khoản này không phải tài khoản phụ huynh."
            try:
                detail = r.json().get("detail")
            except Exception:
                detail = None
            return False, detail or "Tài khoản hoặc mật khẩu bố mẹ không đúng."
        except Offline:
            return False, "Không kết nối được máy chủ bố mẹ (mất mạng). Hãy dùng mã PIN phụ huynh đã cài đặt."
        except Exception as e:
            return False, f"Lỗi xác thực máy chủ: {e}"

    def parent_stop_agent(self, pin: str = "", login: str = "", password: str = ""):
        """Xác thực phụ huynh (qua tài khoản Server hoặc mã PIN cục bộ) rồi tắt hoàn toàn OGK trên máy con."""
        if not self._rate_ok("parent_stop_try", 1.5):
            return 429, {"error": "Thao tác quá nhanh, vui lòng đợi 2 giây."}
        fresh_cfg = AgentConfig.load(self.cfg.home)
        if fresh_cfg.parent_pin_hash:
            self.cfg.parent_pin_hash = fresh_cfg.parent_pin_hash

        verified = False
        if login and password:
            ok, err = self._verify_parent_on_server(login, password)
            if not ok:
                return 401, {"error": err}
            verified = True
        elif pin:
            from .config import verify_pin
            if not self.cfg.parent_pin_hash:
                return 400, {"error": "Máy này chưa đặt mã PIN phụ huynh. Vui lòng chuyển sang tab 'Tài khoản bố mẹ' để đăng nhập."}
            if not verify_pin(pin, self.cfg.parent_pin_hash):
                return 401, {"error": "Mã PIN phụ huynh không đúng."}
            verified = True
        else:
            return 422, {"error": "Vui lòng nhập mã PIN phụ huynh hoặc đăng nhập tài khoản bố mẹ."}

        if not verified:
            return 401, {"error": "Xác thực phụ huynh thất bại."}

        log.info("Parent authenticated stop requested on child machine.")
        self.event("override_granted", "parent_local_stop", 0)
        self.flush_all()

        def _shutdown_all():
            import os, signal, subprocess, sys
            time.sleep(0.5)
            try:
                self._restore_system()
            except Exception:
                pass
            if sys.platform == "win32":
                try:
                    subprocess.run(["sc.exe", "stop", "OpenGuardKids"], capture_output=True, creationflags=0x08000000, timeout=10)
                except Exception:
                    pass
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/IM", "ogk.exe", "/FI", f"PID ne {os.getpid()}"],
                        capture_output=True,
                        creationflags=0x08000000,
                        timeout=8,
                    )
                except Exception:
                    pass
            try:
                self.stop()
            except Exception:
                pass
            try:
                os.kill(os.getpid(), signal.SIGTERM)
            except Exception:
                os._exit(0)

        threading.Thread(target=_shutdown_all, name="ogk-parent-stop", daemon=True).start()
        return 200, {"ok": True, "message": "Đã xác thực phụ huynh. Đang tắt Open Guardian Kids và khôi phục mạng..."}

    # ================================================================= vòng đời
    def _restore_system(self):
        try:
            self.platform.restore_dns(self._dns_state)
            self.platform.set_browser_doh_policy(False)
            self.platform.set_taskmgr_policy(False)
            self.platform.flush_dns()
        except Exception:
            log.exception("restore system settings failed")

    def start(self):
        self.platform.secure_dir(self.cfg.home, users_read=True)
        self.platform.secure_dir(self.cfg.secrets_path.parent, users_read=False)
        self.notify("started", "Open Guardian Kids đang chạy", "Ứng dụng giúp em dùng máy lành mạnh. Chỉ ghi thời lượng và tên ứng dụng/tên miền, không xem nội dung.")
        self.load_cached_policy()
        token = load_or_create_token(self.cfg.ipc_token_path, self.platform)
        self.ipc = IpcServer(self.ipc_dispatch, token, self.cfg.ipc_host, self.cfg.ipc_port)
        self.ipc.start()
        if self.cfg.enable_dns:
            try:
                self.dns.start()
                if self.cfg.manage_system_dns and self.cfg.dns_host == "127.0.0.1":
                    self._dns6 = DnsProxy(self.domain_filter, self.cfg.upstream_dns, "::1", self.cfg.dns_port, lambda: self.policy,
                                          self._on_dns_block, self._on_dns_query)
                    try:
                        self._dns6.start()
                    except OSError:
                        self._dns6 = None
                if self.cfg.manage_system_dns:
                    self._dns_state.parent.mkdir(parents=True, exist_ok=True)
                    self.platform.set_dns_loopback(self._dns_state)
                    self.platform.set_browser_doh_policy(True)
                    self.platform.flush_dns()
            except OSError as e:
                log.error("DNS proxy không khởi động được: %s", e)
                self.notify("error", "Bộ lọc web chưa hoạt động", "Không mở được cổng DNS 53 (có thể đang bị chương trình khác dùng).")
        self._spawn(self._main_loop, "ogk-main")
        if self.server:
            self._spawn(self._sync_loop, "ogk-sync")
            from .sync_client import CommandChannel
            self.ws = CommandChannel(self.server, self.handle_command, on_state=lambda up: self._wake.set() if up else None)
            self.ws.start()

    def _spawn(self, fn, name):
        t = threading.Thread(target=fn, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def _main_loop(self):
        while not self._stop.is_set():
            t0 = time.monotonic()
            try:
                self.tick()
            except Exception:
                log.exception("tick failed")
            self._stop.wait(max(0.0, self.cfg.tick_interval - (time.monotonic() - t0)))

    def _sync_loop(self):
        while not self._stop.is_set():
            self.sync_once()
            self._wake.wait(self.cfg.heartbeat_interval)
            self._wake.clear()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self.ws:
            self.ws.stop()
        for t in self._threads:
            t.join(timeout=3)
        self.flush_all()
        if self.cfg.enable_dns:
            self.dns.stop()
            if getattr(self, "_dns6", None):
                self._dns6.stop()
        if self.ipc:
            self.ipc.stop()
        self._restore_system()
````
