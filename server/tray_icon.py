"""Icon khay trên máy bố mẹ: chạy server nền và cho mở nhanh bảng điều khiển.

Chỉ mở `http(s)://localhost:<port>` — không có đường nào từ đây gọi ngược
lại máy con. Icon khay là lớp UI mỏng: nếu nó đóng, lỗi hay bị ẩn, tiến
trình máy chủ phía dưới vẫn chạy tiếp; chỉ mục "Thoát" mới thực sự dừng server.
"""
from __future__ import annotations

import threading
import webbrowser
from contextlib import suppress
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


def run_with_tray_icon(data_dir: Path, host: str = "0.0.0.0", port: int = 8443, https: bool = True) -> None:
    import pystray  # import muộn: môi trường không có GUI/tray vẫn chạy được server dạng service

    scheme = "https" if https else "http"
    dashboard_url = f"{scheme}://localhost:{port}"

    stop_evt = threading.Event()
    srv_thread = threading.Thread(
        target=run,
        args=(data_dir,),
        kwargs={"host": host, "port": port, "https": https, "stop_event": stop_evt},
        daemon=True,
    )
    srv_thread.start()

    def open_dashboard(icon=None, item=None):
        with suppress(Exception):
            webbrowser.open(dashboard_url)

    def show_transparency_info(icon, item=None):
        with suppress(Exception):
            icon.notify(TRANSPARENCY_NOTE, "Minh bạch — Máy chủ OGK")

    def quit_server(icon, item=None):
        stop_evt.set()
        with suppress(Exception):
            icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Mở bảng điều khiển (localhost)", open_dashboard, default=True),
        pystray.MenuItem("Thông tin minh bạch", show_transparency_info),
        pystray.MenuItem("Thoát", quit_server),
    )
    icon = pystray.Icon("OGKServer", _make_icon(), f"Open Guardian Kids Server ({scheme.upper()} :{port})", menu)

    try:
        icon.run()
    except Exception:
        pass  # icon khay sập (ví dụ explorer.exe restart) không được kéo server theo

    if stop_evt.is_set():
        srv_thread.join(timeout=5)
    else:
        # Đóng xong, nhưng không phải do người dùng chọn "Thoát": giữ server chạy nền ổn định.
        srv_thread.join()
