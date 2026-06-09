import sys
import os
import signal
import shutil
import traceback

# Add the project root to sys.path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from PyQt6.QtWidgets import QApplication, QMessageBox
from app.gui import ModernScannerGUI
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QIcon

def _print_logo():
    banner = r"""
====================
       秋水
====================
Author: Sirius
"""
    try:
        print(banner, flush=True)
    except Exception:
        pass

# 全局异常处理
def handle_exception(exc_type, exc_value, exc_traceback):
    """捕获未处理的异常并显示弹窗"""
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return

    error_msg = f"程序发生错误:\n\n类型: {exc_type.__name__}\n描述: {str(exc_value)}\n\n"
    error_msg += f"详细信息:\n{ ''.join(traceback.format_exception(exc_type, exc_value, exc_traceback)) }"

    print(error_msg, flush=True)

    try:
        # 尝试显示错误弹窗
        app = QApplication.instance()
        if app is not None:
            QMessageBox.critical(None, "程序错误", error_msg)
    except Exception:
        pass

    sys.__excepthook__(exc_type, exc_value, exc_traceback)

if __name__ == "__main__":
    # 设置全局异常处理
    sys.excepthook = handle_exception

    _print_logo()
    print("[main] Creating QApplication", flush=True)
    app = QApplication(sys.argv)
    try:
        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "icons", "qiushui.png")
        if os.path.exists(icon_path):
            app.setWindowIcon(QIcon(icon_path))
    except Exception:
        pass
    try:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
    except Exception:
        pass
    try:
        app.setQuitOnLastWindowClosed(True)
    except Exception:
        pass
    print("[main] Platform:", app.platformName(), flush=True)
    print("[main] Constructing main window", flush=True)
    try:
        window = ModernScannerGUI()
    except BaseException as e:
        import traceback
        print("[main] Exception during window construction:", flush=True)
        traceback.print_exc()
        print("[main] Exception type:", type(e).__name__, flush=True)
        # 显示错误弹窗
        try:
            app = QApplication.instance() or app
            QMessageBox.critical(None, "启动失败", f"程序启动失败:\n\n{str(e)}\n\n请检查配置和依赖。")
        except Exception:
            pass
        sys.exit(1)
    print("[main] Showing window", flush=True)
    window.show()
    try:
        window.raise_()
        window.activateWindow()
        window.setWindowState(window.windowState() & ~Qt.WindowState.WindowMinimized | Qt.WindowState.WindowActive)
    except Exception:
        pass
    def _cleanup():
        try:
            print("[main] aboutToQuit", flush=True)
        except Exception:
            pass
        try:
            root = os.path.dirname(os.path.abspath(__file__))
            for dirpath, dirnames, filenames in os.walk(root):
                for dn in list(dirnames):
                    if dn == "__pycache__":
                        p = os.path.join(dirpath, dn)
                        try:
                            shutil.rmtree(p, ignore_errors=True)
                        except Exception:
                            pass
        except Exception:
            pass
    try:
        app.aboutToQuit.connect(_cleanup)
    except Exception:
        pass
    try:
        app.lastWindowClosed.connect(_cleanup)
    except Exception:
        pass
    print("[main] Entering event loop", flush=True)
    # 让 Ctrl+C 在控制台可打断事件循环（特别是 Windows）
    try:
        from PyQt6.QtCore import QTimer
        timer = QTimer()
        timer.start(200)
        timer.timeout.connect(lambda: None)
    except Exception:
        pass
    try:
        sys.exit(app.exec())
    except KeyboardInterrupt:
        print("[main] KeyboardInterrupt, exiting...", flush=True)
        try:
            app.quit()
        except Exception:
            pass
        sys.exit(0)
    except Exception as e:
        print(f"[main] Fatal error: {e}", flush=True)
        try:
            QMessageBox.critical(None, "致命错误", f"程序发生致命错误:\n\n{str(e)}")
        except Exception:
            pass
        sys.exit(1)
