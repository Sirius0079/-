from PyQt6.QtCore import QThread, pyqtSignal
import sys
import os
import asyncio
from typing import Optional, Dict, List
from . import settings_store
import json
from .remote_runner import RemoteRunner
from .scanner import AsyncDirScanner, ProxyConfig


class PathEnumWorker(QThread):
    progress_signal = pyqtSignal(object)
    finished_signal = pyqtSignal(list)
    error_signal = pyqtSignal(str)

    def __init__(self, url: str, wordlist_path: str, threads: int = 30, timeout: int = 10, headers: Optional[Dict] = None, extensions: Optional[List[str]] = None, runtime_cfg: Optional[Dict] = None):
        super().__init__()
        self.url = url
        self.wordlist_path = wordlist_path
        self.threads = threads
        self.timeout = timeout
        self.headers = headers or {}
        self.extensions = extensions or []
        self.runtime_cfg = runtime_cfg or {}
        self._results = []
        self._stopping = False
        self._remote_runner = None
        self._remote_job_id = None
        # 从runtime_cfg中获取use_remote参数
        self.use_remote = self.runtime_cfg.get('use_remote', True)

    def stop(self):
        self._stopping = True
        if self._remote_runner and self._remote_job_id:
            try:
                self._remote_runner.cancel(self._remote_job_id)
            except Exception:
                pass

    def _install_paths(self):
        pass

    async def _local_scan(self):
        """Local directory scanning"""
        try:
            import sys

            # Read wordlist
            wordlist = []
            if os.path.exists(self.wordlist_path):
                with open(self.wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            # Ensure path starts with /
                            if not line.startswith('/'):
                                line = '/' + line
                            wordlist.append(line)

            # Create scanner
            scanner = AsyncDirScanner(
                proxy_config=None,
                threads=self.threads,
                timeout=self.timeout,
                extensions=self.extensions
            )

            # Progress callback
            def cb(res, done=None, total=None):
                if not self._stopping:
                    self._results.append(res)
                    self.progress_signal.emit(res)
                    if done is not None and total is not None:
                        self.progress_signal.emit({"_progress": {"done": done, "total": total}})

            # Run scan
            results = await scanner.run_scan(self.url, wordlist, cb)

            # Emit any remaining results
            if self._results:
                self.finished_signal.emit(self._results)
            else:
                self.finished_signal.emit(results)

        except Exception as e:
            self.error_signal.emit(f"本地目录扫描失败: {str(e)}")
            self.finished_signal.emit(self._results)

    def run(self):
        try:
            # Check if user wants remote scanning
            if self.use_remote:
                remote_cfg = settings_store.get_remote_config()
                if remote_cfg.get("enabled"):
                    try:
                        # 读取字典文件内容
                        wordlist_text = ""
                        try:
                            if os.path.exists(self.wordlist_path):
                                with open(self.wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                                    # 读取并清理每行，去除前导空格
                                    lines = []
                                    for line in f:
                                        line = line.strip()
                                        if line and not line.startswith("#"):
                                            # 确保路径以 / 开头
                                            if not line.startswith("/"):
                                                line = "/" + line
                                            lines.append(line)
                                    wordlist_text = "\n".join(lines)
                        except Exception as e:
                            print(f"[DEBUG] Error reading wordlist: {e}", flush=True)

                        self._remote_runner = RemoteRunner(remote_cfg["api_url"], remote_cfg["token"])
                        params = {
                            "url": self.url,
                            "threads": int(self.threads),
                            "timeout": int(self.timeout),
                            "headers": self.headers,
                            "extensions": self.extensions,
                            "runtime_cfg": self.runtime_cfg,
                            "wordlist_text": wordlist_text,  # 传递字典内容
                        }
                        self._remote_job_id = self._remote_runner.submit_job("paths", params)
                        def on_evt(evt):
                            if not isinstance(evt, dict):
                                return
                            et = evt.get("type")
                            data = evt.get("data") or {}
                            if et == "result":
                                payload = {
                                    "url": data.get("url", ""),
                                    "status": data.get("status", 0),
                                    "length": data.get("length", 0),
                                    "redirect": data.get("redirect", ""),
                                    "fingerprint": data.get("fingerprint", ""),
                                }
                                self._results.append(payload)
                                self.progress_signal.emit(payload)
                            elif et == "progress":
                                pct = int(data.get("pct", 0))
                                self.progress_signal.emit({"_progress": {"done": pct, "total": 100}})
                            elif et == "log":
                                msg = str(data.get("msg", "")).strip()
                                if msg:
                                    self.progress_signal.emit({"_log": msg})
                            elif et == "end":
                                self.finished_signal.emit(self._results)
                        self._remote_runner.stream_events(self._remote_job_id, on_evt, stop_checker=lambda: self._stopping)
                        return
                    except Exception as e:
                        self.error_signal.emit(f"远端目录任务提交或连接失败：{e}")
                        self.finished_signal.emit(self._results)
                        return

            # Local scanning
            import sys
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            # On Windows, ensure we use SelectorEventLoop for aiodns compatibility
            if sys.platform == 'win32':
                if isinstance(loop, asyncio.ProactorEventLoop):
                    # Use SelectorEventLoop on Windows for aiodns compatibility
                    loop = asyncio.SelectorEventLoop()
                    asyncio.set_event_loop(loop)
            loop.run_until_complete(self._local_scan())

        except Exception as e:
            self.error_signal.emit(str(e))
            self.finished_signal.emit(self._results)
