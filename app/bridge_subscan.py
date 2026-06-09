from PyQt6.QtCore import QThread, pyqtSignal
import sys
import os
import asyncio
from types import MethodType
from typing import Optional
from . import settings_store
from .remote_runner import RemoteRunner


class SubdomainWorker(QThread):
    progress_signal = pyqtSignal(object)
    finished_signal = pyqtSignal(list)
    error_signal = pyqtSignal(str)

    def __init__(self, domain: str, brute: Optional[bool] = None, dns: Optional[bool] = None, req: Optional[bool] = None, takeover: Optional[bool] = None, port: Optional[str] = None, runtime_cfg: Optional[dict] = None):
        super().__init__()
        self.domain = domain
        self.brute = brute
        self.dns = dns
        self.req = req
        self.takeover = takeover
        self.port = port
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

    def _emit_result(self, subdomain, alive=False, ip="", cname="", status=0, title="", source="local"):
        """Emit a single result in the correct format"""
        item = {
            "subdomain": subdomain,
            "alive": "Yes" if alive else "No",
            "ip": ip,
            "cname": cname,
            "status": str(status) if status else "",
            "title": title,
            "source": source,
        }
        self._results.append(item)
        self.progress_signal.emit(item)

    async def _local_brute_force(self, wordlist_path):
        """Local subdomain brute force"""
        try:
            import socket

            # Read wordlist
            subdomains = []
            if os.path.exists(wordlist_path):
                with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            subdomains.append(line)

            total = len(subdomains)
            done = 0

            for sub in subdomains:
                if self._stopping:
                    break

                full_domain = f"{sub}.{self.domain}"

                # DNS resolution
                try:
                    # Try to resolve
                    ips = socket.getaddrinfo(full_domain, None)
                    if ips:
                        ip = ips[0][4][0] if ips else ""
                        self._emit_result(full_domain, alive=True, ip=ip, source="本地爆破")
                except socket.gaierror:
                    # Subdomain does not exist
                    pass
                except Exception:
                    pass

                done += 1
                # Emit progress every 10 results
                if done % 10 == 0 or done == total:
                    self.progress_signal.emit({"_progress": {"done": done, "total": total}})

        except Exception as e:
            self.error_signal.emit(f"本地子域爆破失败: {str(e)}")

    async def _local_scan(self):
        """Local subdomain scanning"""
        try:
            # Brute force
            if self.brute:
                base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                default_wl = os.path.join(base_dir, 'config', 'subdomains', 'common.txt')

                if not os.path.exists(default_wl):
                    # Create default directory and file
                    os.makedirs(os.path.dirname(default_wl), exist_ok=True)
                    with open(default_wl, 'w', encoding='utf-8') as f:
                        f.write("www\napi\nmail\nftp\nadmin\ntest\ndev\nstage\nprod\n")

                await self._local_brute_force(default_wl)

            self.finished_signal.emit(self._results)

        except Exception as e:
            self.error_signal.emit(f"本地子域扫描失败: {str(e)}")
            self.finished_signal.emit(self._results)

    def run(self):
        try:
            # Check if user wants remote scanning
            if self.use_remote:
                remote_cfg = settings_store.get_remote_config()
                if remote_cfg.get("enabled"):
                    try:
                        self._remote_runner = RemoteRunner(remote_cfg["api_url"], remote_cfg["token"])
                        params = {
                            "domain": self.domain,
                            "brute": self.brute,
                            "dns": self.dns,
                            "req": self.req,
                            "takeover": self.takeover,
                            "port": self.port,
                            "runtime_cfg": self.runtime_cfg,
                        }
                        self._remote_job_id = self._remote_runner.submit_job("subdomains", params)
                        def on_evt(evt):
                            if not isinstance(evt, dict):
                                return
                            et = evt.get("type")
                            data = evt.get("data") or {}
                            if et == "result":
                                item = {
                                    "subdomain": data.get("subdomain", ""),
                                    "alive": data.get("alive", ""),
                                    "ip": data.get("ip", ""),
                                    "cname": data.get("cname", ""),
                                    "status": data.get("status", ""),
                                    "title": data.get("title", ""),
                                    "source": data.get("source", ""),
                                }
                                self._results.append(item)
                                self.progress_signal.emit(item)
                            elif et == "log":
                                msg = str(data.get("msg", "")).strip()
                                if msg:
                                    self.progress_signal.emit({"_log": msg})
                            elif et == "progress":
                                # 处理进度更新
                                pct = int(data.get("pct", 0))
                                total = data.get("total", 100)
                                done = data.get("done", 0)
                                self.progress_signal.emit({"_progress": {"done": done, "total": total}})
                            elif et == "end":
                                self.finished_signal.emit(self._results)
                        self._remote_runner.stream_events(self._remote_job_id, on_evt, stop_checker=lambda: self._stopping)
                        return
                    except Exception as e:
                        self.error_signal.emit(f"远端子域任务提交或连接失败：{e}")
                        self.finished_signal.emit(self._results)
                        return

            # Local scanning
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self._local_scan())

        except Exception as e:
            self.error_signal.emit(str(e))
            self.finished_signal.emit(self._results)
