import json
import time
from typing import Callable, Dict, Any, Optional

import requests


class RemoteRunner:
    def __init__(self, api_url: str, token: str = "", verify: bool = True):
        self.base = api_url.rstrip("/")
        self.token = token
        self.verify = verify
        self._headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "QiuShui-GUI",
            "X-Client": "QiuShui-GUI",
        }
        if self.token:
            self._headers["Authorization"] = f"Bearer {self.token}"

    def _fallback_base(self) -> str:
        try:
            if self.base.startswith("https://"):
                # downgrade to http
                return "http://" + self.base[len("https://"):]
        except Exception:
            pass
        return self.base

    def submit_job(self, job_type: str, params: Dict[str, Any]) -> str:
        url = f"{self.base}/api/v1/jobs"
        payload = {"type": job_type, "params": params}
        try:
            resp = requests.post(url, headers=self._headers, data=json.dumps(payload), timeout=15, verify=self.verify)
            resp.raise_for_status()
        except Exception:
            # Fallback to http (and disable verify)
            fb = self._fallback_base()
            if fb != self.base:
                url = f"{fb}/api/v1/jobs"
                resp = requests.post(url, headers=self._headers, data=json.dumps(payload), timeout=15, verify=False)
                resp.raise_for_status()
                self.base = fb
                self.verify = False
            else:
                raise
        data = resp.json()
        job_id = data.get("job_id") or data.get("id")
        if not job_id:
            raise RuntimeError("No job_id returned")
        return str(job_id)

    def cancel(self, job_id: str) -> None:
        url = f"{self.base}/api/v1/jobs/{job_id}/cancel"
        try:
            requests.post(url, headers=self._headers, timeout=10, verify=self.verify)
        except Exception:
            try:
                fb = self._fallback_base()
                requests.post(f"{fb}/api/v1/jobs/{job_id}/cancel", headers=self._headers, timeout=10, verify=False)
                self.base = fb
                self.verify = False
            except Exception:
                pass

    def stream_events(self, job_id: str, on_event: Callable[[Dict[str, Any]], None], stop_checker: Optional[Callable[[], bool]] = None) -> None:
        url = f"{self.base}/api/v1/jobs/{job_id}/events"
        headers = dict(self._headers)
        headers["Accept"] = "text/event-stream"
        def _consume(u: str, verify_flag: bool):
            with requests.get(u, headers=headers, stream=True, timeout=(10, 300), verify=verify_flag) as resp:
                resp.raise_for_status()
                buffer_lines = []
                for raw in resp.iter_lines(decode_unicode=True):
                    if stop_checker and stop_checker():
                        try:
                            self.cancel(job_id)
                        finally:
                            break
                    if raw is None:
                        continue
                    line = raw.strip()
                    if not line:
                        if buffer_lines:
                            try:
                                content = "\n".join(buffer_lines)
                                if content.startswith("data:"):
                                    content = content[5:].strip()
                                evt = json.loads(content)
                                on_event(evt)
                            except Exception as e:
                                on_event({"type": "log", "data": {"level": "ERROR", "msg": f"Bad event: {e}"}})
                            buffer_lines = []
                        continue
                    if line.startswith("data:"):
                        buffer_lines.append(line)
                    else:
                        try:
                            evt = json.loads(line)
                            on_event(evt)
                        except Exception:
                            on_event({"type": "log", "data": {"level": "INFO", "msg": line}})
        try:
            _consume(url, self.verify)
        except Exception:
            try:
                fb = self._fallback_base()
                if fb != self.base:
                    _consume(f"{fb}/api/v1/jobs/{job_id}/events", False)
                    self.base = fb
                    self.verify = False
                else:
                    raise
            except Exception as e:
                on_event({"type": "log", "data": {"level": "ERROR", "msg": f"Stream error: {e}"}})

    def ping(self) -> Dict[str, Any]:
        url = f"{self.base}/api/v1/ping"
        try:
            resp = requests.get(url, headers=self._headers, timeout=10, verify=self.verify)
            resp.raise_for_status()
        except Exception:
            fb = self._fallback_base()
            if fb != self.base:
                resp = requests.get(f"{fb}/api/v1/ping", headers=self._headers, timeout=10, verify=False)
                resp.raise_for_status()
                self.base = fb
                self.verify = False
            else:
                raise
        try:
            return resp.json() if resp is not None else {"ok": True}
        except Exception:
            return {"ok": True, "text": getattr(resp, "text", "")}

    def verify_egress(self) -> Dict[str, Any]:
        url = f"{self.base}/api/v1/verify/egress"
        try:
            resp = requests.get(url, headers=self._headers, timeout=15, verify=self.verify)
            resp.raise_for_status()
        except Exception:
            fb = self._fallback_base()
            if fb != self.base:
                resp = requests.get(f"{fb}/api/v1/verify/egress", headers=self._headers, timeout=15, verify=False)
                resp.raise_for_status()
                self.base = fb
                self.verify = False
            else:
                raise
        try:
            return resp.json() if resp is not None else {"ok": True}
        except Exception:
            return {"ok": True, "text": getattr(resp, "text", "")}
