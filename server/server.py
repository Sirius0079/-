import argparse
import asyncio
import json
import logging
import os
import socket
import time
import uuid
from typing import Any, AsyncGenerator, Dict, List, Optional

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vps_server.log")
_root_logger = logging.getLogger()
if not any(getattr(h, "baseFilename", None) == os.path.abspath(LOG_PATH) for h in _root_logger.handlers):
    _fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
    _fh.setLevel(logging.INFO)
    _fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    _root_logger.addHandler(_fh)

app = FastAPI(title="QiuShui VPS Backend")

APP_TOKEN = ""

JOBS: Dict[str, Dict[str, Any]] = {}


@app.middleware("http")
async def _log_http(request: Request, call_next):
    start = time.time()
    client = request.client.host if request.client else ""
    ua = request.headers.get("user-agent", "")
    x_client = request.headers.get("x-client", "")
    try:
        resp = await call_next(request)
    except Exception as e:
        ms = int((time.time() - start) * 1000)
        logging.error(f"REQ {client} {request.method} {request.url.path} 500 {ms}ms ua={ua} x-client={x_client} err={e}")
        raise
    ms = int((time.time() - start) * 1000)
    logging.info(f"REQ {client} {request.method} {request.url.path} {resp.status_code} {ms}ms ua={ua} x-client={x_client}")
    return resp


def _auth_ok(req: Request) -> bool:
    if not APP_TOKEN:
        return False
    h = req.headers.get("authorization", "").strip()
    if not h.lower().startswith("bearer "):
        return False
    token = h.split(" ", 1)[1].strip()
    return token == APP_TOKEN


def _parse_ports(ports: str, port_mode: str) -> List[int]:
    if port_mode and port_mode != "custom":
        if port_mode in ("top100", "top-100"):
            return [
                21, 22, 23, 25, 53, 80, 81, 82, 83, 84, 85, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
                587, 636, 873, 993, 995, 1080, 1099, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 2483, 2484, 3000,
                3306, 3389, 3690, 4000, 4001, 4040, 4444, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 7001, 7002,
                8000, 8001, 8008, 8009, 8080, 8081, 8088, 8089, 8090, 8161, 8443, 8500, 8686, 8888, 9000, 9001,
                9042, 9090, 9200, 9300, 9418, 9999, 10000, 11211, 15672, 27017,
            ]
        if port_mode in ("common", "top20"):
            return [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 3306, 6379, 8080, 8443, 9000]
    if not ports:
        return [80, 443, 22, 21, 3389, 3306, 6379, 8080]
    out: List[int] = []
    for part in str(ports).replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                start, end = int(a), int(b)
                if start > end:
                    start, end = end, start
                out.extend(list(range(max(1, start), min(65535, end) + 1)))
        else:
            if part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    out.append(p)
    seen = set()
    dedup = [p for p in out if not (p in seen or seen.add(p))]
    return dedup


def _load_lines(path: str) -> List[str]:
    try:
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as f:
            items = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        return items
    except Exception:
        return []


def _load_subdomains_wordlist() -> List[str]:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg_dir = os.path.join(base_dir, "config")
    sub_dir = os.path.join(cfg_dir, "subdomains")
    merged: List[str] = []
    if os.path.isdir(sub_dir):
        for name in sorted(os.listdir(sub_dir)):
            if name.lower().endswith(".txt"):
                merged.extend(_load_lines(os.path.join(sub_dir, name)))
    if not merged:
        merged = ["www", "admin", "dev", "test", "api", "cdn", "mail", "vpn", "static"]
    seen = set()
    return [w for w in merged if not (w in seen or seen.add(w))]


def _load_dict_wordlist(dict_name: str = "dict.txt") -> List[str]:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(base_dir, "config", "dicts", dict_name)
    wl = _load_lines(p)
    if wl:
        return wl
    p2 = os.path.join(base_dir, "config", "dicts", "dict.txt")
    wl2 = _load_lines(p2)
    return wl2 or ["/admin", "/login", "/.env"]


@app.get("/api/v1/ping")
async def ping(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {"ok": True, "ts": int(time.time())}


@app.get("/api/v1/verify/egress")
async def verify_egress(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    egress_ip = ""
    errors = []

    urls = [
        "https://api.ipify.org?format=json",
        "https://ifconfig.me/ip",
        "https://api.my-ip.io/ip",
    ]

    async with httpx.AsyncClient(timeout=10.0) as client:
        for url in urls:
            try:
                r = await client.get(url)
                if r.status_code == 200:
                    if "json" in url:
                        egress_ip = str((r.json() or {}).get("ip") or "").strip()
                    else:
                        egress_ip = r.text.strip()
                    
                    if egress_ip:
                        logging.info(f"Successfully fetched egress IP {egress_ip} from {url}")
                        break
            except Exception as e:
                error_msg = f"Failed to fetch egress IP from {url}: {e}"
                logging.error(error_msg)
                errors.append(error_msg)

    client_ip = req.client.host if req.client else ""
    ua = req.headers.get("user-agent", "")
    x_client = req.headers.get("x-client", "")
    logging.info(f"JOIN client={client_ip} ua={ua} x-client={x_client} egress_ip={egress_ip or '-'}")

    return {"ok": True, "egress_ip": egress_ip, "errors": errors}


@app.post("/api/v1/jobs")
async def create_job(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    body = await req.json()
    job_type = str(body.get("type") or "").strip()
    params = body.get("params") or {}
    job_id = str(uuid.uuid4())
    q: asyncio.Queue = asyncio.Queue()
    stop_evt = asyncio.Event()
    JOBS[job_id] = {"queue": q, "stop": stop_evt, "type": job_type, "created_at": time.time()}

    async def _runner():
        try:
            if job_type == "port":
                await _run_port_job(job_id, params)
            elif job_type == "paths":
                await _run_paths_job(job_id, params)
            elif job_type == "subdomains":
                await _run_subdomains_job(job_id, params)
            else:
                await q.put({"type": "log", "data": {"level": "ERROR", "msg": f"unknown job type: {job_type}"}})
                await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        except Exception as e:
            await q.put({"type": "log", "data": {"level": "ERROR", "msg": f"job error: {e}"}})
            await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})

    asyncio.create_task(_runner())
    return {"job_id": job_id}


@app.post("/api/v1/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    job = JOBS.get(job_id)
    if not job:
        return {"ok": True}
    try:
        job["stop"].set()
    except Exception:
        pass
    return {"ok": True}


@app.get("/api/v1/jobs/{job_id}/events")
async def job_events(job_id: str, req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    q: asyncio.Queue = job["queue"]
    stop_evt: asyncio.Event = job["stop"]

    client_ip = req.client.host if req.client else ""
    ua = req.headers.get("user-agent", "")
    x_client = req.headers.get("x-client", "")
    logging.info(f"SSE_OPEN client={client_ip} job_id={job_id} ua={ua} x-client={x_client}")

    async def _gen() -> AsyncGenerator[bytes, None]:
        try:
            while True:
                if stop_evt.is_set() and q.empty():
                    payload = {"type": "end", "data": {"status": "cancelled", "artifact_urls": []}}
                    yield ("data: " + json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8")
                    break
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield b": keep-alive\n\n"
                    continue
                yield ("data: " + json.dumps(evt, ensure_ascii=False) + "\n\n").encode("utf-8")
                if isinstance(evt, dict) and evt.get("type") == "end":
                    break
        finally:
            logging.info(f"SSE_CLOSE client={client_ip} job_id={job_id}")

    return StreamingResponse(_gen(), media_type="text/event-stream")


async def _run_port_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    targets = params.get("targets") or []
    ports = _parse_ports(str(params.get("ports") or ""), str(params.get("port_mode") or "custom"))
    concurrency = int(params.get("concurrency") or 500)
    concurrency = max(1, min(concurrency, 2000))

    sem = asyncio.Semaphore(concurrency)

    # 常见端口映射
    COMMON_PORTS_MAP = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
        110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
        445: "smb", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
        5432: "postgresql", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
        27017: "mongodb"
    }

    async def _identify_service(host: str, port: int, reader, writer):
        # 识别服务类型
        try:
            # 尝试读取 banner
            try:
                data = await asyncio.wait_for(reader.read(1024), timeout=0.5)
                banner = data.decode('utf-8', 'ignore').strip() if data else ''
            except:
                banner = ''

            service = 'unknown'
            info = ''

            # 基于 banner 的快速识别
            if banner:
                b_lower = banner.lower()
                if 'ssh' in b_lower or 'openssh' in b_lower:
                    service = 'ssh'
                    info = banner[:50]
                elif 'ftp' in b_lower or '220' in banner:
                    service = 'ftp'
                    info = banner[:50]
                elif 'smtp' in b_lower or 'mail' in b_lower:
                    service = 'smtp'
                    info = banner[:50]
                elif 'http' in b_lower:
                    service = 'http'
                    info = banner[:50]
                elif b_lower.startswith('mysql'):
                    service = 'mysql'
                    info = banner[:50]

            # 基于 HTTP 探测
            if service == 'unknown' and port in [80, 443, 8080, 8443, 8000, 8888]:
                try:
                    writer.write(b'GET / HTTP/1.0\r\n\r\n')
                    await writer.drain()
                    response = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                    resp_str = response.decode('utf-8', 'ignore')
                    if 'HTTP/' in resp_str or 'html' in resp_str.lower():
                        service = 'https' if port in [443, 8443] else 'http'
                        # 提取服务器信息
                        for line in resp_str.split('\r\n'):
                            if 'Server:' in line:
                                info = line.split(':', 1)[1].strip()[:50]
                                break
                        if not info:
                            info = 'HTTP Server'
                except:
                    pass

            # 基于端口猜测
            if service == 'unknown':
                service = COMMON_PORTS_MAP.get(port, 'unknown')
                if service != 'unknown':
                    info = f'Guessed by port {port}'

            return service, info
        except Exception as e:
            return 'unknown', ''

    async def _check(host: str, port: int):
        async with sem:
            if stop_evt.is_set():
                return
            try:
                fut = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(fut, timeout=1.5)

                service, info = await _identify_service(host, port, reader, writer)

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

                await q.put({
                    "type": "result",
                    "data": {
                        "host": host,
                        "ip": host,
                        "port": port,
                        "status": "open",
                        "service": service,
                        "fingerprint": info
                    }
                })
            except Exception:
                return

    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"port job started: {len(targets)} targets, {len(ports)} ports"}})
    tasks: List[asyncio.Task] = []
    for t in targets:
        host = str(t).strip()
        if not host:
            continue
        for p in ports:
            if stop_evt.is_set():
                break
            tasks.append(asyncio.create_task(_check(host, p)))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


async def _run_paths_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    url = str(params.get("url") or "").strip().rstrip("/")
    if not url:
        await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        return
    threads = int(params.get("threads") or 30)
    threads = max(1, min(threads, 500))
    timeout = float(params.get("timeout") or 10)
    headers = params.get("headers") or {}
    exts = params.get("extensions") or []

    wordlist_text = str(params.get("wordlist_text") or "").strip()
    dict_name = str(params.get("wordlist_name") or "dict.txt").strip()
    if wordlist_text:
        paths = [line.strip() for line in wordlist_text.splitlines() if line.strip() and not line.strip().startswith("#")]
    else:
        paths = _load_dict_wordlist(dict_name)
    if not paths:
        paths = _load_dict_wordlist("dict.txt")

    if exts:
        expanded = []
        for p in paths:
            expanded.append(p)
            for e in exts:
                e2 = str(e).strip().lstrip(".")
                if not e2:
                    continue
                if "." in p.split("/")[-1]:
                    continue
                expanded.append(p.rstrip("/") + "." + e2)
        paths = expanded

    sem = asyncio.Semaphore(threads)
    done = 0
    total = len(paths)

    async def _fetch(client: httpx.AsyncClient, p: str):
        nonlocal done
        async with sem:
            if stop_evt.is_set():
                return
            full = url + (p if p.startswith("/") else "/" + p)
            status = 0
            length = 0
            redirect = ""
            title = ""
            try:
                r = await client.get(full, follow_redirects=False)
                status = int(r.status_code)
                redirect = str(r.headers.get("location") or "")
                body = r.content or b""
                length = len(body)
                try:
                    txt = body.decode("utf-8", errors="ignore")
                    lo = txt.lower()
                    if "<title" in lo:
                        a = lo.find("<title")
                        b = lo.find("</title>", a)
                        if b != -1:
                            seg = txt[a:b]
                            gt = seg.find(">")
                            if gt != -1:
                                title = seg[gt + 1 :].strip()
                except Exception:
                    title = ""
            except Exception:
                pass
            done += 1
            if status:
                await q.put({"type": "result", "data": {"url": full, "status": status, "length": length, "redirect": redirect, "fingerprint": title}})
            if total:
                pct = int(done * 100 / total)
                if done % 20 == 0 or done == total:
                    await q.put({"type": "progress", "data": {"pct": pct}})

    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"paths job started: {url} ({len(paths)})"}})
    async with httpx.AsyncClient(timeout=timeout, headers=headers) as client:
        tasks = [asyncio.create_task(_fetch(client, p)) for p in paths]
        await asyncio.gather(*tasks, return_exceptions=True)
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


async def _run_subdomains_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    domain = str(params.get("domain") or "").strip().strip(".")
    if not domain:
        await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        return

    brute = params.get("brute")
    if brute is False:
        await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})
        return

    words = _load_subdomains_wordlist()
    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"subdomains job started: {domain} ({len(words)})"}})

    req_enabled = params.get("req")
    dns_enabled = params.get("dns")
    if req_enabled is None:
        req_enabled = True
    if dns_enabled is None:
        dns_enabled = True

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        for w in words:
            if stop_evt.is_set():
                break
            sub = f"{w}.{domain}"
            ip = ""
            alive = ""
            status = ""
            title = ""
            if dns_enabled:
                try:
                    ip = socket.gethostbyname(sub)
                except Exception:
                    ip = ""
            if req_enabled:
                try:
                    r = await client.get(f"http://{sub}", headers={"User-Agent": "QiuShui-VPS"})
                    alive = "yes"
                    status = str(r.status_code)
                    try:
                        txt = (r.text or "")
                        lo = txt.lower()
                        if "<title" in lo:
                            a = lo.find("<title")
                            b = lo.find("</title>", a)
                            if b != -1:
                                seg = txt[a:b]
                                gt = seg.find(">")
                                if gt != -1:
                                    title = seg[gt + 1 :].strip()
                    except Exception:
                        title = ""
                except Exception:
                    alive = ""
            await q.put(
                {
                    "type": "result",
                    "data": {
                        "subdomain": sub,
                        "alive": alive,
                        "ip": ip,
                        "cname": "",
                        "status": status,
                        "title": title,
                        "source": "brute",
                    },
                }
            )
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


def main():
    global APP_TOKEN
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=os.getenv("APP_HOST", "0.0.0.0"))
    parser.add_argument("--port", default=os.getenv("APP_PORT", "8899"))
    parser.add_argument("token", nargs="?", default=os.getenv("APP_TOKEN", ""))
    args = parser.parse_args()
    if not args.token:
        logging.error("APP_TOKEN is required. Pass it as: python3 server.py <token>  (or set APP_TOKEN env)")
        raise SystemExit(2)
    APP_TOKEN = args.token
    try:
        port = int(str(args.port))
    except Exception:
        port = 8899
    uvicorn.run(app, host=str(args.host), port=port, reload=False)


if __name__ == "__main__":
    main()
