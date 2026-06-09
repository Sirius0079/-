import os
import json
from typing import Any, Dict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
CONFIG_DIR = os.path.join(PROJECT_ROOT, 'config')
os.makedirs(CONFIG_DIR, exist_ok=True)
CONFIG_FILE = os.path.join(CONFIG_DIR, 'app.json')

DEFAULTS: Dict[str, Any] = {
    "language": "zh",
    "remote": {
        "host": "",
        "password": "",
        "scheme": "https",
        "port": None
    },
    "pathscan": {
        "http_method": "GET",
        "follow_redirects": False,
        "recursive": False,
        "recursion_depth": 1,
        "include_status": "",
        "exclude_status": "",
        "delay": 0.0,
        "max_rate": 0,
        "auth_type": "basic",
        "auth": "",
        "proxy": "",
        "proxy_auth": "",
        "headers_json": "",
        "user_agent": "",
        "cookie": "",
        "random_agents": False
    },
    "subscan": {
        "enable_brute_module": True,
        "enable_dns_resolve": True,
        "enable_http_request": True,
        "enable_finder_module": True,
        "enable_altdns_module": True,
        "enable_enrich_module": True,
        "enable_takeover_check": False,
        "http_request_port": "small",
        "result_export_alive": False,
        "result_save_format": "csv",
        "result_save_path": None
    },
    "providers_api": {
        "censys_api_id": "",
        "censys_api_secret": "",
        "binaryedge_api": "",
        "chinaz_api": "",
        "bing_api_id": "",
        "bing_api_key": "",
        "securitytrails_api": "",
        "fofa_api_email": "",
        "fofa_api_key": "",
        "google_api_id": "",
        "google_api_key": "",
        "riskiq_api_username": "",
        "riskiq_api_key": "",
        "shodan_api_key": "",
        "threatbook_api_key": "",
        "virustotal_api_key": "",
        "zoomeye_api_usermail": "",
        "zoomeye_api_password": "",
        "spyse_api_token": "",
        "circl_api_username": "",
        "circl_api_password": "",
        "dnsdb_api_key": "",
        "ipv4info_api_key": "",
        "passivedns_api_addr": "",
        "passivedns_api_token": "",
        "github_api_user": "",
        "github_api_token": "",
        "cloudflare_api_token": "",
        "hunter_api_key": "",
        "fullhunt_api_key": ""
    }
}


def has_config_file() -> bool:
    return os.path.exists(CONFIG_FILE)

def load_settings() -> Dict[str, Any]:
    # Strict: only use config/app.json; auto-create if missing for migration convenience
    data = None
    try:
        if not os.path.exists(CONFIG_FILE):
            try:
                os.makedirs(CONFIG_DIR, exist_ok=True)
                # Ensure dicts/subdomains directories exist
                os.makedirs(os.path.join(CONFIG_DIR, "dicts"), exist_ok=True)
                os.makedirs(os.path.join(CONFIG_DIR, "subdomains"), exist_ok=True)
                with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                    json.dump(DEFAULTS, f, ensure_ascii=False, indent=2)
            except Exception:
                pass
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except Exception:
        data = None
    if data is None:
        return json.loads(json.dumps(DEFAULTS))
    # merge defaults
    def deep_merge(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(a)
        for k, v in b.items():
            if k in out and isinstance(out[k], dict) and isinstance(v, dict):
                out[k] = deep_merge(out[k], v)
            else:
                out[k] = v
        return out
    return deep_merge(DEFAULTS, data)


def save_settings(data: Dict[str, Any]) -> None:
    # Write to single canonical config file
    try:
        with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def get_remote_config() -> Dict[str, Any]:
    url = os.getenv("REMOTE_API_URL", "").strip()
    token = os.getenv("REMOTE_API_TOKEN", "").strip()
    if url and token:
        return {"enabled": True, "api_url": url, "token": token}
    # prefer app settings
    try:
        s = load_settings()
        r = s.get("remote", {})
        host = str(r.get("host", "")).strip()
        scheme = str(r.get("scheme", "https")).strip() or "https"
        port_val = r.get("port", None)
        port = None
        try:
            port = int(port_val) if port_val is not None else None
        except Exception:
            port = None
        pw = str(r.get("password", "")).strip()
        if not pw:
            pw = str(r.get("token", "")).strip()
        token2 = pw
        # 只有当host和token都存在时才认为已配置
        if host and token2:
            # If user entered a full URL, honor it directly
            if host.startswith("http://") or host.startswith("https://"):
                return {"enabled": True, "api_url": host.rstrip("/"), "token": token2}
            # If user entered host:port in host field, extract port
            if ":" in host and not host.startswith("["):
                try:
                    h, p = host.rsplit(":", 1)
                    if p.isdigit():
                        host = h
                        port = int(p)
                except Exception:
                    pass
            api_url = f"{scheme}://{host}" + (f":{port}" if port is not None else "")
            return {"enabled": True, "api_url": api_url, "token": token2}
    except Exception:
        pass
    app_cfg_path = os.path.join(CONFIG_DIR, "app.json")
    if os.path.exists(app_cfg_path):
        try:
            with open(app_cfg_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            remote = cfg.get("remote") or {}
            api_url = str(remote.get("api_url", "")).strip()
            api_token = str(remote.get("token", "")).strip()
            if api_url and api_token:
                return {"enabled": True, "api_url": api_url, "token": api_token}
        except Exception:
            pass
    return {"enabled": False}
