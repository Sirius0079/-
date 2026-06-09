import base64
import requests
import json
import logging

class FofaClient:
    def __init__(self, email, key, proxy=None):
        self.email = (email or "").strip()
        self.key = (key or "").strip()
        self.proxy = proxy
        self.base_hosts = ["https://fofa.info", "https://fofa.so"]
        self.search_path = "/api/v1/search/all"
        self.info_path = "/api/v1/info/my"

    def _build_proxies(self):
        proxies = {}
        if self.proxy:
            p_host = getattr(self.proxy, 'host', None)
            p_port = getattr(self.proxy, 'port', None)
            p_user = getattr(self.proxy, 'username', None)
            p_pass = getattr(self.proxy, 'password', None)
            if p_host and p_port:
                auth = ""
                if p_user and p_pass:
                    auth = f"{p_user}:{p_pass}@"
                proxy_url = f"http://{auth}{p_host}:{p_port}"
                proxies = {"http": proxy_url, "https": proxy_url}
        return proxies

    def _headers(self):
        return {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36",
            "Accept": "application/json",
        }

    def search(self, query, size=100, fields="ip,port,protocol,host,title,server,product,country_name,as_number,as_organization"):
        """
        Search FOFA for the given query.
        Returns a list of results or raises an exception.
        """
        if not self.email or not self.key:
            raise ValueError("Email and API Key are required.")
            
        qbase64 = base64.b64encode(query.encode('utf-8')).decode('utf-8')
        params = {
            "email": self.email,
            "key": self.key,
            "qbase64": qbase64,
            "size": size,
            "fields": fields
        }
        
        proxies = self._build_proxies()

        last_err = None
        for host in self.base_hosts:
            url = f"{host}{self.search_path}"
            try:
                response = requests.get(url, params=params, timeout=30, proxies=proxies, headers=self._headers())
                response.raise_for_status()
                data = response.json()
                if data.get("error"):
                    last_err = data.get("errmsg", "Unknown error")
                    continue
                return data.get("results", [])
            except requests.exceptions.RequestException as e:
                last_err = str(e)
                continue
            except ValueError:
                last_err = "Unexpected response"
                continue
        raise Exception(f"FOFA API Error: {last_err or 'Unknown error'}")

    def get_user_info(self):
        """
        Get user info (check balance/validity).
        """
        proxies = self._build_proxies()
        last_err = None
        for host in self.base_hosts:
            url = f"{host}{self.info_path}"
            params = {
                "email": self.email,
                "key": self.key
            }
            try:
                response = requests.get(url, params=params, timeout=10, proxies=proxies, headers=self._headers())
                response.raise_for_status()
                return response.json()
            except Exception as e:
                last_err = str(e)
                continue
        return {"error": True, "errmsg": last_err or "Unknown error"}
