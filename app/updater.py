import json
import requests
import re
import os
from dataclasses import asdict

# Output file path relative to this script
# app/updater.py -> ../config/fingerprints.json
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_FILE = os.path.join(BASE_DIR, 'config', 'fingerprints.json')

# URLs
URL_0X727 = "https://raw.githubusercontent.com/0x727/FingerprintHub/main/web_fingerprint_v3.json"
URL_EHOLE = "https://raw.githubusercontent.com/EdgeSecurityTeam/EHole/main/finger.json"
URL_WAPPALYZER = "https://raw.githubusercontent.com/wappalyzer/wappalyzer/master/src/technologies.json"

def fetch_json(url):
    try:
        print(f"Fetching {url}...")
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        r = requests.get(url, timeout=20, headers=headers)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        print(f"Error fetching {url}: {e}")
    return None

def parse_0x727(data):
    """
    Parse 0x727 FingerprintHub v3 format.
    {
        "name": "08cms",
        "path": "/",
        "request_method": "get",
        "keyword": ["content=\"08cms"],
        "headers": {},
        "favicon_hash": []
    }
    """
    results = []
    if not isinstance(data, list):
        return results

    for item in data:
        name = item.get("name")
        if not name: continue
        
        # Determine category (Heuristic)
        category = "Web"
        lower_name = name.lower()
        if "oa" in lower_name: category = "OA"
        elif "vpn" in lower_name or "firewall" in lower_name: category = "Device"
        elif "cms" in lower_name: category = "CMS"
        
        # Determine Criticality
        critical = False
        critical_keywords = ['oa', 'vpn', 'firewall', 'admin', 'manage', 'system', 'console']
        if any(k in lower_name for k in critical_keywords):
            critical = True

        fp = {
            "name": name,
            "category": category,
            "critical": critical,
            "headers": {},
            "body": [],
            "meta": {},
            "path": [],
            "favicon_hash": []
        }
        
        # Body Keywords
        if "keyword" in item and isinstance(item["keyword"], list):
            fp["body"] = item["keyword"]
            
        # Headers
        if "headers" in item and isinstance(item["headers"], dict):
            fp["headers"] = item["headers"]
            
        # Favicon
        if "favicon_hash" in item and isinstance(item["favicon_hash"], list):
            cleaned_hashes = []
            for h in item["favicon_hash"]:
                try:
                    cleaned_hashes.append(int(h))
                except: pass
            fp["favicon_hash"] = cleaned_hashes
            
        # Path
        p = item.get("path", "/")
        if p and p != "/":
             fp["path"].append(p)
             
        results.append(fp)
    return results

def parse_ehole(data):
    """
    Parse EHole format.
    {
        "fingerprint": [
            {
                "cms": "致远OA",
                "method": "keyword",
                "location": "body",
                "keyword": ["/seeyon/USER-DATA/IMAGES/LOGIN/login.gif"]
            }
        ]
    }
    """
    results = []
    if not isinstance(data, dict) or "fingerprint" not in data:
        return results
        
    for item in data["fingerprint"]:
        name = item.get("cms")
        if not name: continue
        
        category = "Web"
        lower_name = name.lower()
        if "oa" in lower_name: category = "OA"
        elif "vpn" in lower_name: category = "Device"
        
        critical = False
        critical_keywords = ['oa', 'vpn', 'firewall', 'admin']
        if any(k in lower_name for k in critical_keywords):
            critical = True
            
        fp = {
            "name": name,
            "category": category,
            "critical": critical,
            "headers": {},
            "body": [],
            "meta": {},
            "path": [],
            "favicon_hash": []
        }
        
        location = item.get("location", "body")
        keywords = item.get("keyword", [])
        
        if location == "body":
            fp["body"] = keywords
        elif location == "header":
            for k in keywords:
                fp["headers"]["Server"] = k # Rough approximation
                
        results.append(fp)
    return results

def parse_wappalyzer(data):
    """
    Parse Wappalyzer technologies.json (subset mapping).
    Extract simple header and html patterns to our schema.
    """
    results = []
    try:
        techs = data.get("technologies") or data
        if not isinstance(techs, list):
            return results
        for t in techs:
            name = t.get("name")
            if not name: 
                continue
            categories = t.get("categories") or []
            category = "Web"
            if categories:
                # categories are numeric IDs; keep generic
                category = "Tech"
            fp = {
                "name": name,
                "category": category,
                "critical": False,
                "headers": {},
                "body": [],
                "meta": {},
                "path": [],
                "favicon_hash": []
            }
            headers_map = t.get("headers") or {}
            for hk, hv in headers_map.items():
                # hv can be regex; store as plain for simple contains
                if isinstance(hv, str):
                    fp["headers"][hk] = hv
            html = t.get("html")
            if isinstance(html, list):
                # take plain strings (regex left as-is)
                fp["body"].extend([s for s in html if isinstance(s, str)])
            elif isinstance(html, str):
                fp["body"].append(html)
            # simple implies meta patterns
            implies = t.get("implies") or []
            for imp in implies:
                if isinstance(imp, str):
                    fp["body"].append(imp)
            results.append(fp)
    except Exception as e:
        print(f"Error parsing Wappalyzer: {e}")
    return results

def main():
    final_list = []
    
    # 1. Fetch 0x727
    data_727 = fetch_json(URL_0X727)
    if data_727:
        parsed = parse_0x727(data_727)
        print(f"Parsed {len(parsed)} from 0x727 FingerprintHub")
        final_list.extend(parsed)
        
    # 2. Fetch EHole
    data_ehole = fetch_json(URL_EHOLE)
    if data_ehole:
        parsed = parse_ehole(data_ehole)
        print(f"Parsed {len(parsed)} from EHole")
        final_list.extend(parsed)
        
    # 3. Fetch Wappalyzer
    data_wapp = fetch_json(URL_WAPPALYZER)
    if data_wapp:
        parsed = parse_wappalyzer(data_wapp)
        print(f"Parsed {len(parsed)} from Wappalyzer")
        final_list.extend(parsed)
        
    # 4. Deduplication (ByName)
    merged = {}
    for fp in final_list:
        name = fp["name"]
        if name not in merged:
            merged[name] = fp
        else:
            # Merge
            existing = merged[name]
            existing["body"].extend(fp["body"])
            existing["headers"].update(fp["headers"])
            existing["favicon_hash"].extend(fp["favicon_hash"])
            existing["path"].extend(fp["path"])
            existing["body"] = list(set(existing["body"]))
            existing["favicon_hash"] = list(set(existing["favicon_hash"]))
            existing["path"] = list(set(existing["path"]))
            
    final_output = list(merged.values())
    
    # Ensure directory exists
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    
    # Atomic write to prevent readers seeing partial file
    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, 'w', encoding='utf-8') as f:
        json.dump(final_output, f, indent=4, ensure_ascii=False)
    os.replace(tmp_file, OUTPUT_FILE)
    print(f"Saved {len(final_output)} fingerprints to {OUTPUT_FILE}")

if __name__ == '__main__':
    main()
