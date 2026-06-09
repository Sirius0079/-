"""
Asynchronous Port and Directory Scanner Core
Replaces the old threaded scanner with asyncio for higher concurrency (Masscan-like speed in Python).
"""
import asyncio
import socket
import ipaddress
import time
import re
import struct
import random
from typing import List, Dict, Optional, Tuple, Set, Union
from dataclasses import dataclass, field
import aiohttp
import aiodns
from urllib.parse import urljoin, urlparse
import hashlib
import ssl
import json
import os

# Disable SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import socks  # PySocks
except Exception:
    socks = None

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/121.0"
]

def murmurhash3_32(key, seed=0):
    """Pure Python implementation of MurmurHash3 (32-bit)."""
    def fmix(h):
        h ^= h >> 16
        h = (h * 0x85ebca6b) & 0xFFFFFFFF
        h ^= h >> 13
        h = (h * 0xc2b2ae35) & 0xFFFFFFFF
        h ^= h >> 16
        return h

    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    r1 = 15
    r2 = 13
    m = 5
    n = 0xe6546b64

    h1 = seed
    
    if isinstance(key, str):
        key = key.encode('utf-8')
        
    l = len(key)
    nblocks = l // 4
    
    # Process blocks
    for i in range(nblocks):
        k1 = struct.unpack('<I', key[i*4:(i+1)*4])[0]
        
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << r1) | (k1 >> (32 - r1))) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        
        h1 = (h1 ^ k1)
        h1 = ((h1 << r2) | (h1 >> (32 - r2))) & 0xFFFFFFFF
        h1 = (h1 * m + n) & 0xFFFFFFFF

    # Process tail
    k1 = 0
    tail_index = nblocks * 4
    tail_len = l & 3
    
    if tail_len >= 3:
        k1 ^= key[tail_index + 2] << 16
    if tail_len >= 2:
        k1 ^= key[tail_index + 1] << 8
    if tail_len >= 1:
        k1 ^= key[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << r1) | (k1 >> (32 - r1))) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= l
    h1 = fmix(h1)
    
    # Return signed 32-bit int to match mmh3 library behavior for some systems
    if h1 & 0x80000000:
        return -((h1 ^ 0xFFFFFFFF) + 1)
    return h1

@dataclass
class Fingerprint:
    name: str
    category: str # 'CMS', 'Server', 'Framework', 'Exposure', 'Language'
    critical: bool = False # RedTeam relevant
    headers: Dict[str, str] = field(default_factory=dict)
    body: List[str] = field(default_factory=list)
    meta: Dict[str, str] = field(default_factory=dict)
    path: List[str] = field(default_factory=list)
    favicon_hash: List[int] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data):
        return cls(**data)

# Default Core Fingerprints (Fallback)
DEFAULT_FINGERPRINTS = [
    Fingerprint("WordPress", "CMS", False, body=["wp-content", "wp-includes"], meta={"generator": "WordPress"}, path=["/wp-login.php", "/wp-includes/"]),
    Fingerprint("Joomla", "CMS", False, body=["Joomla!"], meta={"generator": "Joomla"}, path=["/administrator/"]),
    Fingerprint("Drupal", "CMS", False, meta={"generator": "Drupal"}, headers={"X-Generator": "Drupal"}),
    Fingerprint("Git Exposure", "Exposure", True, path=["/.git/config", "/.git/HEAD"]),
    Fingerprint("SVN Exposure", "Exposure", True, path=["/.svn/entries"]),
    Fingerprint("Spring Boot", "Framework", True, body=["Whitelabel Error Page"], favicon_hash=[116323821, 0]), 
    Fingerprint("Tomcat", "Server", False, body=["Apache Tomcat"], favicon_hash=[-2094857636, -1343165971]), 
    Fingerprint("PHP", "Language", False, headers={"X-Powered-By": "PHP"}),
    Fingerprint("ASP.NET", "Language", False, headers={"X-Powered-By": "ASP.NET"}),
    Fingerprint("Nginx", "Server", False, headers={"Server": "nginx"}),
    Fingerprint("Apache", "Server", False, headers={"Server": "Apache"}),
    Fingerprint("ThinkPHP", "Framework", True, headers={"X-Powered-By": "ThinkPHP"}),
    Fingerprint("Shiro", "Framework", True, headers={"Set-Cookie": "rememberMe"}, favicon_hash=[-486486662]),
    Fingerprint("WebLogic", "Server", True, body=["Hypertext Transfer Protocol -- HTTP/1.1", "Error 404--Not Found"], favicon_hash=[-32087654, -2122301532]), 
    Fingerprint("Struts2", "Framework", True, body=[".action", ".do"]),
    Fingerprint("Laravel", "Framework", False, headers={"Set-Cookie": "laravel_session"}),
    Fingerprint("Django", "Framework", False, headers={"Set-Cookie": "csrftoken"}),
    Fingerprint("Flask", "Framework", False, headers={"Server": "Werkzeug"}),
    Fingerprint("Swagger UI", "Exposure", False, body=["swagger-ui"], path=["/swagger-ui.html", "/v2/api-docs"]),
    Fingerprint("Actuator", "Exposure", True, path=["/actuator", "/actuator/env", "/env"]),
    Fingerprint("WEB-INF", "Exposure", True, path=["/WEB-INF/web.xml"]),
    Fingerprint("Ruoyi", "Framework", True, body=["若依", "RuoYi"], favicon_hash=[209462524]), 
    Fingerprint("F5 BIG-IP", "Device", True, favicon_hash=[-335242539]),
    Fingerprint("Jenkins", "CI/CD", True, headers={"X-Jenkins": ""}, favicon_hash=[275816913, -1708680009, 815863126]),
    Fingerprint("JBoss", "Server", True, body=["Welcome to JBoss", "JBoss Web"]),
    Fingerprint("Fastjson", "Library", True, body=["fastjson-version"]),
    # Enterprise & OA
    Fingerprint("Seeyon OA", "OA", True, body=["/seeyon/"], favicon_hash=[-185960467]),
    Fingerprint("Weaver OA", "OA", True, body=["/ispirit/"], favicon_hash=[1578525679]),
    Fingerprint("Tongda OA", "OA", True, body=["/ispirit/"], favicon_hash=[-759108386]),
    Fingerprint("Landray OA", "OA", True, body=["sys/ui/extend/theme/default/style/icon.css"], favicon_hash=[1969623838]),
    Fingerprint("Nacos", "Middleware", True, body=["<title>Nacos</title>"], favicon_hash=[975611995, 1269363577]),
    Fingerprint("Sentinel", "Middleware", True, body=["<title>Sentinel</title>"], favicon_hash=[-193902347]),
    Fingerprint("Portainer", "DevOps", True, body=["portainer.io"], favicon_hash=[-1774288018]),
    Fingerprint("Grafana", "DevOps", False, body=["Grafana"], favicon_hash=[-1684946609]),
    Fingerprint("Kibana", "DevOps", False, body=["kibana"], favicon_hash=[-643195222]),
    Fingerprint("GitLab", "DevOps", False, body=["GitLab"], favicon_hash=[1278323681]),
    Fingerprint("ActiveMQ", "Middleware", True, body=["ActiveMQ"], favicon_hash=[1263886561]),
    Fingerprint("RabbitMQ", "Middleware", True, body=["RabbitMQ"], favicon_hash=[1475013063]),
    Fingerprint("Metabase", "BI", True, body=["Metabase"], favicon_hash=[2003923067]),
    Fingerprint("Harbor", "DevOps", True, body=["<title>Harbor</title>"], favicon_hash=[1477969307]),
    Fingerprint("Confluence", "Wiki", False, headers={"X-Confluence-Request-Time": ""}, favicon_hash=[-305179312]),
    Fingerprint("Jira", "Project", False, headers={"X-Jira-Request-Time": ""}),
    Fingerprint("Sangfor VPN", "Device", True, body=["Sangfor"], favicon_hash=[500258139]),
    Fingerprint("Zabbix", "DevOps", False, body=["Zabbix"], favicon_hash=[892542251]),
    Fingerprint("VMware vSphere", "Virtualization", True, body=["vSphere"], favicon_hash=[132145325]),
    Fingerprint("Hikvision", "IoT", True, body=["Hikvision"], favicon_hash=[114213125]),
]


@dataclass
class ProxyConfig:
    proxy_type: str = None  # 'socks4', 'socks5', 'http'
    host: str = None
    port: int = None
    username: str = None
    password: str = None
    
    @property
    def enabled(self) -> bool:
        return bool(self.host and self.port)

    @property
    def url(self) -> Optional[str]:
        if not self.enabled:
            return None
        # aiohttp proxy format
        scheme = (self.proxy_type or "").strip() or "socks5"
        auth = ""
        if self.username and self.password and scheme == "http":
            auth = f"{self.username}:{self.password}@"
        return f"{scheme}://{auth}{self.host}:{self.port}"

    def get_aiohttp_proxy(self) -> Optional[str]:
        if not self.enabled:
            return None
        # 仅在 HTTP 代理时返回给 aiohttp；Socks 由端口扫描层单独处理
        if (self.proxy_type or "").lower() == "http":
            if self.username and self.password:
                return f"http://{self.username}:{self.password}@{self.host}:{self.port}"
            return f"http://{self.host}:{self.port}"
        return None

@dataclass
class Probe:
    name: str
    protocol: str # 'tcp', 'udp'
    payload: bytes
    matchers: List[Dict[str, str]] # [{'pattern': 'regex', 'service': 'name', 'version_group': 1}]

# Common ports mapping for fallback
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s", 
    1433: "ms-sql-s", 1521: "oracle", 3306: "mysql", 3389: "ms-wbt-server", 
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy", 
    8443: "https-alt", 27017: "mongodb"
}

# Structured Probe Dictionary (Lightweight Nmap-style)
PROBE_DICT = {
    'NULL': [
        Probe('NULL', 'tcp', b'', [
            {'pattern': r'^SSH-([\d.]+)-.*', 'service': 'ssh', 'version_group': 1},
            {'pattern': r'^220 (VsFTPd|ProFTPD|FileZilla)', 'service': 'ftp', 'version_group': 1},
            {'pattern': r'^220.*FTP', 'service': 'ftp', 'version_string': 'Generic FTP'},
            {'pattern': r'^220.*(Postfix|Sendmail|Exim)', 'service': 'smtp', 'version_group': 1},
            {'pattern': r'^220.*SMTP', 'service': 'smtp', 'version_string': 'Generic SMTP'},
            {'pattern': r'^\+OK.*POP3', 'service': 'pop3', 'version_string': 'Generic POP3'},
            {'pattern': r'^\* OK.*IMAP', 'service': 'imap', 'version_string': 'Generic IMAP'},
            {'pattern': r'RFB (\d\d\d\.\d\d\d)', 'service': 'vnc', 'version_group': 1},
        ])
    ],
    'Generic': [
        Probe('GenericLines', 'tcp', b'\r\n\r\n', [
            {'pattern': r'Server: ([\w\/\.\-\_]+)', 'service': 'http', 'version_group': 1},
            {'pattern': r'<title>(.*?)</title>', 'service': 'http', 'version_group': 1},
            {'pattern': r'^HTTP/1\.[01] \d\d\d', 'service': 'http', 'version_string': 'HTTP Response'},
        ]),
        Probe('GetRequest', 'tcp', b'GET / HTTP/1.0\r\n\r\n', [
            {'pattern': r'Server: ([\w\/\.\-\_]+)', 'service': 'http', 'version_group': 1},
            {'pattern': r'<title>(.*?)</title>', 'service': 'http', 'version_group': 1},
            {'pattern': r'^HTTP/1\.[01] \d\d\d', 'service': 'http', 'version_string': 'HTTP Response'},
        ]),
        Probe('HTTPOptions', 'tcp', b'OPTIONS / HTTP/1.0\r\n\r\n', [
            {'pattern': r'^HTTP/1\.[01] \d\d\d', 'service': 'http', 'version_string': 'HTTP Options'},
        ]),
        Probe('Help', 'tcp', b'help\r\n', [
            {'pattern': r'214', 'service': 'ftp', 'version_string': 'Help Response'},
        ])
    ],
    'Specific': [
        # Database
        Probe('Redis_PING', 'tcp', b'*1\r\n$4\r\nPING\r\n', [
            {'pattern': r'\+PONG', 'service': 'redis', 'version_string': 'Unauthenticated'},
            {'pattern': r'-NOAUTH', 'service': 'redis', 'version_string': 'Auth Req'},
            {'pattern': r'redis_version:([\d\.]+)', 'service': 'redis', 'version_group': 1},
        ]),
        Probe('MySQL_Handshake', 'tcp', b'\x00\x00\x00\x0a\x35\x2e\x35\x2e\x32\x2d\x6d\x32\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', [
             {'pattern': r'(5\.\d+\.\d+)', 'service': 'mysql', 'version_group': 1},
             {'pattern': r'(8\.\d+\.\d+)', 'service': 'mysql', 'version_group': 1},
             {'pattern': r'(MariaDB)', 'service': 'mysql', 'version_group': 1},
        ]),
        Probe('Postgres_Startup', 'tcp', b'\x00\x00\x00\x08\x04\xd2\x16\x2f', [
             {'pattern': r'SCRAM-SHA-256', 'service': 'postgresql', 'version_string': 'Auth Req'},
             {'pattern': r'FATAL', 'service': 'postgresql', 'version_string': 'Error'},
        ]),
        Probe('MongoDB_BuildInfo', 'tcp', b'\x3a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00\x61\x64\x6d\x69\x6e\x2e\x24\x63\x6d\x64\x00\x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10\x62\x75\x69\x6c\x64\x49\x6e\x66\x6f\x00\x01\x00\x00\x00\x00', [
             {'pattern': r'"version" : "([\d\.]+)"', 'service': 'mongodb', 'version_group': 1},
        ]),
        Probe('Memcached_Stats', 'tcp', b'stats\r\n', [
             {'pattern': r'STAT pid', 'service': 'memcached', 'version_string': 'Unauthenticated'},
        ]),
        # Middleware
        Probe('WebLogic_T3', 'tcp', b't3 12.2.1\nAS:255\nHL:19\nMS:10000000\n\n', [
            {'pattern': r'HELO', 'service': 'weblogic', 'version_string': 'T3 Enabled'},
            {'pattern': r'12\.\d+\.\d+', 'service': 'weblogic', 'version_group': 0},
        ]),
        Probe('Elasticsearch', 'tcp', b'GET / HTTP/1.0\r\n\r\n', [
            {'pattern': r'"number" : "([\d\.]+)"', 'service': 'elasticsearch', 'version_group': 1},
        ]),
        # Remote Access
        Probe('RDP_Connect', 'tcp', b'\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x02\x00\x00\x00', [
            {'pattern': r'^\x03\x00\x00', 'service': 'ms-wbt-server', 'version_string': 'RDP'},
        ]),
        Probe('SMB_Negotiate', 'tcp', b'\x00\x00\x00\x2f\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x88\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', [
            {'pattern': r'^\x00\x00\x00.\xffSMB', 'service': 'microsoft-ds', 'version_string': 'SMB'},
        ]),
    ]
}

# Port to Probe Mapping for prioritization
PORT_PROBE_MAP = {
    80: ['Generic'], 443: ['Generic'], 8080: ['Generic'], 8443: ['Generic'], 8000: ['Generic'], 8081: ['Generic'], 8008: ['Generic'],
    21: ['NULL', 'Generic'], 25: ['NULL', 'Generic'], 110: ['NULL', 'Generic'], 143: ['NULL', 'Generic'],
    3306: ['Specific'], 5432: ['Specific'], 6379: ['Specific'], 27017: ['Specific'], 11211: ['Specific'],
    7001: ['Specific'], 9000: ['Specific'], 9200: ['Specific'],
    3389: ['Specific'], 445: ['Specific'], 5900: ['NULL']
}

class AsyncPortScanner:
    """
    Asyncio-based port scanner.
    Refactored to Layered Probing (Passive -> Active).
    """

    # 标准 nmap TOP 100 端口列表（去重后精确100个）
    TOP_100_PORTS = [
        7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
        119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
        515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
        1028, 1029, 1110, 1433, 1434, 1521, 1524, 1604, 1720, 1723, 1755, 1900, 2000,
        2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
        5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
        8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
        49153, 49154, 49155, 49156, 49157
    ]

    # 标准 nmap TOP 1000 端口列表
    TOP_1000_PORTS = [
        1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 24, 25, 26, 30, 32, 33, 37, 42, 43, 49, 53, 67, 68, 69, 70, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106,
        109, 110, 111, 113, 119, 125, 135, 137, 138, 139, 143, 144, 146, 161, 163, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301,
        306, 311, 340, 366, 389, 407, 416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512, 513, 514, 515, 517, 518, 520, 521,
        522, 523, 524, 525, 526, 530, 531, 532, 533, 540, 542, 543, 544, 545, 546, 547, 548, 550, 554, 556, 560, 563, 564, 587, 588, 593, 616,
        617, 625, 631, 636, 646, 647, 648, 651, 652, 653, 654, 660, 666, 667, 668, 681, 683, 687, 691, 700, 705, 709, 711, 714, 720, 722, 726,
        749, 765, 777, 783, 787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992, 993, 995, 999, 1000,
        1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037,
        1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058, 1059, 1060, 1061,
        1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1071, 1072, 1073, 1074, 1075, 1076, 1077, 1078, 1079, 1080, 1081, 1082, 1083, 1084, 1085,
        1086, 1087, 1088, 1089, 1090, 1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100, 1102, 1104, 1105, 1106, 1107, 1108, 1110, 1111, 1112,
        1113, 1114, 1117, 1119, 1121, 1122, 1123, 1124, 1126, 1130, 1131, 1132, 1137, 1138, 1141, 1145, 1147, 1148, 1149, 1151, 1152, 1154, 1163, 1164,
        1165, 1166, 1169, 1174, 1175, 1183, 1185, 1186, 1187, 1192, 1198, 1199, 1201, 1213, 1216, 1217, 1218, 1233, 1234, 1236, 1244, 1247, 1248, 1259,
        1271, 1272, 1277, 1287, 1296, 1300, 1301, 1309, 1310, 1311, 1322, 1328, 1334, 1352, 1417, 1433, 1434, 1443, 1455, 1461, 1494, 1500, 1501,
        1503, 1521, 1524, 1533, 1556, 1580, 1583, 1594, 1600, 1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1721, 1723, 1755, 1761,
        1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864, 1875, 1900, 1914, 1935, 1947, 1971, 1972, 1974, 1984, 1998, 1999, 2000, 2001,
        2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2013, 2020, 2021, 2022, 2030, 2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045, 2046,
        2047, 2048, 2049, 2065, 2068, 2099, 2100, 2103, 2105, 2106, 2107, 2111, 2119, 2121, 2126, 2135, 2144, 2160, 2161, 2170, 2179, 2190, 2191,
        2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323, 2366, 2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500, 2522, 2525, 2557, 2600, 2601,
        2602, 2604, 2605, 2607, 2608, 2638, 2701, 2702, 2710, 2717, 2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910, 2920, 2967, 2968, 2998,
        3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017, 3030, 3031, 3052, 3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261, 3268, 3269, 3283,
        3300, 3301, 3306, 3322, 3323, 3324, 3325, 3333, 3351, 3367, 3369, 3370, 3371, 3372, 3389, 3390, 3404, 3476, 3493, 3500, 3517, 3527,
        3546, 3551, 3580, 3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826, 3827, 3828, 3851, 3869, 3871, 3878, 3880,
        3889, 3905, 3914, 3918, 3920, 3945, 3971, 3986, 3995, 3998, 4000, 4001, 4002, 4003, 4004, 4005, 4006, 4045, 4111, 4125, 4126, 4129, 4224,
        4242, 4279, 4321, 4343, 4443, 4444, 4445, 4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998, 5000, 5001, 5002, 5003, 5004, 5009,
        5030, 5033, 5050, 5051, 5054, 5060, 5061, 5080, 5087, 5100, 5101, 5102, 5120, 5190, 5200, 5214, 5221, 5222, 5225, 5226, 5269, 5280,
        5298, 5357, 5405, 5414, 5431, 5432, 5440, 5500, 5510, 5544, 5550, 5555, 5560, 5566, 5631, 5633, 5666, 5678, 5679, 5718, 5730, 5800,
        5801, 5802, 5810, 5811, 5815, 5822, 5850, 5859, 5862, 5877, 5900, 5901, 5902, 5903, 5904, 5906, 5907, 5910, 5911, 5915, 5922, 5925,
        5960, 5961, 5962, 5963, 5987, 5988, 5989, 5998, 5999, 6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6100, 6101,
        6106, 6112, 6123, 6129, 6156, 6346, 6389, 6502, 6503, 6510, 6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666, 6667, 6668, 6669,
        6689, 6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001, 7002, 7003, 7004, 7007, 7008, 7019, 7025, 7070,
        7100, 7103, 7106, 7200, 7201, 7402, 7435, 7443, 7496, 7512, 7625, 7627, 7676, 7741, 7777, 7778, 7800, 7810, 7878, 7900, 7911,
        7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002, 8007, 8008, 8009, 8010, 8011, 8021, 8022, 8030, 8042, 8045, 8080, 8081, 8082,
        8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192, 8193, 8194, 8200, 8222, 8254, 8290, 8291, 8292,
        8300, 8333, 8383, 8400, 8402, 8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701, 8800, 8873, 8888, 8899, 8994, 9000, 9001, 9002,
        9003, 9009, 9010, 9011, 9040, 9050, 9071, 9080, 9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110, 9111, 9200, 9207, 9220,
        9290, 9415, 9418, 9485, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900, 9910, 9922,
        9943, 9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003, 10004, 10009, 10010, 10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566,
        10616, 10617, 10621, 10626, 10628, 10629, 10778, 11110, 11111, 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783, 14000, 14238,
        14441, 14442, 15000, 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012, 16016, 16018, 16080, 16113, 16992, 16993, 17877, 17988, 18040,
        18101, 18988, 19101, 19283, 19315, 19350, 19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 22222, 22639, 22939, 23502, 24444, 24800,
        25734, 25735, 26214, 27000, 27352, 27353, 27355, 27356, 27715, 28201, 30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772,
        32773, 32774, 32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 33354, 33899, 34571, 34572, 34573, 35500, 38292,
        40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45678, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163,
        49165, 49167, 49175, 49176, 49400, 49999, 50000, 50001, 50002, 50003, 50006, 50300, 50389, 50500, 50636, 50800, 51103, 51493, 52673, 52822,
        52848, 52869, 54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294, 57797, 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623,
        64680, 65000, 65129, 65389
    ] 

    def __init__(self, proxy_config: ProxyConfig = None, rate_limit: int = 1000, concurrency: int = 500, timeout_ms: int = 1000):
        self.proxy_config = proxy_config or ProxyConfig()
        self.rate_limit = rate_limit
        self.semaphore = asyncio.Semaphore(concurrency)
        self.timeout = timeout_ms / 1000.0
        self.stop_event = asyncio.Event()
        self.results = []
        self._favicon_cache = {} # Cache for favicon hashes
        self.fingerprints = []
        self.load_fingerprints()

    # -------- SOCKS Helpers (Blocking, wrapped for asyncio) --------
    def _socks_blocking_connect_and_read(self, host: str, port: int, read_bytes: int = 1024, tls: bool = False) -> Tuple[bool, bytes]:
        if socks is None:
            return False, b""
        try:
            scheme = (self.proxy_config.proxy_type or "socks5").lower()
            if scheme not in ("socks5", "socks4", "socks4a"):
                return False, b""
            sock = socks.socksocket()
            ptype = socks.SOCKS5 if "5" in scheme else socks.SOCKS4
            auth = None
            if self.proxy_config.username and self.proxy_config.password:
                auth = (self.proxy_config.username, self.proxy_config.password)
            sock.set_proxy(ptype, self.proxy_config.host, int(self.proxy_config.port), username=(auth[0] if auth else None), password=(auth[1] if auth else None))
            sock.settimeout(self.timeout)
            sock.connect((host, int(port)))
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            try:
                data = sock.recv(read_bytes)
            except Exception:
                data = b""
            try:
                sock.close()
            except Exception:
                pass
            return True, data or b""
        except Exception:
            return False, b""

    def _socks_blocking_probe(self, host: str, port: int, payload: bytes, tls: bool = False) -> Tuple[bool, bytes]:
        if socks is None:
            return False, b""
        try:
            scheme = (self.proxy_config.proxy_type or "socks5").lower()
            if scheme not in ("socks5", "socks4", "socks4a"):
                return False, b""
            sock = socks.socksocket()
            ptype = socks.SOCKS5 if "5" in scheme else socks.SOCKS4
            auth = None
            if self.proxy_config.username and self.proxy_config.password:
                auth = (self.proxy_config.username, self.proxy_config.password)
            sock.set_proxy(ptype, self.proxy_config.host, int(self.proxy_config.port), username=(auth[0] if auth else None), password=(auth[1] if auth else None))
            sock.settimeout(self.timeout)
            sock.connect((host, int(port)))
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            if payload:
                sock.sendall(payload)
            data = b""
            try:
                data = sock.recv(4096)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
            return True, data
        except Exception:
            return False, b""

    def load_fingerprints(self):
        """
        Load fingerprints from external file or use defaults.
        """
        self.fingerprints = []
        loaded = False
        
        try:
            # Try to load from fingerprints.json (prefer config/, fallback to data/)
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            path_cfg = os.path.join(base_dir, 'config', 'fingerprints.json')
            path_data = os.path.join(base_dir, 'data', 'fingerprints.json')
            path = path_cfg if os.path.exists(path_cfg) else path_data
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for item in data:
                        self.fingerprints.append(Fingerprint.from_dict(item))
                loaded = True
        except Exception as e:
            print(f"Error loading fingerprints.json: {e}")
        
        if not loaded:
            self.fingerprints = DEFAULT_FINGERPRINTS

    def parse_targets(self, items: List[str]) -> List[str]:
        out = []
        for raw in items:
            raw = raw.strip()
            if not raw: continue
            if '/' in raw:
                try:
                    net = ipaddress.ip_network(raw, strict=False)
                    out.extend([str(ip) for ip in net.hosts()])
                except:
                    out.append(raw)
            else:
                out.append(raw)
        return list(set(out)) # Dedup

    def parse_ports(self, port_str: str, mode: str = 'custom') -> List[int]:
        # Normalize mode
        mode = mode.lower().replace(' ', '')

        if mode == 'top100': return self.TOP_100_PORTS
        if mode == 'top1000': return self.TOP_1000_PORTS
        if mode == 'all65535' or mode == 'full': return list(range(1, 65536))

        # Custom parsing
        if not port_str.strip():
            # Default to Top 100 if empty
            return self.TOP_100_PORTS

        ports = []
        parts = port_str.replace(' ', '').split(',')
        for part in parts:
            if '-' in part:
                try:
                    s, e = map(int, part.split('-'))
                    ports.extend(range(s, e + 1))
                except: pass
            else:
                try:
                    ports.append(int(part))
                except: pass
        return sorted(list(set(ports)))

    async def _send_probe(self, host: str, port: int, probe: Probe, use_ssl: bool = False) -> Tuple[bool, str, str]:
        """
        Sends a single probe and checks response.
        Returns (success, service_name, version_info)
        """
        # Socks path: run blocking probe through PySocks in a thread
        if self.proxy_config and self.proxy_config.enabled and (self.proxy_config.proxy_type or "socks5").lower().startswith("socks"):
            try:
                ok, data = await asyncio.to_thread(self._socks_blocking_probe, host, port, probe.payload, use_ssl)
                if not ok:
                    return False, '', ''
                decoded = (data or b'').decode('utf-8', 'ignore')
                for matcher in probe.matchers:
                    match = re.search(matcher['pattern'], decoded, re.IGNORECASE)
                    if match:
                        version = ''
                        if 'version_string' in matcher:
                            version = matcher['version_string']
                        elif matcher.get('version_group', 0) > 0 and len(match.groups()) >= matcher.get('version_group', 0):
                            version = match.group(matcher['version_group'])
                        return True, matcher['service'], version
                return False, '', ''
            except Exception:
                return False, '', ''
        try:
            # Setup SSL Context if needed
            ssl_ctx = None
            if use_ssl:
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
            
            # Connect with short timeout
            conn = asyncio.open_connection(host, port, ssl=ssl_ctx)
            r, w = await asyncio.wait_for(conn, timeout=self.timeout)
            
            w.write(probe.payload)
            await w.drain()
            data = await asyncio.wait_for(r.read(4096), timeout=2.0)
            
            w.close()
            try: await w.wait_closed()
            except: pass
            
            decoded = data.decode('utf-8', 'ignore')
            
            for matcher in probe.matchers:
                match = re.search(matcher['pattern'], decoded, re.IGNORECASE)
                if match:
                    version = ''
                    if 'version_string' in matcher:
                        version = matcher['version_string']
                    elif matcher.get('version_group', 0) > 0 and len(match.groups()) >= matcher.get('version_group', 0):
                        version = match.group(matcher['version_group'])
                    return True, matcher['service'], version
                    
        except (ConnectionRefusedError, asyncio.TimeoutError):
             pass
        except Exception as e:
             # Proxy errors often raise other exceptions, catch them here
             pass

        return False, '', ''

    async def _check_ssl(self, host: str, port: int) -> bool:
        """
        Check if the port supports SSL handshake.
        """
        # Socks path: attempt TLS handshake over SOCKS
        if self.proxy_config and self.proxy_config.enabled and (self.proxy_config.proxy_type or "socks5").lower().startswith("socks"):
            try:
                ok, _ = await asyncio.to_thread(self._socks_blocking_connect_and_read, host, port, 1, True)
                return bool(ok)
            except Exception:
                return False
        try:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            # Attempt handshake
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=self.timeout)
            w.close()
            try: await w.wait_closed()
            except: pass
            return True
        except:
            return False

    async def _get_favicon_hash(self, session, base_url):
        # Check Cache
        if base_url in self._favicon_cache:
            return self._favicon_cache[base_url]

        try:
            url = urljoin(base_url, '/favicon.ico')
            proxy = self.proxy_config.url if self.proxy_config else None
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            # 3s timeout as requested
            async with session.get(url, proxy=proxy, timeout=3.0, headers=headers) as resp:
                if resp.status == 200:
                    # Limit size to 1MB to avoid memory issues
                    content = await resp.read()
                    if len(content) > 1024 * 1024:
                        content = content[:1024*1024]
                    
                    # Calculate MurmurHash3
                    import base64
                    # Standard Shodan calculation: base64 encoded with newlines then murmurhash3
                    b64 = base64.encodebytes(content)
                    h = murmurhash3_32(b64)
                    self._favicon_cache[base_url] = h
                    return h
        except:
            pass
        
        self._favicon_cache[base_url] = None
        return None

    async def _deep_web_fingerprint(self, host: str, port: int, is_ssl: bool) -> Tuple[str, str]:
        """
        Deep Web Fingerprinting (Layer 3)
        Extracts headers, title, and matches fingerprints (including Favicon).
        """
        fingerprint = ""
        service = "https" if is_ssl or port in [443, 8443] else "http"
        protocol = service
        base_url = f"{protocol}://{host}:{port}"
        
        try:
            proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
            conn = aiohttp.TCPConnector(ssl=False)
            # Random UA
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            
            async with aiohttp.ClientSession(connector=conn) as session:
                # 1. Main Page Fingerprinting
                async with session.get(base_url, proxy=proxy, timeout=self.timeout, headers=headers) as resp:
                    text = await resp.text(errors='ignore')
                    
                    # Re-apply FINGERPRINTS check (Use self.fingerprints)
                    found_fps = []
                    for fp in self.fingerprints:
                        for k, v in fp.headers.items():
                            hv = resp.headers.get(k, "")
                            if v and isinstance(v, str):
                                if v.lower() in hv.lower(): 
                                    found_fps.append(fp.name)
                            elif hv:
                                found_fps.append(fp.name)
                        low_text = text.lower()
                        for k in fp.body:
                            if isinstance(k, str) and k.lower() in low_text: 
                                found_fps.append(fp.name)
                        for k, v in fp.meta.items():
                             if isinstance(v, str) and f'name="{k}"' in low_text and v.lower() in low_text: 
                                 found_fps.append(fp.name)

                    # Basic Title
                    title_match = re.search(r'<title>(.*?)</title>', text, re.IGNORECASE)
                    if title_match:
                        title = title_match.group(1).strip()
                        if title:
                            fingerprint = f"Title: {title}"

                # 2. Favicon Fingerprinting
                fav_hash = await self._get_favicon_hash(session, base_url)
                if fav_hash:
                    for fp in self.fingerprints:
                        if fav_hash in fp.favicon_hash:
                            # Format: [Asset] Name (Verified by Hash)
                            found_fps.append(f"[{fp.category}] {fp.name} (Verified by Hash)")

                # Combine all findings
                if found_fps:
                    fps_str = ", ".join(list(set(found_fps)))
                    if fingerprint:
                        fingerprint += f" | {fps_str}"
                    else:
                        fingerprint = fps_str

        except: pass
        
        return service, fingerprint

    def _quick_fingerprint_match(self, banner: str, port: int) -> Tuple[str, str]:
        """
        快速指纹匹配 - 常见服务直接识别
        """
        if not banner:
            return 'unknown', ''

        b = banner.lower()

        # SSH 快速识别
        if 'ssh-' in b or 'openssh' in b:
            match = re.search(r'ssh-([\d.]+)', b, re.IGNORECASE)
            version = match.group(1) if match else ''
            return 'ssh', f'OpenSSH {version}' if version else 'OpenSSH'

        # FTP 快速识别
        if '220' in b and ('ftp' in b or 'file transfer' in b):
            match = re.search(r'(vsftpd|proftpd|filezilla|pure-ftpd)', b, re.IGNORECASE)
            if match:
                return 'ftp', match.group(1)
            return 'ftp', 'Generic FTP'

        # SMTP 快速识别
        if '220' in b and ('smtp' in b or 'mail' in b or 'postfix' in b or 'sendmail' in b):
            match = re.search(r'(postfix|sendmail|exim)', b, re.IGNORECASE)
            if match:
                return 'smtp', match.group(1)
            return 'smtp', 'Generic SMTP'

        # HTTP 快速识别 (通过 banner)
        if 'http/' in b or 'server:' in b.lower():
            match = re.search(r'server:\s*([^\r\n]+)', b, re.IGNORECASE)
            if match:
                server = match.group(1).strip()
                return 'http', server
            return 'http', 'HTTP Server'

        # MySQL 快速识别
        if b.startswith('\x00\x00\x00') or 'mysql' in b or 'mariadb' in b:
            match = re.search(r'(\d+\.\d+\.\d+)', b)
            if match:
                return 'mysql', match.group(1)
            return 'mysql', ''

        # PostgreSQL 快速识别
        if 'postgresql' in b or ' scram-sha-256' in b:
            return 'postgresql', ''

        # Redis 快速识别
        if '+pong' in b.lower() or 'redis_version' in b:
            match = re.search(r'redis_version:([\d.]+)', b)
            if match:
                return 'redis', match.group(1)
            return 'redis', ''

        # RDP 快速识别
        if '\x03\x00\x00' in b or 'rdp' in b:
            return 'ms-wbt-server', 'RDP'

        # VNC 快速识别
        if 'rfb ' in b:
            match = re.search(r'rfb (\d\d\d\.\d\d\d)', b)
            if match:
                return 'vnc', match.group(1)
            return 'vnc', ''

        return 'unknown', ''

    async def _probe_service(self, host: str, port: int, initial_banner: str = '') -> Tuple[str, str]:
        """
        Refactored Layered Probing Logic (Waterfall: Banner -> Generic -> Specific).
        Implementation of the "Non-standard Port Identification" strategy:
        1. Passive Banner (Layer 1)
        2. Generic Probes (HTTP/TLS) (Layer 2)
        3. Specific Probes (Database/Remote) (Layer 3)
        """
        service = 'unknown'
        fingerprint = ''

        # --- Step 1: Passive Banner Analysis (Layer 1) ---
        if initial_banner:
            # 快速匹配常见服务
            service, fingerprint = self._quick_fingerprint_match(initial_banner, port)
            if service != 'unknown':
                return service, fingerprint

            # Check against NULL probe patterns first
            for matcher in PROBE_DICT['NULL'][0].matchers:
                match = re.search(matcher['pattern'], initial_banner, re.IGNORECASE)
                if match:
                    service = matcher['service']
                    if 'version_string' in matcher:
                        fingerprint = matcher['version_string']
                    elif matcher.get('version_group', 0) > 0 and len(match.groups()) >= matcher.get('version_group', 0):
                        fingerprint = match.group(matcher['version_group'])
                    return service, fingerprint

            # Simple keyword fallbacks
            b = initial_banner.lower()
            if 'ssh' in b: return 'ssh', initial_banner.strip()
            if 'ftp' in b or '220' in b: return 'ftp', initial_banner.strip()
            if 'smtp' in b: return 'smtp', initial_banner.strip()
            if 'telnet' in b: return 'telnet', initial_banner.strip()
        
        # --- Step 2: Generic Protocol Blind Probing (Layer 2) ---
        # 2.1 Determine Transport (SSL Check) - equivalent to TLS Client Hello
        is_ssl = await self._check_ssl(host, port)
        if is_ssl:
            fingerprint = "[SSL]"
        
        # 2.2 Send Generic Probes (HTTP, etc.)
        # These are lightweight and cover most web services (even on non-std ports)
        for probe in PROBE_DICT['Generic']:
            success, svc, ver = await self._send_probe(host, port, probe, use_ssl=is_ssl)
            
            if success:
                service = svc
                if ver:
                    fingerprint += f" {ver}"
                else:
                    fingerprint += " Detected"
                
                # If it's a web service, do deep fingerprinting
                if service in ['http', 'https', 'weblogic', 'elasticsearch', 'kibana']:
                     _, web_fp = await self._deep_web_fingerprint(host, port, is_ssl)
                     if web_fp:
                         fingerprint += f" | {web_fp}"

                return service, fingerprint.strip()

        # --- Step 3: Specific Protocol Exhaustion (Layer 3) ---
        # Optimization: Prioritize probes that match the port's common service
        specific_probes = PROBE_DICT['Specific']
        ordered_probes = []
        likely_service = COMMON_PORTS.get(port)
        
        if likely_service:
            # Split probes into priority and others
            priority = []
            others = []
            for p in specific_probes:
                # Check if this probe targets the likely service
                if any(m.get('service') == likely_service for m in p.matchers):
                    priority.append(p)
                else:
                    others.append(p)
            ordered_probes = priority + others
        else:
            ordered_probes = specific_probes

        # Execute Specific Probes
        for probe in ordered_probes:
            success, svc, ver = await self._send_probe(host, port, probe, use_ssl=is_ssl)
            
            if success:
                service = svc
                if ver:
                    fingerprint += f" {ver}"
                else:
                    fingerprint += " Detected"
                return service, fingerprint.strip()

        # --- Step 4: Web Deep Scan Fallback ---
        # If no probe matched but it's SSL, it might be a silent web server
        if service == 'unknown' and is_ssl:
             svc, web_fp = await self._deep_web_fingerprint(host, port, is_ssl)
             if web_fp:
                 service = svc
                 fingerprint += f" {web_fp}"
                 return service, fingerprint.strip()

        # --- Step 5: Fallback to Common Port Map ---
        if service == 'unknown' and port in COMMON_PORTS:
            service = COMMON_PORTS[port]
            fingerprint += " (Guess)"

        return service, fingerprint.strip()

    async def _scan_worker(self, host: str, port: int, progress_cb):
        if self.stop_event.is_set(): return
        
        async with self.semaphore:
            try:
                # Basic TCP Connect (Layer 1)
                # If SOCKS configured, use blocking connect wrapped for asyncio
                banner = ''
                if self.proxy_config and self.proxy_config.enabled and (self.proxy_config.proxy_type or "socks5").lower().startswith("socks"):
                    ok, data = await asyncio.to_thread(self._socks_blocking_connect_and_read, host, port, 1024, False)
                    if not ok:
                        # Consider as closed/filtered
                        return
                    if data:
                        try:
                            banner = data.decode('utf-8', 'ignore').strip()
                        except Exception:
                            banner = ''
                else:
                    # Use open_connection for full connect scan
                    fut = asyncio.open_connection(host, port)
                    try:
                        # Dynamic timeout
                        reader, writer = await asyncio.wait_for(fut, timeout=self.timeout)
                        
                        # Layer 1.5: Passive Banner Grabbing
                        try:
                            data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                            if data:
                                banner = data.decode('utf-8', 'ignore').strip()
                        except asyncio.TimeoutError:
                            pass # No banner sent immediately
                        
                        writer.close()
                        try: await writer.wait_closed()
                        except: pass
                    except (asyncio.TimeoutError, ConnectionRefusedError):
                        return
                
                # Layer 2 & 3: Active Probing
                service, fingerprint = await self._probe_service(host, port, banner)
                
                if service == 'unknown' and banner:
                    service = self._guess_service(port, banner)
                
                url = ''
                if service in ['http', 'https', 'weblogic', 'elasticsearch']:
                    url = f'http://{host}:{port}'
                
                res = {
                    'ip': host, # Changed from 'host' to 'ip' to match GUI expectation
                    'host': host,
                    'port': port,
                    'status': 'open',
                    'protocol': 'tcp',
                    'banner': banner[:50],
                    'service': service,
                    'url': url,
                    'fingerprint': fingerprint
                }
                self.results.append(res)
                if progress_cb: progress_cb(res)
            except OSError as e:
                    # Windows error 10055 (No buffer space) -> cool down
                    if e.errno == 10055 or '10055' in str(e):
                        await asyncio.sleep(1.0)
                    pass
            except Exception as e:
                # Catch-all for other errors
                pass
            finally:
                if self.rate_limit > 0:
                    await asyncio.sleep(1.0 / self.rate_limit)

    def _guess_service(self, port: int, banner: str) -> str:
        # ... (Keep existing fallback logic) ...
        b = banner.lower()
        if 'ssh' in b: return 'ssh'
        if 'ftp' in b: return 'ftp'
        if 'mysql' in b: return 'mysql'
        if 'redis' in b: return 'redis'
        return 'unknown'


    async def _resolve_host(self, host: str) -> str:
        """Resolve hostname to IP address once."""
        try:
            # Check if already IP
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
            
        try:
            # Resolve DNS
            # Use getaddrinfo which is non-blocking with loop.run_in_executor default
            loop = asyncio.get_running_loop()
            info = await loop.getaddrinfo(host, None, family=socket.AF_INET)
            if info:
                return info[0][4][0]
        except Exception:
            pass
        return host # Return original if resolution fails (let open_connection try)

    async def run_scan(self, targets: List[str], ports: List[int], progress_callback=None):
        # Resolve all targets first to avoid 1000s of DNS threads
        resolved_targets = []
        for t in targets:
            ip = await self._resolve_host(t)
            resolved_targets.append(ip)
        resolved_targets = list(set(resolved_targets))
        
        # Bounded task scheduling to prevent memory explosions
        pending = set()
        # window size derived from concurrency; allow small multiple
        max_pending = max(64, min(2048, self.semaphore._value * 4 if hasattr(self.semaphore, "_value") else 512))
        
        async def schedule(host, port):
            if self.stop_event.is_set():
                return
            task = asyncio.create_task(self._scan_worker(host, port, progress_callback))
            pending.add(task)
            if len(pending) >= max_pending:
                done, _ = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                pending.difference_update(done)
        
        for host in resolved_targets:
            for port in ports:
                await schedule(host, port)
        if pending:
            await asyncio.wait(pending)
        return self.results

    def stop(self):
        self.stop_event.set()

class AsyncDirScanner:
    """
    Asyncio-based directory scanner (Dirsearch clone).
    Uses aiohttp for high-speed HTTP requests.
    """
    def __init__(self, proxy_config: ProxyConfig = None, threads: int = 50, timeout: int = 5, extensions: List[str] = None):
        self.proxy_config = proxy_config
        self.concurrency = threads # Used as semaphore limit
        self.timeout = timeout
        self.extensions = extensions or ['php', 'jsp', 'asp', 'html', 'txt']
        self.stop_event = asyncio.Event()
        self.results = []
        self.semaphore = asyncio.Semaphore(threads)
        self.detected_fingerprints = set()
        self.fingerprints = []
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            path_cfg = os.path.join(base_dir, 'config', 'fingerprints.json')
            path_data = os.path.join(base_dir, 'data', 'fingerprints.json')
            path = path_cfg if os.path.exists(path_cfg) else path_data
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    from_dict = Fingerprint.from_dict
                    self.fingerprints = [from_dict(item) for item in data]
            else:
                self.fingerprints = DEFAULT_FINGERPRINTS
        except Exception:
            self.fingerprints = DEFAULT_FINGERPRINTS

    def _sig_shingles(self, content: bytes, k: int = 5, cap: int = 2048) -> set:
        try:
            s = content.decode('utf-8', 'ignore')
        except Exception:
            try:
                s = content.decode('latin1', 'ignore')
            except Exception:
                s = ""
        if not s:
            return set()
        n = len(s)
        res = set()
        step = 1 if n < cap else max(1, int(n / cap))
        i = 0
        while i + k <= n and len(res) < cap:
            g = s[i:i+k]
            res.add(murmurhash3_32(g.encode('utf-8', 'ignore')))
            i += step
        return res

    def _jaccard(self, a: set, b: set) -> float:
        if not a and not b:
            return 1.0
        u = len(a | b)
        if u == 0:
            return 0.0
        return len(a & b) / u

    async def _get_favicon_hash(self, session, base_url):
        try:
            url = urljoin(base_url, '/favicon.ico')
            proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            async with session.get(url, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as resp:
                if resp.status == 200:
                    content = await resp.read()
                    # Calculate MurmurHash3
                    import base64
                    # Standard Shodan calculation: base64 encoded with newlines then murmurhash3
                    b64 = base64.encodebytes(content)
                    return murmurhash3_32(b64)
        except:
            pass
        return None

    async def _fingerprint_worker(self, session, base_url, progress_cb):
        """
        Perform fingerprinting on the base URL.
        1. Check Headers & Body of base URL
        2. Check Favicon Hash
        3. Check Special Paths (concurrently)
        """
        findings = []
        
        # 1. Base URL Check
        try:
            proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            async with session.get(base_url, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as resp:
                text = await resp.text(errors='ignore')
                headers_resp = resp.headers
                
                # Header & Body Match
                # NOTE: In AsyncDirScanner, we need access to FINGERPRINTS. 
                # Since we moved logic, we should probably access DEFAULT_FINGERPRINTS or load them.
                # For simplicity, we use DEFAULT_FINGERPRINTS as fallback or load if possible.
                # But AsyncDirScanner doesn't have a 'load_fingerprints' method in original code shown above.
                # It was using global FINGERPRINTS which might be undefined in new module structure if not imported.
                # Let's fix this: Use DEFAULT_FINGERPRINTS from this module.
                
                scan_fingerprints = self.fingerprints or DEFAULT_FINGERPRINTS
                # Ideally we should load from file too, but for DirScanner it wasn't explicit in original snippet.
                # I will add file loading for DirScanner or share the logic.
                
                for fp in scan_fingerprints:
                    # Header Match
                    for k, v in fp.headers.items():
                        hv = headers_resp.get(k, "")
                        if v and isinstance(v, str):
                            if v.lower() in hv.lower():
                                findings.append(fp)
                                break
                        elif hv:
                            findings.append(fp)
                            break
                    
                    # Body Match
                    low_text = text.lower()
                    for keyword in fp.body:
                        if keyword and keyword.lower() in low_text:
                            findings.append(fp)
                            break
                    
                    # Meta Match (Simple string search for now)
                    for k, v in fp.meta.items():
                        if f'name="{k}"' in text and v in text:
                            findings.append(fp)
                            break
        except:
            pass

        # 2. Favicon Hash
        fav_hash = await self._get_favicon_hash(session, base_url)
        if fav_hash:
            for fp in (self.fingerprints or DEFAULT_FINGERPRINTS):
                if fav_hash in fp.favicon_hash:
                    findings.append(fp)

        # 3. Special Paths Check
        # Collect all special paths from FINGERPRINTS
        special_paths = set()
        path_map = {} # path -> list of fingerprints
        for fp in (self.fingerprints or DEFAULT_FINGERPRINTS):
            for p in fp.path:
                special_paths.add(p)
                if p not in path_map: path_map[p] = []
                path_map[p].append(fp)
        
        # Scan special paths
        # We can reuse _check_url logic but we need to know it matched a fingerprint
        for p in special_paths:
            if self.stop_event.is_set(): break
            # Small optimized check for paths
            try:
                url = urljoin(base_url, p)
                headers = {'User-Agent': random.choice(USER_AGENTS)}
                async with session.get(url, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as resp:
                    if resp.status == 200:
                        # Matched!
                        for fp in path_map[p]:
                            findings.append(fp)
                        
                        # Also add to results as a found path
                        res = {
                            'url': url,
                            'status': resp.status,
                            'length': resp.content_length or 0,
                            'redirect': '',
                            'fingerprint': ' | '.join([fp.name for fp in path_map[p]])
                        }
                        self.results.append(res)
                        if progress_cb: progress_cb(res)
            except:
                pass

        # Dedup findings
        unique_findings = {fp.name: fp for fp in findings}.values()
        
        # Emit findings (maybe as a special result type or just log them)
        detected_names = []
        for fp in unique_findings:
            # critical_mark = "[APT/RedTeam]" if fp.critical else ""
            # self.detected_fingerprints.add(f"{critical_mark} {fp.name}")
            # detected_names.append(f"{critical_mark} {fp.name}")
            # User request: Just show fingerprint name
            self.detected_fingerprints.add(fp.name)
            detected_names.append(fp.name)

        if detected_names:
             res = {
                'url': base_url,
                'status': 'INFO',
                'length': 0,
                'redirect': '',
                'fingerprint': 'Detected: ' + ', '.join(detected_names)
            }
             self.results.append(res)
             if progress_cb: progress_cb(res)

    async def _check_url(self, session, base_url: str, path: str, progress_cb):
        if self.stop_event.is_set(): return
        
        url = urljoin(base_url, path)
        async with self.semaphore:
            try:
                # Determine proxy URL
                proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
                
                headers = {'User-Agent': random.choice(USER_AGENTS)}
                async with session.get(url, allow_redirects=True, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as response:
                    status = response.status
                    length = response.content_length or 0
                    if length == 0:
                         content = await response.read()
                         length = len(content)
                    
                    # Filter logic (Dirsearch style: usually show 200, 3xx, 401, 403, 500)
                    if status in [200, 204, 301, 302, 307, 401, 403, 405, 500]:
                        res = {
                            'url': url,
                            'status': status,
                            'length': length,
                            'redirect': response.headers.get('Location', ''),
                            'fingerprint': ''
                        }
                        self.results.append(res)
                        if progress_cb: progress_cb(res)
            except Exception as e:
                pass

    async def _detect_wildcard(self, session, base_url):
        try:
            import uuid
            random_path = f"/{uuid.uuid4().hex[:8]}.html"
            url = urljoin(base_url, random_path)
            proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            async with session.get(url, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as resp:
                if resp.status == 200:
                    content = await resp.read()
                    sig = self._sig_shingles(content)
                    return True, len(content), murmurhash3_32(content), sig
        except:
            pass
        return False, 0, 0, set()

    async def run_scan(self, url: str, wordlist: List[str], progress_callback=None):
        import sys
        # Create connector with appropriate settings for Windows
        if sys.platform == 'win32':
            # On Windows, use TCPConnector to avoid aiodns issues
            conn = aiohttp.TCPConnector(ssl=False, limit=0)
        else:
            conn = aiohttp.TCPConnector(ssl=False)

        async with aiohttp.ClientSession(connector=conn) as session:
            # Step 0: Fingerprint Scan
            await self._fingerprint_worker(session, url, progress_callback)
            is_wildcard, baseline_len, baseline_hash, baseline_sig = await self._detect_wildcard(session, url)
            # Use wordlist strictly as provided (no extension appending)
            expanded_wordlist = list(set(wordlist))
            total = len(expanded_wordlist)
            done = 0
            def wrapped_cb(res):
                if progress_callback:
                    progress_callback(res, done, total)
            # Bounded scheduling for path checks
            pending = set()
            max_pending = max(64, min(2048, self.semaphore._value * 4 if hasattr(self.semaphore, "_value") else self.concurrency * 4))
            async def schedule_path(p):
                if self.stop_event.is_set():
                    return
                task = asyncio.create_task(self._check_url_smart(session, url, p, wrapped_cb, is_wildcard, baseline_len, baseline_hash, baseline_sig))
                pending.add(task)
                if len(pending) >= max_pending:
                    done_set, _ = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                    pending.difference_update(done_set)
            for path in expanded_wordlist:
                await schedule_path(path)
            if pending:
                await asyncio.wait(pending)
            return self.results

    async def _check_url_smart(self, session, base_url, path, progress_cb, is_wildcard, baseline_len, baseline_hash, baseline_sig: set):
        if self.stop_event.is_set(): return
        
        url = urljoin(base_url, path)
        async with self.semaphore:
            try:
                proxy = self.proxy_config.get_aiohttp_proxy() if self.proxy_config else None
                headers = {'User-Agent': random.choice(USER_AGENTS)}
                
                async with session.get(url, allow_redirects=True, proxy=proxy, timeout=self.timeout, ssl=False, headers=headers) as response:
                    status = response.status
                    content = await response.read()
                    length = len(content)
                    # Redirect chain capturing and cross-domain marking
                    chain = []
                    try:
                        for h in response.history or []:
                            chain.append(f"{h.status}->{getattr(h, 'url', '')}")
                    except Exception:
                        pass
                    final_url = ""
                    try:
                        final_url = str(getattr(response, "url", "") or "")
                    except Exception:
                        final_url = ""
                    cross = False
                    try:
                        base_netloc = urlparse(base_url).netloc
                        final_netloc = urlparse(final_url).netloc
                        if final_netloc and base_netloc and final_netloc.lower() != base_netloc.lower():
                            cross = True
                    except Exception:
                        pass
                    redirect_info = ""
                    if chain:
                        redirect_info = " | ".join(chain)
                        if cross:
                            redirect_info += " [cross]"
                    
                    # Smart Filter Logic
                    if is_wildcard and status == 200:
                        if abs(length - baseline_len) < (baseline_len * 0.05) or murmurhash3_32(content) == baseline_hash:
                            return
                        try:
                            sig = self._sig_shingles(content)
                            sim = self._jaccard(sig, baseline_sig)
                        except Exception:
                            sim = 0.0
                        if sim >= 0.90:
                            return # Ignore false positive

                    # Filter logic (Dirsearch style: usually show 200, 3xx, 401, 403, 500)
                    if status in [200, 204, 301, 302, 307, 401, 403, 405, 500]:
                        res = {
                            'url': url,
                            'status': status,
                            'length': length,
                            'redirect': redirect_info or response.headers.get('Location', ''),
                            'fingerprint': ''
                        }
                        self.results.append(res)
                        if progress_cb: progress_cb(res)
            except Exception as e:
                pass

    def stop(self):
        self.stop_event.set()
