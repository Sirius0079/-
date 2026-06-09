# 秋水 | Aquifer

面向授权安全测试的信息收集工具，支持本地扫描与远程VPS扫描双模式。

## 工作原理

**架构设计**：PyQt6桌面客户端 + 异步扫描引擎 + 可选VPS远端执行

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│  PyQt6 GUI │ ←── │ RemoteRunner │ ←── │  VPS Server │
│   客户端    │     │  (SSE流式)   │     │  (FastAPI)  │
└─────────────┘     └──────────────┘     └─────────────┘
       ↓                                        ↓
┌─────────────┐                          ┌─────────────┐
│ Local Engine│                          │ Scan Engine │
│ Asyncio扫描 │                          │ 异步扫描核心 │
└─────────────┘                          └─────────────┘
```

**流量走向**：
- **本地模式**：客户端 → 目标（消耗本地带宽）
- **远程模式**：客户端 → VPS → 目标（VPS出口IP扫描）

## 特色功能

### 🔀 双模式扫描
- **本地模式**：使用本地电脑资源，无需VPS
- **远程VPS模式**：任务下发到VPS执行，实时回传结果
- **一键切换**：每个扫描模块都有"使用远程VPS"复选框

### 🎯 三大扫描模块

**端口扫描**
- 异步高并发（最高800并发）
- 分层探测：Banner → 通用探针 → 特定服务探针
- Web深度指纹识别（Favicon哈希、技术栈识别）
- 支持代理（SOCKS4/5、HTTP）

**子域名扫描**
- 字典爆破（本地/远程双模式）
- DNS解析 + HTTP存活检测
- 子域名接管检测
- 实时进度显示

**目录扫描**
- 智能过滤（404通配符检测、相似度去重）
- 扩展名枚举（php、jsp、asp等）
- 并发可调（避免WAF拦截）
- 指纹识别（敏感路径检测）

### 🌐 代理支持
- **C2兼容**：支持CS、MSF、ReGeorg等代理
- **多种协议**：SOCKS4/5、HTTP CONNECT
- **端口扫描**：通过SOCKS代理扫描内网目标
- **目录扫描**：通过HTTP代理进行Web扫描

### 📊 用户体验
- 实时进度条显示
- 结果表格支持排序、筛选、复制
- 多标签页管理（不同目标独立显示）
- 双语言支持（中文/English）

## 快速开始

### 1. 安装依赖
```bash
pip install -r requirements.txt
```

### 2. 运行程序
```bash
python main.py
```

### 3. 配置远程VPS（可选）

**GUI配置**：
- 设置 → 远端配置
- 填写API地址：`http://your-vps-ip:8000`
- 填写API Token

**VPS部署**：
```bash
# 在VPS上执行
cd server
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 设置Token并启动
export API_TOKEN=your-secret-token
python server.py
```

## 使用指南

### 端口扫描
1. 输入目标（IP、域名、CIDR）
2. 选择端口范围（自定义、Top 100、Top 1000、全端口）
3. 勾选/取消"使用远程VPS"
4. 点击"开始扫描"

### 子域名扫描
1. 输入主域名
2. 勾选扫描选项（爆破、DNS解析、HTTP请求、接管检测）
3. 勾选/取消"使用远程VPS"
4. 点击"开始"

### 目录扫描
1. 输入目标URL
2. 选择字典文件（或使用默认字典）
3. 配置扩展名（可选）
4. 勾选/取消"使用远程VPS"
5. 点击"开始枚举"

### 代理配置
设置 → 代理配置：
- 类型：SOCKS5 / HTTP
- 地址：代理服务器地址
- 端口：代理端口
- 认证：用户名/密码（可选）

## 配置文件

```
config/
├── app.json              # 全局配置（远端、代理等）
├── dicts/                # 目录扫描字典
│   ├── dict.txt         # 默认字典
│   └── *.txt            # 其他字典
├── subdomains/           # 子域爆破字典
│   ├── common.txt       # 常见子域
│   └── full.txt         # 完整字典
└── fingerprints.json     # Web指纹库
```

## 验证远程模式

**确认使用VPS出口**：
1. 设置 → 远端配置 → 点击"验证连接"
2. 查看返回的出口IP
3. 开始扫描，检查目标日志确认来源IP

## 技术栈

- **客户端**：PyQt6、asyncio、aiohttp
- **扫描引擎**：异步IO、分层探测、指纹识别
- **服务端**：FastAPI、SSE（Server-Sent Events）
- **代理支持**：PySocks、aiohttp代理

## 目录结构

```
project_4/
├── main.py              # 程序入口
├── app/
│   ├── gui.py          # 主界面
│   ├── scanner.py      # 扫描引擎
│   ├── bridge_*.py     # 扫描Worker
│   └── remote_runner.py # 远程通信
├── server/
│   └── server.py       # VPS服务端
├── config/             # 配置文件
└── assets/             # 资源文件
```

## 常见问题

**Q: 本地扫描慢怎么办？**
A: 勾选"使用远程VPS"，利用VPS带宽进行扫描。

**Q: 如何扫描内网目标？**
A: 配置SOCKS代理（如CS SOCKS），取消"使用远程VPS"，进行本地扫描。

**Q: 目录扫描报错？**
A: 确保字典文件存在，默认字典在 `config/dicts/dict.txt`。

**Q: 子域扫描没有结果？**
A: 检查字典文件（`config/subdomains/common.txt`），确认DNS解析正常。

## 免责声明

本工具仅供授权安全测试和学习研究使用，请遵守法律法规，不得用于非法用途。
