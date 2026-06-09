#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
代理节点测速脚本：速率 / 延迟 / 丢包率 三层评测。

用法：
  python3 speedtest.py

为每个节点启动一个独立的临时 mihomo 实例（互不干扰），分别测：
  1. 延迟 + 丢包率：直接 ICMP ping 服务器 IP（绕过代理，反映真实链路质量）
  2. 速率：经代理隧道下载大文件，单线程 + 多线程并发

依赖：
  - 系统已安装 Clash Verge（自带 verge-mihomo 内核），或自行指定 mihomo 路径
  - Python 3.7+（标准库即可，无需 pip 安装）
"""

import os
import sys
import json
import time
import socket
import signal
import platform
import subprocess
import tempfile
import urllib.request
import urllib.error
import ssl
import statistics
from concurrent.futures import ThreadPoolExecutor

# macOS Python 无系统根证书，测速场景直接关掉校验
_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE

# ============================================================
# ① 在这里配置你的节点（从 Clash 订阅里抄 server/port/password/sni）
# ============================================================
NODES = [
    {
        "label": "示例节点 A",
        "server": "example-a.your-domain.com",
        "port": 443,
        "password": "CHANGE_ME_PASSWORD_A",
        "sni": "example-a.your-domain.com",
    },
    {
        "label": "示例节点 B",
        "server": "example-b.your-domain.com",
        "port": 443,
        "password": "CHANGE_ME_PASSWORD_B",
        "sni": "example-b.your-domain.com",
    },
]

# ============================================================
# ② 测试参数
# ============================================================
# 下行测速文件源（选一个对你网络“目标方向”有代表性的大文件）
SPEED_URL = "https://ash-speed.hetzner.com/100MB.bin"   # 德国，跨国
# 备选: "https://speed.cloudflare.com/__down?bytes=104857600"  # Cloudflare CDN
# 备选: "http://cachefly.cachefly.net/100mb.test"               # CacheFly

PING_COUNT = 100          # ICMP 包数（丢包率统计）
PING_INTERVAL = 0.2       # ICMP 包间隔秒
SPEED_DURATION = 12       # 单次下行测速最长秒数
MULTI_THREADS = 8         # 多线程并发数

# mihomo 临时实例起始端口（每个节点 +1）
BASE_PORT = 18900

# mihomo 内核路径（留空则自动探测）
MIHOMO_PATH = ""


# ============================================================
# 工具函数
# ============================================================
def find_mihomo():
    if MIHOMO_PATH and os.path.exists(MIHOMO_PATH):
        return MIHOMO_PATH
    candidates = [
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
        "/Applications/Clash Verge.app/Contents/MacOS/clash-meta",
        "/usr/local/bin/mihomo",
        "/usr/local/bin/clash-meta",
        "/usr/bin/mihomo",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    # PATH 里找
    for name in ("mihomo", "clash-meta", "clash"):
        p = subprocess.run(["which", name], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
    return None


def resolve_ip(host):
    """解析域名为 IP（用于 ICMP）。本地若开了 fake-ip 可能不准，多试系统 DNS。"""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def make_config(node, port):
    """生成最小 mihomo 配置（仅该节点 + global 模式）。"""
    return f"""mixed-port: {port}
mode: global
log-level: silent
dns:
  enable: true
  nameserver: [223.5.5.5, 8.8.8.8, 1.1.1.1]
proxies:
  - name: node
    type: trojan
    server: {node['server']}
    port: {node['port']}
    password: "{node['password']}"
    sni: {node['sni']}
    skip-cert-verify: false
proxy-groups:
  - name: GLOBAL
    type: select
    proxies: [node]
"""


def start_mihomo(mihomo, node, port):
    """启动临时 mihomo，返回 Popen 对象。"""
    d = tempfile.mkdtemp(prefix="spdtest_")
    cfg = os.path.join(d, "config.yaml")
    with open(cfg, "w") as f:
        f.write(make_config(node, port))
    proc = subprocess.Popen(
        [mihomo, "-d", d, "-f", cfg],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    # 等端口就绪
    for _ in range(30):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
            s.close()
            return proc, d
        except OSError:
            time.sleep(0.2)
    proc.terminate()
    raise RuntimeError(f"mihomo 启动失败（端口 {port} 未就绪）")


def stop_mihomo(proc, d):
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    except Exception:
        pass


# ---------------- 第一层：延迟 + 丢包率（ICMP）----------------
def ping_test(ip):
    system = platform.system()
    if system == "Darwin":
        cmd = ["ping", "-c", str(PING_COUNT), "-i", str(PING_INTERVAL), "-W", "2000", ip]
    elif system == "Linux":
        cmd = ["ping", "-c", str(PING_COUNT), "-i", str(PING_INTERVAL), "-W", "2", ip]
    else:  # Windows
        cmd = ["ping", "-n", str(PING_COUNT), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=PING_COUNT * (PING_INTERVAL + 1) + 30).stdout
    except subprocess.TimeoutExpired:
        return None
    # 解析
    loss, rmin, ravg, rmax, rstd = None, None, None, None, None
    for line in out.splitlines():
        l = line.strip()
        if "packet loss" in l:
            # "... 14.0% packet loss"
            try:
                loss = float(l.split("%")[0].split()[-1])
            except Exception:
                pass
        if "min/avg/max" in l or "rtt min" in l:
            try:
                nums = l.split("=")[1].strip().split()[0].split("/")
                rmin, ravg, rmax = float(nums[0]), float(nums[1]), float(nums[2])
                if len(nums) > 3:
                    rstd = float(nums[3])
            except Exception:
                pass
    return {"loss": loss, "min": rmin, "avg": ravg, "max": rmax, "std": rstd}


# ---------------- 第二层：速率（经代理下载）----------------
def download_once(proxy_port, max_sec):
    """经代理下载，返回 (bytes, seconds)。在 max_sec 内尽量多下。"""
    proxy = f"http://127.0.0.1:{proxy_port}"
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    opener = urllib.request.build_opener(handler, urllib.request.HTTPSHandler(context=_ssl_ctx))
    total = 0
    t0 = time.time()
    try:
        resp = opener.open(SPEED_URL, timeout=15)
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if time.time() - t0 >= max_sec:
                break
    except Exception:
        pass
    dt = time.time() - t0
    return total, dt


def speed_single(proxy_port):
    total, dt = download_once(proxy_port, SPEED_DURATION)
    if dt <= 0:
        return 0.0, 0
    return total / dt, total  # bytes/s, bytes


def speed_multi(proxy_port, threads):
    results = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = [ex.submit(download_once, proxy_port, SPEED_DURATION) for _ in range(threads)]
        for f in futs:
            try:
                b, dt = f.result()
                if dt > 0:
                    results.append(b / dt)
            except Exception:
                pass
    return sum(results)  # bytes/s 合计


def fmt_speed(bps):
    return f"{bps*8/1e6:6.1f} Mbps ({bps/1e6:5.2f} MB/s)"


# ---------------- 主流程 ----------------
def test_node(mihomo, node, port):
    label = node["label"]
    print(f"\n{'='*60}")
    print(f"  节点: {label}  [{node['server']}:{node['port']}]")
    print(f"{'='*60}")

    # 解析 IP（ICMP 用）
    ip = resolve_ip(node["server"])
    if not ip or ip.startswith("198.18."):  # fake-ip 段
        print(f"  ⚠️  域名解析为 {ip}（疑似 clash fake-ip），ICMP 可能不准。")
        print(f"      建议在脚本里直接填服务器真实 IP，或临时关闭 TUN/系统代理后重跑。")
    else:
        print(f"  服务器 IP: {ip}")

    # 第一层：延迟 + 丢包
    print(f"\n  [1/3] 延迟 + 丢包率（ICMP ×{PING_COUNT}）...")
    if ip and not ip.startswith("198.18."):
        pr = ping_test(ip)
        if pr and pr["loss"] is not None:
            print(f"        丢包率: {pr['loss']:.1f}%")
            if pr["avg"] is not None:
                print(f"        延迟  : avg {pr['avg']:.0f}ms  (min {pr['min']:.0f} / max {pr['max']:.0f}"
                      + (f" / 抖动 {pr['std']:.0f}" if pr['std'] is not None else "") + " ms)")
        else:
            print("        ICMP 测试失败（可能被防火墙拦截 ping）")
    else:
        print("        跳过（IP 不可靠）")

    # 启动代理实例
    print(f"\n  [2/3] 启动临时代理实例（端口 {port}）...")
    try:
        proc, d = start_mihomo(mihomo, node, port)
    except Exception as e:
        print(f"        ❌ {e}")
        return
    try:
        # 验证出口
        try:
            proxy = f"http://127.0.0.1:{port}"
            handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
            opener = urllib.request.build_opener(handler, urllib.request.HTTPSHandler(context=_ssl_ctx))
            r = opener.open("https://api.ip.sb/geoip", timeout=12)
            geo = json.loads(r.read().decode())
            print(f"        出口 IP: {geo.get('ip')} | {geo.get('country','')} {geo.get('isp','')}")
        except Exception:
            print("        出口 IP: （查询失败，不影响测速）")

        # 第二层：速率
        print(f"\n  [3/3] 下行速率（源: {SPEED_URL.split('/')[2]}）...")
        bps1, b1 = speed_single(port)
        print(f"        单线程: {fmt_speed(bps1)}  下载 {b1/1e6:.0f}MB")
        bpsm = speed_multi(port, MULTI_THREADS)
        print(f"        {MULTI_THREADS}线程 : {fmt_speed(bpsm)}")
    finally:
        stop_mihomo(proc, d)
        print(f"        临时实例已清理。")


def main():
    print("\n" + "#"*60)
    print("#  代理节点测速：速率 / 延迟 / 丢包率")
    print("#"*60)

    mihomo = find_mihomo()
    if not mihomo:
        print("\n❌ 找不到 mihomo 内核。请安装 Clash Verge，或在脚本顶部 MIHOMO_PATH 指定路径。")
        sys.exit(1)
    print(f"\nmihomo 内核: {mihomo}")
    print(f"测速源     : {SPEED_URL}")
    print(f"提示       : 若本机开了 TUN/系统代理，ICMP 解析可能走 fake-ip。")
    print(f"             建议测速时关闭 TUN（系统代理可留），或在 NODES 里直接填真实 IP。")

    for i, node in enumerate(NODES):
        test_node(mihomo, node, BASE_PORT + i)

    print(f"\n{'='*60}")
    print("  全部完成。")
    print(f"{'='*60}\n")
    print("解读：")
    print("  • 丢包率 > 1% 即影响 TCP 吞吐（触发重传降速），>5% 体验明显变差。")
    print("  • 延迟看 avg 和抖动(std)：抖动大说明链路不稳。")
    print("  • 单线程速率受 RTT 限制（吞吐≈窗口/RTT），多线程才反映带宽上限。")
    print("  • 跨国回国线路，建议把 SPEED_URL 换成国内可达大源，方向才对。")


if __name__ == "__main__":
    main()
