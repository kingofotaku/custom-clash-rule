#!/usr/bin/env python3
"""用上一轮缓存的跳板节点拉起一个本地代理，供订阅拉取使用。

为什么需要：部分机场对 GitHub runner 的机房 IP 返回 HTTP 200 + 空 body。
本机（家庭宽带）能正常拉到同一份订阅，所以只要让 runner 的流量先经过
一个机场节点出去即可。

节点从哪来：上一轮成功拉到的订阅里挑几个（见 resolve_nodes.pick_bootstrap_nodes），
用 BOOTSTRAP_KEY 加密后提交到 bootstrap_nodes.enc。密码不进明文、不进日志，
公开仓库里只有密文。首次运行没有缓存时，回退到 BOOTSTRAP secret 里的单个种子节点。

用法：python scripts/bootstrap_proxy.py
成功时本地 127.0.0.1:17899 可用，失败返回非 0。
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import time
import urllib.parse as up
import urllib.request

import yaml

WORK = os.environ.get('BOOT_WORK') or ('C:/Users/Administrator/AppData/Local/hermes/cache/scratch/boot_proxy' if os.name == 'nt' else '/tmp/boot')
PORT = 17899
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bootstrap_nodes.enc')


def decrypt_cache():
    secret = os.environ.get('BOOTSTRAP_KEY', '').strip()
    if not secret or not os.path.exists(CACHE):
        return []
    try:
        from cryptography.fernet import Fernet
        key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest())
        data = yaml.safe_load(Fernet(key).decrypt(open(CACHE, 'rb').read()).decode())
        return (data or {}).get('proxies') or []
    except Exception as e:
        print(f'cache unreadable: {type(e).__name__}')
        return []


def seed_node():
    """首次运行：用 BOOTSTRAP secret 里的 trojan 链接当种子。"""
    raw = os.environ.get('BOOTSTRAP', '').strip()
    if not raw:
        return []
    b = up.urlparse(raw)
    q = up.parse_qs(b.query)
    return [{
        'name': 'seed', 'type': 'trojan',
        'server': b.hostname, 'port': b.port,
        'password': up.unquote(b.username or ''),
        'sni': q.get('sni', [''])[0],
        'skip-cert-verify': True, 'udp': True,
    }]


def write_config(nodes):
    os.makedirs(WORK, exist_ok=True)
    cfg = {
        'mixed-port': PORT, 'mode': 'rule', 'log-level': 'warning',
        'proxies': nodes,
        'proxy-groups': [{
            'name': 'OUT', 'type': 'url-test', 'proxies': [n['name'] for n in nodes],
            'url': 'http://www.gstatic.com/generate_204', 'interval': 120, 'tolerance': 50,
        }],
        'rules': ['MATCH,OUT'],
        'dns': {
            'enable': True, 'ipv6': False, 'listen': '127.0.0.1:15499',
            'proxy-server-nameserver': ['223.5.5.5', '119.29.29.29'],
            'nameserver': ['223.5.5.5'],
        },
    }
    with open(os.path.join(WORK, 'c.yaml'), 'w', encoding='utf-8') as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)


def fetch_mihomo():
    # 1) 显式指定；2) 本机 Clash Verge 自带的 mihomo；3) 从 GitHub 下载
    override = os.environ.get('MIHOMO_EXE', '').strip()
    if override and os.path.exists(override):
        return override
    local = r'G:/Clash Verge/verge-mihomo-alpha.exe'
    if os.name == 'nt' and os.path.exists(local):
        return local

    exe_name = 'mihomo.exe' if os.name == 'nt' else 'mihomo'
    exe = os.path.join(WORK, exe_name)
    if os.path.exists(exe):
        return exe
    api = 'https://api.github.com/repos/MetaCubeX/mihomo/releases/latest'
    req = urllib.request.Request(api, headers={'Accept': 'application/vnd.github+json'})
    token = os.environ.get('GITHUB_TOKEN', '').strip()
    if token:
        req.add_header('Authorization', f'Bearer {token}')
    ver = yaml.safe_load(urllib.request.urlopen(req, timeout=30).read())['tag_name']
    plat = 'windows-amd64' if os.name == 'nt' else 'linux-amd64'
    name = f'mihomo-{plat}-compatible-{ver}.gz'
    url = f'https://github.com/MetaCubeX/mihomo/releases/download/{ver}/{name}'
    gz = exe + '.gz'
    urllib.request.urlretrieve(url, gz)
    import gzip
    with gzip.open(gz, 'rb') as src, open(exe, 'wb') as dst:
        shutil.copyfileobj(src, dst)
    os.chmod(exe, 0o755)
    return exe


def main():
    nodes = decrypt_cache()
    source = 'cache'
    if not nodes:
        nodes = seed_node()
        source = 'seed secret'
    if not nodes:
        print('::warning::no bootstrap node available (no cache, no BOOTSTRAP secret)')
        return 1
    print(f'bootstrap: {len(nodes)} node(s) from {source}')

    write_config(nodes)
    exe = fetch_mihomo()
    log = open(os.path.join(WORK, 'log.txt'), 'w')
    proc = subprocess.Popen([exe, '-d', WORK, '-f', os.path.join(WORK, 'c.yaml')],
                            stdout=log, stderr=subprocess.STDOUT)
    proxy = f'http://127.0.0.1:{PORT}'
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))
    for _ in range(25):
        time.sleep(1)
        if proc.poll() is not None:
            print('::warning::mihomo exited early')
            print(open(os.path.join(WORK, 'log.txt')).read()[-800:])
            return 1
        try:
            ip = opener.open('https://api.ipify.org', timeout=6).read().decode().strip()
            if ip:
                print(f'bootstrap proxy ready, egress={ip}')
                return 0
        except Exception:
            continue
    print('::warning::bootstrap proxy did not come up '
          '(cached nodes likely stale after a subscription reset)')
    print(open(os.path.join(WORK, 'log.txt')).read()[-800:])
    return 1


if __name__ == '__main__':
    sys.exit(main())
