import os
import hashlib
import re
from urllib.parse import urlsplit
import sys
import time
import json
import yaml
import socket
import requests
import base64
import urllib.parse
import ipaddress
from pathlib import Path
import dns.message
import dns.edns
import dns.rdatatype
import dns.resolver
from concurrent.futures import ThreadPoolExecutor

def is_valid_ip(ip_str):
    """过滤掉机场用于提示节点的无效 IP 或公共 DNS"""
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return False
        # 排除经常被用作 dummy 节点的 DNS IP
        dummy_ips = {'1.1.1.1', '8.8.8.8', '8.8.4.4', '1.0.0.1', '255.255.255.255', '0.0.0.0'}
        if str(ip) in dummy_ips:
            return False
        return True
    except ValueError:
        return False

def doh_resolve(domain, url, ecs=None):
    """通过 DoH (POST wire-format) 解析域名，可选携带 ECS 客户端子网"""
    ips = set()
    for rtype in ('A', 'AAAA'):
        try:
            query = dns.message.make_query(domain, rtype)
            if ecs:
                query.use_edns(0, payload=1232, options=[dns.edns.ECSOption(ecs, 24)])
            resp = requests.post(url, data=query.to_wire(),
                                 headers={'Content-Type': 'application/dns-message'}, timeout=10)
            resp.raise_for_status()
            for rrset in dns.message.from_wire(resp.content).answer:
                for rdata in rrset:
                    if rdata.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                        ip = rdata.address
                        if is_valid_ip(ip):
                            ips.add(ip)
        except Exception:
            pass
    return ips

def udp_resolve(domain, nameserver):
    """通过指定 UDP DNS 解析域名"""
    ips = set()
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [nameserver]
    resolver.timeout = 3
    resolver.lifetime = 6
    for rtype in ('A', 'AAAA'):
        try:
            for rdata in resolver.resolve(domain, rtype):
                ip = rdata.to_text()
                if is_valid_ip(ip):
                    ips.add(ip)
        except Exception:
            pass
    return ips

def parse_dns_server(spec):
    """把 Clash 的 nameserver 条目解析为 ('doh', url, ecs) 或 ('udp', ip)"""
    spec = str(spec).strip()
    url, _, frag = spec.partition('#')
    ecs = None
    for part in frag.split('&'):
        if part.startswith('ecs='):
            ecs = part.split('=', 1)[1]
    if url.startswith(('http://', 'https://')):
        return ('doh', url, ecs)
    if '://' in url:
        return ('udp', url.split('://', 1)[1].split(':')[0], None)
    return ('udp', url.split(':')[0], None)

def dns_spec_host(spec):
    """从 DNS 条目里取出服务器主机名（DoH 取 URL host，UDP/tls 取 IP）"""
    kind, target, _ = parse_dns_server(spec)
    if kind == 'doh':
        try:
            return urlsplit(target).hostname or ''
        except Exception:
            return ''
    return target


def get_ips_by_dns_spec(domain, dns_specs):
    """按指定 DNS 服务器列表解析域名（对应各机场 proxy-server-nameserver 策略）"""
    ips = set()
    for spec in dns_specs:
        kind, target, ecs = parse_dns_server(spec)
        if kind == 'doh':
            ips |= doh_resolve(domain, target, ecs)
        else:
            ips |= udp_resolve(domain, target)
    return ips

def get_ips_from_domain(domain):
    """解析域名获取 IP 列表 (结合 socket 原生解析与 dnspython 公共 DNS 解析，最大化提取 IP，支持 v4/v6)"""
    ips = set()
    
    try:
        if is_valid_ip(domain):
            ips.add(domain)
            return ips
    except Exception:
        pass
        
    success = False
    max_retries = 3
    
    # 方法 1：原生 Socket 解析 (利用系统 DNS 获取最优 CDN 节点)
    for attempt in range(max_retries):
        try:
            results = socket.getaddrinfo(domain, None, family=socket.AF_UNSPEC)
            for result in results:
                ip = result[4][0]
                if is_valid_ip(ip):
                    ips.add(ip)
            if ips:
                success = True
                break
        except Exception:
            pass

    # 方法 2：dnspython 指定公共 DNS 解析 (获取全局 Anycast 节点)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ['8.8.8.8', '1.1.1.1', '223.5.5.5']
    resolver.timeout = 2
    resolver.lifetime = 3
    
    for attempt in range(max_retries):
        try:
            dns_success = False
            # IPv4 解析
            try:
                ans_a = resolver.resolve(domain, 'A')
                for rdata in ans_a:
                    ip = rdata.to_text()
                    if is_valid_ip(ip):
                        ips.add(ip)
                dns_success = True
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
                
            # IPv6 解析
            try:
                ans_aaaa = resolver.resolve(domain, 'AAAA')
                for rdata in ans_aaaa:
                    ip = rdata.to_text()
                    if is_valid_ip(ip):
                        ips.add(ip)
                dns_success = True
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
                
            if dns_success:
                success = True
                break
                
        except Exception as e:
            if attempt == max_retries - 1:
                print(f"dnspython failed to resolve {domain}: {e}")
                
    if not success and not ips:
        # 两种方法都失败，回退保留原始域名 (IP 字面量除外，DOMAIN 规则匹配不了 IP)
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            ips.add(f"DOMAIN:{domain}")
        
    return ips

def parse_clash_yaml(content):
    """解析 Clash YAML 提取 server"""
    servers = set()
    exclude_pattern = re.compile(r"(?i)(剩余|套餐|直连|meta|永久网址|到期)")
    try:
        config = yaml.safe_load(content)
        if config and 'proxies' in config:
            for proxy in config['proxies']:
                name = proxy.get('name', '')
                if exclude_pattern.search(name):
                    continue
                server = proxy.get('server')
                if server:
                    servers.add(server)
    except Exception as e:
        print(f"YAML parsing error: {e}")
    return servers

def parse_clash_yaml_with_dns(content):
    """解析订阅 YAML，返回 (servers, dns_specs)

    dns_specs 为机场配置里 proxy-server-nameserver 与 nameserver-policy 的值，
    按机场自己的解析策略解析节点域名，避免落到慢速 CDN 边缘。
    """
    servers = parse_clash_yaml(content)
    dns_specs = []
    policy_specs = {}
    try:
        config = yaml.safe_load(content)
    except Exception:
        return servers, dns_specs, policy_specs
    if not isinstance(config, dict):
        return servers, dns_specs, policy_specs

    dns_conf = config.get('dns') or {}
    if not isinstance(dns_conf, dict):
        return servers, dns_specs, policy_specs

    psn = dns_conf.get('proxy-server-nameserver')
    if isinstance(psn, list) and psn:
        dns_specs = list(psn)
    elif isinstance(psn, str) and psn.strip():
        dns_specs = [psn]

    # 节点域名专用策略：优先 proxy-server-nameserver-policy（mihomo 只认这个键），
    # 老机场可能只写 nameserver-policy，一并兼容。
    for key in ('proxy-server-nameserver-policy', 'nameserver-policy'):
        policy = dns_conf.get(key) or {}
        if not isinstance(policy, dict):
            continue
        for domain, value in policy.items():
            if not isinstance(value, list):
                value = [value]
            # 键可以是逗号并列的多个域名，mihomo 会拆开
            for sub in str(domain).split(','):
                sub = sub.strip().lower()
                if not sub or sub.startswith('geosite:') or sub.startswith('rule-set:'):
                    continue
                policy_specs.setdefault(sub, []).extend(str(v) for v in value)
    return servers, dns_specs, policy_specs

def parse_node_uris(content):
    """从 base64 解码后的分享链接中提取 server (支持 ss / vmess / trojan / vless / hysteria2 / tuic)"""
    servers = set()
    for line in content.splitlines():
        line = line.strip()
        if '://' not in line:
            continue
        scheme, _, body = line.partition('://')
        scheme = scheme.lower()
        try:
            if scheme == 'vmess':
                # vmess://base64(JSON)，host 在 add 字段
                body = body.split('#', 1)[0]
                info = json.loads(base64.b64decode(body + '=' * (-len(body) % 4)))
                host = info.get('add') or ''
            elif scheme == 'ss':
                # 两种形式: ss://base64(method:pass)@host:port 或 ss://base64(method:pass@host:port)
                body = body.split('#', 1)[0]
                if '@' not in body:
                    body = base64.b64decode(body + '=' * (-len(body) % 4)).decode('utf-8')
                host = urllib.parse.urlsplit('//' + body).hostname or ''
            else:
                # trojan / vless / hysteria2 / tuic 等标准 URL 形式
                host = urllib.parse.urlsplit(line).hostname or ''
            host = str(host).strip()
            if re.fullmatch(r'[0-9A-Za-z._:\[\]-]+', host):
                servers.add(host)
        except Exception:
            continue
    return servers

def decode_base64_text(content):
    """尝试把订阅内容按 Base64 解码为文本 (容忍换行与缺失 padding)"""
    text = re.sub(r'\s+', '', content)
    if not text:
        return None
    text += '=' * (-len(text) % 4)
    for candidate in (text, text.replace('-', '+').replace('_', '/')):
        try:
            return base64.b64decode(candidate).decode('utf-8')
        except Exception:
            continue
    return None

LAST_CONTENT = {}



def redact(url):
    """抹掉 URL 里的凭据参数，日志/异常里只留主机名和路径。

    公开仓库的 Actions 日志任何人都能看，订阅 token 绝不能出现在里面。
    异常信息（requests 的 Error 字符串）本身会带上完整 URL，所以凡是
    把 url 或异常往外打的地方都必须过这个函数。
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ''
        if parts.port:
            host = f"{host}:{parts.port}"
        path = parts.path or '/'
        return f"{parts.scheme}://{host}{path}?<redacted>"
    except Exception:
        return '<unparseable-url>'


_URL_RE = re.compile(r'''https?://[^\s"'<>]+''')


def redact_text(text):
    """把任意文本里出现的 http(s) 链接统一脱敏（用于异常消息）。"""
    return _URL_RE.sub(lambda m: redact(m.group(0)), str(text))

def process_subscription(url):
    """处理单个订阅链接，返回 (servers, dns_specs, policy_specs)

    dns_specs / policy_specs 取自机场下发的 Clash 配置里的
    proxy-server-nameserver 与 nameserver-policy：节点域名必须用机场自己的
    DNS 解析，否则会拿到其他区域的 CDN 边缘 IP（慢速线路）。
    """
    servers = set()
    dns_specs = []
    policy_specs = {}
    headers = {
        # 伪装成 Clash Meta 客户端，触发机场下发完整节点配置
        'User-Agent': 'clash.meta'
    }
    print(f"Fetching: {redact(url)}")
    # 可选：某些机场按源 IP 屏蔽机房出口（GitHub runner 会拿到 200 + 空响应），
    # 此时设置 PROXY 环境变量走代理拉取；不设置则直连。
    proxy = os.environ.get('PROXY', '').strip()
    proxies = {'http': proxy, 'https': proxy} if proxy else None
    if proxy and not _proxy_alive(proxy):
        print(f'Proxy {proxy} not listening; falling back to direct connection.')
        proxies = None
    # 抓取失败时重试（含首次共 4 次），退避 5/10/15 秒，吸收瞬时网络抖动
    attempts = 4
    content = None
    for attempt in range(1, attempts + 1):
        try:
            resp = requests.get(url, headers=headers, timeout=30, proxies=proxies)
            resp.raise_for_status()
            resp.encoding = 'utf-8'
            content = resp.text
            break
        except Exception as e:
            print(f"Fetch attempt {attempt}/{attempts} failed for {redact(url)}: {redact_text(e)}")
            if attempt < attempts:
                time.sleep(attempt * 5)

    if content is None:
        print(f"Giving up on {redact(url)} after {attempts} attempts.")
        return servers, dns_specs, policy_specs

    if not content.strip():
        print(f"Subscription returned an empty body (likely IP-blocked). "
              f"Set PROXY env/secret to fetch it through a proxy.")
        return servers, dns_specs, policy_specs

    # 尝试作为 YAML 解析
    parsed_servers, dns_specs, policy_specs = parse_clash_yaml_with_dns(content)
    if parsed_servers:
        print(f"Parsed {len(parsed_servers)} unique server domains as YAML.")
        servers.update(parsed_servers)
    else:
        print("Content is not valid Clash YAML or contains 0 proxies. Attempting Base64 decode...")
        # 部分机场对非 Clash 客户端下发 base64 内容，解码后可能是 YAML 或节点分享链接
        decoded = decode_base64_text(content)
        if decoded is None:
            print(f"Not Base64 either. First 100 chars of response: {content[:100]}")
        else:
            parsed_servers, dns_specs, policy_specs = parse_clash_yaml_with_dns(decoded)
            if not parsed_servers:
                parsed_servers = parse_node_uris(decoded)
            if parsed_servers:
                print(f"Parsed {len(parsed_servers)} unique servers from Base64 content.")
                servers.update(parsed_servers)
            else:
                print("Base64 decoded, but no servers found inside.")

    if dns_specs:
        print(f"Using airport DNS policy for {len(servers)} domains: {len(dns_specs)} nameserver(s)")
    LAST_CONTENT[url] = content
    return servers, dns_specs, policy_specs


def match_policy(policy_specs, domain):
    """按 mihomo 的域名通配语义匹配策略键：精确 > +.suffix > *.suffix"""
    domain = domain.lower().rstrip('.')
    if domain in policy_specs:
        return policy_specs[domain]
    best = None
    best_len = -1
    for key, spec in policy_specs.items():
        for prefix in ('+.', '*.', '.'):
            if key.startswith(prefix):
                suffix = key[len(prefix):].rstrip('.')
                if domain == suffix or domain.endswith('.' + suffix):
                    if len(suffix) > best_len:
                        best, best_len = spec, len(suffix)
                break
    return best


def resolve_all(subscriptions):
    """按各机场自己的 DNS 策略解析；没有策略的域名走通用解析

    机场下发的 proxy-server-nameserver 可能是该机场私有的 DoH 节点，
    只在它明确属于自己（有 policy 命中）或机场没给 policy 时才用，
    否则会把 A 家的私有 DoH 套到 B 家的域名上。
    """
    domain_specs = {}
    for servers, dns_specs, policy_specs in subscriptions:
        for server in servers:
            try:
                ipaddress.ip_address(server)
                continue          # IP 字面量无需解析
            except ValueError:
                pass
            matched = match_policy(policy_specs, server)
            if matched:
                specs = matched
            elif not policy_specs and dns_specs:
                specs = dns_specs          # 该机场没写 policy，用它的 psn
            else:
                continue                   # 有 policy 但没命中 -> 走通用解析
            domain_specs.setdefault(server, set()).update(str(s) for s in specs)

    all_ips = set()
    with ThreadPoolExecutor(max_workers=20) as executor:
        futures = {}
        for domain in domain_specs:
            futures[executor.submit(get_ips_by_dns_spec, domain, sorted(domain_specs[domain]))] = domain
        fallback = [d for d in set().union(*[s for s, _, _ in subscriptions]) if d not in domain_specs]
        for domain in fallback:
            futures[executor.submit(get_ips_from_domain, domain)] = domain
        for fut, domain in futures.items():
            try:
                all_ips.update(fut.result())
            except Exception as e:
                print(f"resolve failed for {domain}: {e}")

    # DNS 服务器自身的地址也要进白名单：节点域名靠它们解析，
    # 若它们被判为需要代理，就会形成 代理->查DNS->代理 的循环。
    used_specs = set()
    for specs in domain_specs.values():
        used_specs.update(specs)
    for _, dns_specs, policy_specs in subscriptions:
        used_specs.update(str(s) for s in dns_specs)
        for specs in policy_specs.values():
            used_specs.update(str(s) for s in specs)
    dns_hosts = set()
    for spec in used_specs:
        host = dns_spec_host(spec)
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            dns_hosts.add(host)          # 已经是 IP，直接收
        except ValueError:
            dns_hosts |= get_ips_from_domain(host)   # DoH 用域名，解析出 IP
    dns_ips = {h for h in dns_hosts if not h.startswith('DOMAIN:')}
    print(f"Added {len(dns_ips)} DNS server address(es) to the whitelist")
    return all_ips, dns_ips


BOOTSTRAP_TYPES = ('trojan', 'vmess', 'vless', 'ss', 'hysteria2', 'hy2', 'tuic', 'ssr')


def pick_bootstrap_nodes(content, limit=3):
    """从订阅 YAML 里挑几个节点当下一轮的跳板。

    只保留能直接拿来做固定出口的字段（server/port/密码/SNI），
    按"延迟最低优先"排不了序，就取前几个不同类型的，保证换地址时还有备选。
    """
    try:
        config = yaml.safe_load(content)
    except Exception:
        return []
    if not isinstance(config, dict):
        return []
    nodes = []
    seen = set()
    for proxy in (config.get('proxies') or []):
        if not isinstance(proxy, dict):
            continue
        ptype = str(proxy.get('type', '')).lower()
        if ptype not in BOOTSTRAP_TYPES:
            continue
        server = proxy.get('server')
        port = proxy.get('port')
        if not server or not port:
            continue
        # 尽量挑域名节点（IP 节点换地址后更容易整体失效，但仍作备选）
        key = (server, port)
        if key in seen:
            continue
        seen.add(key)
        node = {k: v for k, v in proxy.items()
                if k in ('name', 'type', 'server', 'port', 'password', 'uuid',
                         'cipher', 'sni', 'network', 'tls', 'skip-cert-verify',
                         'servername', 'ws-opts', 'grpc-opts', 'alterId')}
        nodes.append(node)
        if len(nodes) >= limit:
            break
    return nodes



BOOT_CACHE = 'bootstrap_nodes.enc'
BOOT_CACHE_PLAIN = 'bootstrap_nodes.yaml'



def _proxy_alive(proxy):
    """探一下本地代理端口是否真的在监听。

    bootstrap 节点失效（机场重置订阅会换密码）时代理根本起不来，
    这时若还硬走 PROXY，三家机场会全部连接失败——明明本机能直连。
    """
    try:
        parts = urlsplit(proxy)
        with socket.create_connection((parts.hostname, parts.port or 80), timeout=3):
            return True
    except Exception:
        return False


def _fernet():
    """用 BOOTSTRAP_KEY secret 派生 Fernet 密钥；没配就当没有缓存。"""
    secret = os.environ.get('BOOTSTRAP_KEY', '').strip()
    if not secret:
        return None
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        print("cryptography not installed; bootstrap cache disabled.")
        return None
    digest = hashlib.sha256(secret.encode('utf-8')).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def save_bootstrap_cache(nodes):
    """把跳板节点加密后写盘。公开仓库里只出现密文，密码不外泄。"""
    fer = _fernet()
    if fer is None or not nodes:
        return
    plain = yaml.safe_dump({'proxies': nodes}, allow_unicode=True, sort_keys=False).encode('utf-8')
    with open(BOOT_CACHE, 'wb') as f:
        f.write(fer.encrypt(plain))
    print(f"Cached {len(nodes)} bootstrap node(s) (encrypted) to {BOOT_CACHE}")


def load_bootstrap_cache():
    """读回上一轮缓存的跳板节点；没有/解不开都返回空。"""
    fer = _fernet()
    if fer is None or not os.path.exists(BOOT_CACHE):
        return []
    try:
        plain = fer.decrypt(open(BOOT_CACHE, 'rb').read())
        data = yaml.safe_load(plain.decode('utf-8'))
        nodes = data.get('proxies') if isinstance(data, dict) else None
        return nodes or []
    except Exception as e:
        print(f"bootstrap cache unreadable: {type(e).__name__}")
        return []

HISTORY_SECONDS = 14 * 86400
SEEN_MARKER = '# node-last-seen: '


def route_for_ip(address):
    ip = ipaddress.ip_address(address)
    prefix = 24 if ip.version == 4 else 64
    kind = 'IP-CIDR' if ip.version == 4 else 'IP-CIDR6'
    return f'{kind},{ipaddress.ip_network((ip, prefix), strict=False)}'


def valid_domain(domain):
    """Validate Unicode hostnames with IDNA while preserving their original spelling."""
    if not isinstance(domain, str) or not domain or any(c in domain for c in ',\r\n'):
        return False
    try:
        ascii_domain = domain.encode('idna').decode('ascii')
    except UnicodeError:
        return False
    return bool(re.fullmatch(r'[a-zA-Z0-9_.-]+', ascii_domain))


def write_routes(output, servers, node_ips, dns_ips, failed, now):
    # 保持规则行不变：路由器用 awk 直接读取第二列，不接受行尾注释。
    try:
        previous = output.read_text(encoding='utf-8')
    except FileNotFoundError:
        previous = ''
    payload, marker, metadata = previous.partition(SEEN_MARKER)
    dates = json.loads(metadata) if marker else {}
    if not isinstance(dates, dict):
        raise ValueError('Invalid node history')
    dns = {route_for_ip(ip) for ip in dns_ips}
    seen = {}
    domains = set()
    for host in servers:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            domains.add(host)

    for rule in (yaml.safe_load(payload) or {}).get('payload') or []:
        if failed and rule.startswith('DOMAIN,'):
            domains.add(rule.split(',', 1)[1])
        if not rule.startswith(('IP-CIDR,', 'IP-CIDR6,')):
            continue
        cidr = rule.split(',', 1)[1]
        try:
            network = ipaddress.ip_network(cidr)
        except ValueError:
            continue
        if not network.is_global or network.is_multicast or rule != route_for_ip(network.network_address):
            continue
        # 仅首次迁移旧版清单。之后绝不因读到旧规则或 DNS 服务器地址而续期。
        last = dates.get(cidr) if marker or rule in dns else now
        if type(last) is int and 0 <= now - last < HISTORY_SECONDS:
            seen[rule] = last

    for ip in node_ips:
        if not ip.startswith('DOMAIN:'):
            seen[route_for_ip(ip)] = now
    rules = dns | set(seen) | {f'DOMAIN,{d}' for d in domains if valid_domain(d)}
    dates = {rule.split(',', 1)[1]: last for rule, last in seen.items()}
    with output.open('w', encoding='utf-8') as f:
        f.write('payload:\n' if rules else 'payload: []\n')
        for rule in sorted(rules):
            f.write(f'  - {rule}\n')
        f.write(SEEN_MARKER + json.dumps(dates, sort_keys=True) + '\n')
    print(f'Retained {sum(t < now for t in seen.values())} historical node networks')
    print(f'Successfully wrote {len(rules)} rules to {output}')


def main():
    # 每家机场可给多个主备链接，用分号分隔：AIRPORT1="url1;url2"
    airports = []
    for i in range(1, 10):
        raw = os.environ.get(f'AIRPORT{i}', '').strip()
        if not raw:
            continue
        candidates = [u.strip() for u in raw.split(';') if u.strip()]
        if candidates:
            airports.append(candidates)

    if not airports:
        print("No AIRPORT1-AIRPORT9 found in environment variables.")
        return

    subscriptions = []
    failed = 0
    for candidates in airports:
        servers, dns_specs, policy_specs = set(), [], {}
        for url in candidates:
            servers, dns_specs, policy_specs = process_subscription(url)
            if servers:
                if len(candidates) > 1:
                    print(f"Using endpoint {candidates.index(url) + 1}/{len(candidates)} for this airport.")
                break
            print("Endpoint unavailable, trying next one...")
        if not servers:
            failed += 1
        subscriptions.append((servers, dns_specs, policy_specs))

    # 全部失败：不覆盖白名单，直接失败（保留上一版，避免写出空列表）
    if failed == len(airports):
        print(f"All {failed} airports failed or empty, aborting without updating the whitelist.")
        sys.exit(1)

    if failed:
        print(f"WARNING: {failed}/{len(airports)} airports unavailable; "
              "keeping previous domains and unexpired node networks.")

    all_servers = set().union(*[s for s, _, _ in subscriptions])
    print(f"Total unique servers extracted: {len(all_servers)}")
    node_ips, dns_ips = resolve_all(subscriptions)
    print(f"Total unique IPs resolved: {len(node_ips | dns_ips)}")
    write_routes(Path('custom_routes.yaml'), all_servers, node_ips, dns_ips, failed, int(time.time()))

    # 存下一轮可用的跳板节点：下一轮 CI 用它们当出口拉订阅。
    # 有这些节点，就不再依赖任何一个手写的固定节点。
    nodes = []
    seen = set()
    for content in LAST_CONTENT.values():
        for node in pick_bootstrap_nodes(content):
            key = (node['type'], node['server'], node['port'])
            if key in seen:
                continue
            seen.add(key)
            nodes.append(node)
    save_bootstrap_cache(nodes)

if __name__ == '__main__':
    main()
