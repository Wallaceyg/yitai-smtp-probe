# -*- coding: utf-8 -*-
"""便携 SMTP 邮箱探测（单文件、纯标准库、不碰数据库）。

用途：当本机出口 IP 被 Spamhaus 等 RBL 列名时，换一台「干净出口」的电脑
（家里另一条宽带 / 手机热点 / 香港或上海同事电脑）跑这个脚本，把
「被拦而无法验证」的邮箱一次性筛出真活真死。

用法：
  1) 把待测邮箱写进 emails.txt（每行一个，或 CSV 第一列）
  2) python portable_smtp_probe.py --in emails.txt --out result.csv
  3) 脚本先测当前出口是否被拦（连 2 个大 MX 看是否回 blocked/blacklist），
     被拦会直接提示并退出，不白跑。
  4) 结果 result.csv 带回原机器，用 tools/apply_probe_csv.py 回写 CRM。

只做 EHLO / MAIL FROM / RCPT TO 三步，不发送任何邮件内容；同域串行、
跨域并发，默认 1.0 秒间隔，可 --delay 调大。
"""
import argparse
import csv
import os
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

TIMEOUT = 15
BIG_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "me.com", "aol.com", "qq.com", "163.com",
    "126.com", "sina.com", "foxmail.com",
}
EHLO_NAME = "mail.probe.local"
MAIL_FROM = "postmaster@probe.local"
BAD_CODES = {"550", "551", "552", "553", "554"}
BLOCK_RE = re.compile(
    r"spamhaus|barracuda|trend micro|\brbls?\b|_rbl\b|unwelcome_type|blacklist|"
    r"black list|blocked using|bad reputation|listed by|listed as abusive|"
    r"spamauditor|helo command|client host.*blocked|mail from <[\d.]+>|"
    r"delivery from [\d.]+|your ip address|reverse hostname|missing rdns|"
    r"\brdns\b|ptr record|reverse dns|bad sender ip|junkmail rejected|"
    r"zen\.mimecast|ip name lookup failed|sender ip must resolve|"
    r"verification failed for <|recipient address rejected: access denied",
    re.I)

_lock = threading.Lock()
_dns_cache = {}


def exit_ip():
    try:
        import urllib.request
        return urllib.request.urlopen("https://ifconfig.me/ip", timeout=10).read().decode().strip()
    except Exception:
        return "unknown"


def mx_of(domain):
    with _lock:
        if domain in _dns_cache:
            return _dns_cache[domain]
    out = []
    try:
        import subprocess
        # Windows: nslookup 不依赖第三方库（Linux/Mac 也自带）；中文 Windows 输出为 GBK
        r = subprocess.run(["nslookup", "-type=MX", domain], capture_output=True, timeout=20)
        raw = (r.stdout or b"") + (r.stderr or b"")
        try:
            txt = raw.decode("utf-8")
        except Exception:
            txt = raw.decode("gbk", "ignore")
        # 两种 nslookup 输出格式都兼容：
        #   "MX preference = 20, mail exchanger = host."  /  "mail exchanger = 20 host."
        for m in re.finditer(r"MX preference\s*=\s*(\d+),\s*mail exchanger\s*=\s*(\S+)", txt):
            out.append((int(m.group(1)), m.group(2).rstrip(".")))
        if not out:
            for m in re.finditer(r"mail exchanger\s*=\s*(\d+)\s+(\S+)", txt):
                out.append((int(m.group(1)), m.group(2).rstrip(".")))
        out.sort()
    except Exception:
        pass
    res = [h for _, h in out]
    with _lock:
        _dns_cache[domain] = res
    return res


class SMTP:
    def __init__(self, host):
        self.s = socket.create_connection((host, 25), timeout=TIMEOUT)
        self.s.settimeout(TIMEOUT)
        self.buf = self._read()

    def _read(self):
        buf = b""
        while True:
            try:
                ch = self.s.recv(2048)
            except socket.timeout:
                break
            if not ch:
                break
            buf += ch
            txt = buf.decode("utf-8", "ignore")
            lines = [l for l in txt.split("\r\n") if l]
            if lines and lines[-1][:3].isdigit() and lines[-1][3:4] in (" ", ""):
                break
            if len(buf) > 8192:
                break
        return buf.decode("utf-8", "ignore")

    def cmd(self, c):
        self.s.sendall(c.encode() + b"\r\n")
        return self._read()

    def close(self):
        try:
            self.s.sendall(b"QUIT\r\n")
        except Exception:
            pass
        try:
            self.s.close()
        except Exception:
            pass


def probe_domain(domain, emails, gap=1.0):
    out = {}
    mxs = mx_of(domain)
    if not mxs:
        for e in emails:
            out[e] = ("no_mx", "", "域名无MX记录")
        return out
    fails = 0
    for e in emails:
        if fails >= 3:
            out[e] = ("unknown", "", "同域连续失败，已放弃该域")
            continue
        res, code, detail = "error", "", ""
        sock = None
        try:
            for host in mxs[:2]:
                try:
                    sock = SMTP(host)
                    break
                except Exception:
                    continue
            if not sock:
                res, detail = "error", "连不上25端口"
                fails += 1
            else:
                sock.cmd("EHLO %s" % EHLO_NAME)
                r = sock.cmd("MAIL FROM:<%s>" % MAIL_FROM)
                if not r.startswith("250"):
                    res, code, detail = "unknown", r[:3], "MAIL FROM被拒"
                else:
                    r = sock.cmd("RCPT TO:<%s>" % e)
                    code = r[:3]
                    if code == "250":
                        res, detail = "ok", "地址存在"
                    elif code in BAD_CODES:
                        first = r.split("\r\n")[0]
                        if BLOCK_RE.search(r):
                            # 对方拒的是「我方出口 IP」，不是这个地址：只能记 unknown，绝不能记 bad
                            res, detail = "unknown", "[被拦]" + first[4:160]
                        else:
                            res, detail = "bad", first[4:160]
                    elif code.startswith("4"):
                        res, detail = "unknown", "临时拒绝" + code
                        fails += 1
                    else:
                        res, detail = "unknown", (r.split("\r\n")[0][:120] or "无响应")
                sock.close()
        except Exception as ex:
            res, code, detail = "error", "", type(ex).__name__
            fails += 1
            try:
                if sock:
                    sock.close()
            except Exception:
                pass
        out[e] = (res, code, detail)
        if res in ("ok", "bad"):
            fails = 0
        time.sleep(gap)
    return out


def health_check():
    """探测前自检：用 Gmail 做一次 RCPT。
    - 返回 550「账号不存在」= 能正常探测（好出口）
    - 返回含 Spamhaus/Barracuda/缺rDNS 等 = 脏出口，提示换网络（不同收件服务器策略不同，
      这里只做提示，不中断；探测中命中「被拦」的地址一律记 unknown 不会误判为 bad）"""
    ip = exit_ip()
    print("出口 IP:", ip)
    dirty = 0
    for dom in ("gmail.com", "outlook.com"):
        mxs = mx_of(dom)
        if not mxs:
            print("  [DNS 失败] %s" % dom)
            continue
        try:
            s = SMTP(mxs[0])
            s.cmd("EHLO %s" % EHLO_NAME)
            s.cmd("MAIL FROM:<%s>" % MAIL_FROM)
            r = s.cmd("RCPT TO:<zz-not-exist-9x7y6z5w@%s>" % dom)
            s.close()
            first = r.split("\r\n")[0][:120] or "(无响应)"
            if BLOCK_RE.search(r):
                dirty += 1
                print("  [被拦] %s -> %s" % (dom, first))
            else:
                print("  [正常] %s -> %s" % (dom, first))
        except Exception as e:
            print("  [连接失败] %s: %s" % (dom, str(e)[:80]))
    if dirty:
        print("  ⚠ 当前出口被部分收件服务器列名；被拦的地址会记 unknown（不会误判 bad）。")
        print("    想要尽可能多的 ok/bad 结论，建议换手机热点/另一条宽带/香港或上海同事电脑跑。")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", dest="out", required=True)
    ap.add_argument("--delay", type=float, default=1.0)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--force", action="store_true", help="跳过出口自检")
    args = ap.parse_args()

    if not args.force and not health_check():
        return 2

    emails, seen = [], set()
    with open(args.inp, encoding="utf-8-sig", errors="ignore") as f:
        for line in f:
            e = line.strip().split(",")[0].strip().lower()
            if "@" in e and e not in seen:
                seen.add(e)
                emails.append(e)
    done = set()
    if os.path.exists(args.out):
        with open(args.out, encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                done.add((r.get("email") or "").strip().lower())
    todo = [e for e in emails if e not in done]
    if args.limit:
        todo = todo[:args.limit]
    print("待测 %d（已完成 %d）" % (len(todo), len(done)))

    newf = not os.path.exists(args.out)
    fo = open(args.out, "a", encoding="utf-8", newline="")
    w = csv.writer(fo)
    if newf:
        w.writerow(["email", "result", "code", "detail", "checked_at", "exit_ip"])
        fo.flush()

    by_dom = {}
    for e in todo:
        by_dom.setdefault(e.rsplit("@", 1)[1], []).append(e)

    ip = exit_ip()
    n = [0]

    def run(item):
        dom, ems = item
        g = max(args.delay, 2.5) if dom in BIG_MAIL else args.delay
        res = probe_domain(dom, ems, g)
        with _lock:
            for e, (r, c, d) in res.items():
                w.writerow([e, r, c, d, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip])
            fo.flush()
            n[0] += len(res)
            if n[0] % 50 < len(res):
                print("进度 %d/%d" % (n[0], len(todo)), flush=True)

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        list(ex.map(run, by_dom.items()))
    fo.close()
    print("完成，结果：", os.path.abspath(args.out))
    try:
        blk = sum(1 for r in csv.DictReader(open(args.out, encoding="utf-8-sig"))
                  if (r.get("detail") or "").startswith("[被拦]"))
        print("提示：结果中 %d 条为「出口被拦」(unknown)，不代表地址不存在。" % blk)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
