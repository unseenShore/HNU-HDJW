#!/usr/bin/env python3
"""HNU 选课监控（自动登录版）：Cookie 失效时用账号密码重新登录并回写 Cookie，过滤已满/冲突/限选，多线程轮询并自动选课。"""
import argparse
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import requests

BASE = "https://hdjw.hnu.edu.cn"
CAS_ORIGIN = "https://cas.hnu.edu.cn"
SSO_PAGE = BASE + "/jsxsd/sso.jsp"
MAIN_PAGE = BASE + "/jsxsd/framework/xsMain.jsp"
MAIN_CAMPUS = "主校区"
SELECT_COOLDOWN = 2.0
LOGIN_COOLDOWN = 2.0
LOG_EVERY = 30  # 每个线程每 N 次查询记一条心跳日志
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/160.0.0.0 Safari/537.36 Edg/160.0.0.0")
LOG_LOCK = threading.Lock()

COLS14 = ["jx0404id", "kch", "kcmc", "ktmc", "fzmc", "xf", "skls", "sksj", "skdd",
          "xqmc", "xkrs", "syrs", "ctsm", "czOper"]
COLS_CX = ["jx0404id", "kch", "kcmc", "fzmc", "ktmc", "xf", "skls", "sksj", "skdd",
           "xqmc", "syrs", "ctsm", "czOper"]
COLS_FX = ["jx0404id", "kch", "kcmc", "ktmc", "fzmc", "xf", "skls", "sksj", "skdd",
           "xqmc", "syrs", "ctsm", "czOper"]
COLS_GG = ["jx0404id", "kch", "kcmc", "fzmc", "xf", "skls", "sksj", "skdd", "xqmc",
           "xkrs", "syrs", "skfsmc", "ctsm", "szkcflmc", "czOper"]
STD_PARAMS = ["kcxx", "skls", "skxq", "skjc", "endJc", "sfym", "sfct", "sfxx", "skfs", "kkdw", "kctype"]

TABS = {
    "main": {
        "label": "主修选课",
        "page": "getBxqjxk",
        "query": "/jsxsd/xsxkkc/xsxkBxqjhxk",
        "params": STD_PARAMS,
        "cols": COLS14,
        "select": "/jsxsd/xsxkkc/bxqjhxkOper",
    },
    "kcbx": {
        "label": "四史、创新创业、二外选课",
        "page": "getKcbxk",
        "query": "/jsxsd/xsxkkc/xsxkKcbxk",
        "params": STD_PARAMS,
        "cols": COLS14,
        "select": "/jsxsd/xsxkkc/kcbxkOper",
    },
    "ggxxk": {
        "label": "通识选修课",
        "page": "getGgxxk",
        "query": "/jsxsd/xsxkkc/xsxkGgxxkxk",
        "params": STD_PARAMS + ["szjylb"],
        "cols": COLS_GG,
        "select": "/jsxsd/xsxkkc/ggxxkxkOper",
    },
    "kzyx": {
        "label": "方案外选课",
        "page": "getKzyxk",
        "query": "/jsxsd/xsxkkc/xsxkFawxk",
        "params": STD_PARAMS,
        "cols": COLS14,
        "select": "/jsxsd/xsxkkc/fawxkOper",
    },
    "cxxk": {
        "label": "重修选课",
        "page": "comeInCxxk",
        "query": "/jsxsd/xsxkkc/xsxkCxxk",
        "params": ["kcxx", "skls", "skxq", "skjc", "sfym", "sfct", "sfxx", "skfs"],
        "cols": COLS_CX,
        "select": "/jsxsd/xsxkkc/CxxkOper",
    },
    "fxzy": {
        "label": "辅修选课",
        "page": "getFxzy",
        "query": "/jsxsd/xsxkkc/xsxkFxxk",
        "params": ["kcxx", "skls", "skfs"],
        "cols": COLS_FX,
        "select": "/jsxsd/xsxkkc/fxxkOper",
    },
}


class AuthError(RuntimeError):
    """登录态失效（返回登录页或未登录 JSON）。"""


class CredentialError(RuntimeError):
    """账号或密码被拒绝，重试无意义。"""


def looks_like_login_page(text):
    return ("loginForm" in text) or ("LoginToXk" in text) or ("userAccount" in text and "userPassword" in text)


def load_cookie(path):
    text = Path(path).read_text(encoding="utf-8-sig").strip()
    if not text:
        return ""
    if "\n" in text or text.startswith("curl"):
        m = (re.search(r"(?:-b|--cookie)\s+'([^']+)'", text)
             or re.search(r'(?:-b|--cookie)\s+"([^"]+)"', text)
             or re.search(r"(?i)-H\s+'Cookie:\s*([^']+)'", text))
        if not m:
            raise SystemExit(f"无法从 {path} 解析 Cookie")
        text = m.group(1)
    return " ".join(text.split())


def load_credentials(path):
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"凭据文件不存在：{p}")
    vals = {}
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().lower()
        if k in ("username", "user", "account", "useraccount", "账号"):
            vals["username"] = v.strip()
        elif k in ("password", "passwd", "pwd", "密码"):
            vals["password"] = v.strip()
    if not vals.get("username") or not vals.get("password"):
        raise SystemExit(f"凭据文件缺少 username/password：{path}")
    return vals["username"], vals["password"]


def rsa_encrypt_password(password, modulus_hex, exponent_hex):
    """复刻 CAS 页面 security.js：密码反转后按 126 字节分块做小端 RSA。"""
    modulus = int(modulus_hex, 16)
    exponent = int(exponent_hex, 16)
    chunk = len(modulus_hex) // 2 - 2
    data = password[::-1].encode("utf-8")
    if not data:
        data = b"\x00"
    parts = []
    for i in range(0, len(data), chunk):
        block = data[i:i + chunk].ljust(chunk, b"\x00")
        parts.append(format(pow(int.from_bytes(block, "little"), exponent, modulus), "x"))
    return " ".join(parts)


def perform_login(username, password):
    """走个人门户（CAS SSO）登录，成功返回教务域 Cookie 请求头字符串。"""
    session = requests.Session()
    session.headers.update({
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "User-Agent": USER_AGENT,
    })
    # 必须先访问 sso.jsp 拿到 bzb_jsxsd/SERVERID，CAS 带 ticket 跳回时才不会 500
    r0 = session.get(SSO_PAGE, timeout=15, allow_redirects=False)
    cas_url = r0.headers.get("Location") or ""
    if not cas_url:
        m = re.search(r"location\.href\s*=\s*['\"]([^'\"]+)['\"]", r0.text)
        cas_url = m.group(1) if m else ""
    if not cas_url:
        raise RuntimeError("sso.jsp 未返回 CAS 登录地址，页面结构可能已变化")
    r1 = session.get(cas_url, timeout=15)
    r1.raise_for_status()
    m_form = re.search(r'<form[^>]*id=["\']fm1["\'][^>]*>', r1.text)
    m_action = re.search(r'action=["\']([^"\']+)["\']', m_form.group(0)) if m_form else None
    m_exec = re.search(r'<input[^>]*name=["\']execution["\'][^>]*value=["\']([^"\']+)["\']', r1.text)
    if not (m_action and m_exec):
        raise RuntimeError("CAS 登录页缺少表单或 execution，页面结构可能已变化")
    try:
        kaptcha = session.get(CAS_ORIGIN + "/cas/v2/getKaptchaStatus", timeout=15).json()
    except ValueError:
        kaptcha = False
    if kaptcha:
        raise RuntimeError("CAS 登录需要图形验证码，无法自动登录")
    pub = session.get(CAS_ORIGIN + "/cas/v2/getPubKey", timeout=15).json()
    modulus_hex = str(pub["modulus"])
    exponent_hex = str(pub["exponent"])
    data = {
        "username": username,
        "password": rsa_encrypt_password(password, modulus_hex, exponent_hex),
        "authcode": "",
        "execution": m_exec.group(1),
        "_eventId": "submit",
    }
    action = m_action.group(1).strip()
    post_url = action if action.startswith("http") else CAS_ORIGIN + "/cas/" + action
    post_url = re.sub(r"\s+", "", post_url)
    r2 = session.post(post_url, data=data, timeout=20, allow_redirects=True,
                      headers={"Referer": cas_url, "Origin": CAS_ORIGIN,
                               "Content-Type": "application/x-www-form-urlencoded"})
    r2.raise_for_status()
    probe = session.get(MAIN_PAGE, timeout=15)
    main_ok = probe.status_code == 200 and len(probe.text) > 1000 and "loginForm" not in probe.text
    if not main_ok:
        err = ""
        for pat in (r'id=["\']msg["\'][^>]*>([^<]+)',
                    r'id=["\']formError["\'][^>]*>([^<]+)',
                    r'class=["\'][^"\']*(?:error|errors|alert)[^"\']*["\'][^>]*>([^<]+)'):
            m = re.search(pat, r2.text)
            if m:
                err = m.group(1).strip()
                break
        text = err or "登录失败（CAS 未跳转回已登录的教务页面）"
        if any(k in text for k in ("密码", "账号", "用户名", "不存在")):
            raise CredentialError(text)
        raise RuntimeError(text)
    cookie = "; ".join(f"{c.name}={c.value}" for c in session.cookies
                       if "hdjw.hnu.edu.cn" in (c.domain or ""))
    if not cookie:
        raise RuntimeError("登录成功但未获取到 Cookie")
    return cookie


def save_cookie(path, cookie):
    Path(path).write_text(cookie + "\n", encoding="utf-8")


def log(msg, log_file=None):
    line = f"[{datetime.now():%H:%M:%S}] {msg}"
    with LOG_LOCK:
        print(line, flush=True)
        if log_file:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def make_session(cookie, tab):
    session = requests.Session()
    session.headers.update({
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Origin": BASE,
        "Referer": f"{BASE}/jsxsd/xsxkkc/{tab['page']}",
        "User-Agent": USER_AGENT,
        "X-Requested-With": "XMLHttpRequest",
        "Cookie": cookie,
    })
    return session


def enter_selection(session, tab):
    """进入当前选课轮次并打开页签页面，建立选课会话；未开放抛 RuntimeError，登录失效抛 AuthError。"""
    list_url = BASE + "/jsxsd/xsxk/xklc_list"
    r = session.get(list_url, params={"Ves632DSdyV": "NEW_XSD_PYGL", "isallsc": "1"}, timeout=15)
    r.raise_for_status()
    if looks_like_login_page(r.text):
        raise AuthError("进入选课返回登录页")
    try:
        j = r.json()
    except ValueError:
        j = None
    if isinstance(j, dict) and (str(j.get("flag1")) == "2" or "登录" in str(j.get("msgContent") or "")):
        raise AuthError(str(j.get("msgContent") or "进入选课未登录"))
    r = session.post(BASE + "/jsxsd/xsxk/xklc_list_data",
                     data={"xkmc": "", "page": 1, "limit": 50},
                     headers={"X-Requested-With": "XMLHttpRequest", "Referer": r.url},
                     timeout=15)
    r.raise_for_status()
    try:
        data = r.json()
    except ValueError:
        if looks_like_login_page(r.text):
            raise AuthError("获取选课轮次返回登录页")
        raise RuntimeError(f"获取选课轮次返回非 JSON：{r.text.strip()[:80]!r}")
    if isinstance(data, dict) and (str(data.get("flag1")) == "2" or "登录" in str(data.get("msgContent") or "")):
        raise AuthError(str(data.get("msgContent") or "获取选课轮次未登录"))
    rounds = data.get("data") if isinstance(data, dict) else None
    if not rounds:
        raise RuntimeError("当前没有可进入的选课轮次（选课未开放）")
    zbid = rounds[0].get("jx0502zbid")
    if not zbid:
        raise RuntimeError("选课轮次缺少 jx0502zbid")
    ref = list_url
    for url in (f"{BASE}/jsxsd/xsxk/newXsxkzx?jx0502zbid={zbid}&isallsc=1",
                f"{BASE}/jsxsd/xsxk/selectBottom?jx0502zbid={zbid}&sfylxkstr=",
                f"{BASE}/jsxsd/xsxkkc/{tab['page']}"):
        r = session.get(url, headers={"Referer": ref}, timeout=15)
        r.raise_for_status()
        if looks_like_login_page(r.text) or "请重新登录" in r.text:
            raise AuthError("进入选课轮次时登录失效")
        ref = url
    if len(r.text) < 2000 or "no-open" in r.text:
        raise RuntimeError("选课页签未开放（可能不在选课时间内）")


def build_query_params(tab, args):
    vals = {
        "kcxx": args.codes[0] if len(args.codes) == 1 else "",
        "skls": "", "skxq": "", "skjc": "", "endJc": "",
        "sfym": "true" if args.filter_full else "false",
        "sfct": "true" if args.filter_conflict else "false",
        "sfxx": "true" if args.filter_restricted else "false",
        "skfs": "", "kkdw": "", "kctype": "", "szjylb": args.szjylb,
    }
    return {k: vals[k] for k in tab["params"]}


def query(session, tab, params):
    rows = []
    start = 0
    while True:
        body = {
            "sEcho": 1, "iColumns": len(tab["cols"]), "sColumns": "",
            "iDisplayStart": start, "iDisplayLength": 500,
            **{f"mDataProp_{i}": c for i, c in enumerate(tab["cols"])},
        }
        r = session.post(BASE + tab["query"], params=params, data=body, timeout=10)
        r.raise_for_status()
        try:
            data = r.json()
        except ValueError:
            if looks_like_login_page(r.text):
                raise AuthError("查询返回登录页")
            raise RuntimeError(f"查询返回非 JSON（系统可能未开启）：{r.text.strip()[:80]!r}")
        if not isinstance(data, dict) or "aaData" not in data:
            msg = str(data.get("msgContent") or data.get("message") or "") if isinstance(data, dict) else ""
            if isinstance(data, dict) and (str(data.get("flag1")) == "2" or "登录" in msg):
                raise AuthError(msg or "查询返回未登录 JSON")
            raise RuntimeError(f"查询未返回课程列表（系统可能未开启）：{msg or str(data)[:80]}")
        page = data.get("aaData") or []
        rows.extend(page)
        try:
            total = int(data.get("iTotalRecords") or 0)
        except (TypeError, ValueError):
            total = len(rows)
        # shortcut: 单次查询最多翻到约 10000 行，选课列表更大时需调大上限
        if not page or len(rows) >= total or start > 10000:
            return rows
        start += len(page)


def to_int(value):
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def eligible(rows, codes=None, campus=MAIN_CAMPUS, filter_conflict=True):
    codes = {c.upper() for c in codes} if codes else None
    out = []
    for row in rows:
        if to_int(row.get("syrs")) <= 0:
            continue
        if campus and row.get("xqmc") != campus:
            continue
        if str(row.get("xkzt")) == "9":
            continue
        if filter_conflict and str(row.get("ctsm") or "").strip():
            continue
        if codes and str(row.get("kch") or "").strip().upper() not in codes:
            continue
        out.append(row)
    return out


def describe(row):
    return (f"{row.get('kcmc')} [{row.get('jx0404id')}] {row.get('skls')} {row.get('sksj')} "
            f"{row.get('skdd')} {row.get('xqmc')} 已选{row.get('xkrs')}/余{row.get('syrs')}")


def enroll(session, tab, row):
    params = {
        "kcid": row.get("jx02id") or "",
        "cfbs": row.get("cfbs") or "",
        "jx0404id": row.get("jx0404id") or "",
        "xkzy": "",
        "trjf": "",
    }
    r = session.get(BASE + tab["select"], params=params, timeout=15)
    r.raise_for_status()
    try:
        data = r.json()
    except ValueError:
        if looks_like_login_page(r.text):
            raise AuthError("选课返回登录页")
        raise RuntimeError(f"选课返回非 JSON（系统可能未开启）：{r.text.strip()[:80]!r}")
    if not isinstance(data, dict):
        raise RuntimeError("选课返回异常 JSON")
    if "success" not in data:
        msg = str(data.get("msgContent") or data.get("message") or "")
        if str(data.get("flag1")) == "2" or "登录" in msg:
            raise AuthError(msg or "选课返回未登录 JSON")
        raise RuntimeError(msg or f"选课未返回结果（系统可能未开启）：{str(data)[:80]}")
    return data


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tab", choices=list(TABS), default="ggxxk",
                    help="页签：main 主修 / kcbx 四史创新创业二外 / ggxxk 通识选修 / kzyx 方案外 / cxxk 重修 / fxzy 辅修")
    ap.add_argument("--kch", default="", help="课程编码，精确匹配，多个用逗号分隔（留空=该页签全部课程）")
    ap.add_argument("--szjylb", default="", help="通选课类别（仅 ggxxk），默认全部检索，2401 科学探索与技术创新，2402 社会科学与现代社会，2403 艺术审美与表达沟通，2404 中华文化与世界文明")
    ap.add_argument("--campus", default=MAIN_CAMPUS, help="只选该校区，留空字符串=不限校区，默认 主校区")
    ap.add_argument("--no-filter-full", dest="filter_full", action="store_false", help="不过滤已满（默认过滤）")
    ap.add_argument("--no-filter-conflict", dest="filter_conflict", action="store_false", help="不过滤时间冲突（默认过滤）")
    ap.add_argument("--no-filter-restricted", dest="filter_restricted", action="store_false", help="不过滤限选（默认过滤）")
    ap.add_argument("--cookie-file", default=str(here / "hnu_cookie.txt"))
    ap.add_argument("--credentials-file", default=str(here / "hnu_credentials.txt"),
                    help="登录凭据文件（username=... / password=...）")
    ap.add_argument("--log-file", default=str(here / "hnu_xk_watch_auto.log"))
    ap.add_argument("--threads", type=int, default=4, help="并发查询线程数，默认 4")
    ap.add_argument("--interval", type=float, default=1.0, help="每个线程的轮询间隔秒，默认 1.0")
    ap.add_argument("--stagger", type=float, default=0.25, help="线程启动错峰间隔秒，默认 0.25")
    ap.add_argument("--start", help="开始运行时间 HH:MM（今天；已过则立即开始）")
    ap.add_argument("--deadline", help="截止时间 HH:MM（今天），到点退出")
    ap.add_argument("--once", action="store_true", help="只查询一次并打印结果")
    ap.add_argument("--dry-run", action="store_true", help="只监控，不提交选课")
    args = ap.parse_args()
    args.threads = max(1, args.threads)
    args.codes = [c.strip() for c in args.kch.split(",") if c.strip()]
    tab = TABS[args.tab]

    start = None
    if args.start:
        hh, mm = map(int, args.start.split(":"))
        now = datetime.now()
        start = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    deadline = None
    if args.deadline:
        hh, mm = map(int, args.deadline.split(":"))
        now = datetime.now()
        deadline = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if deadline <= now:
            raise SystemExit(f"截止时间 {args.deadline} 已过")
        if start and deadline <= start and start > now:
            raise SystemExit("截止时间必须晚于开始时间")

    if not args.once and start and start > datetime.now():
        log(f"等待开始时间 {start:%H:%M}……", args.log_file)
        while (remain := (start - datetime.now()).total_seconds()) > 0:
            time.sleep(min(remain, 1.0))

    username, password = load_credentials(args.credentials_file)
    try:
        cookie = load_cookie(args.cookie_file) if Path(args.cookie_file).exists() else ""
    except SystemExit:
        cookie = ""
    if not cookie:
        log("Cookie 文件缺失/为空，尝试自动登录……", args.log_file)
        if args.once:
            try:
                cookie = perform_login(username, password)
            except Exception as exc:
                log(f"自动登录失败：{exc}", args.log_file)
                return 2
        else:
            attempts = 0
            while not cookie:
                if deadline and datetime.now() >= deadline:
                    log("到达截止时间，停止", args.log_file)
                    return 0
                attempts += 1
                try:
                    cookie = perform_login(username, password)
                except CredentialError as exc:
                    log(f"自动登录失败（账号或密码被拒绝）：{exc}", args.log_file)
                    return 2
                except Exception as exc:
                    if attempts == 1 or attempts % LOG_EVERY == 1:
                        log(f"自动登录失败（系统可能未开启，继续重试，第{attempts}次）：{exc}", args.log_file)
                    time.sleep(args.interval)
        save_cookie(args.cookie_file, cookie)
        log("自动登录成功，已写入 Cookie 文件", args.log_file)

    params = build_query_params(tab, args)

    if args.once:
        session = make_session(cookie, tab)
        try:
            enter_selection(session, tab)
            rows = query(session, tab, params)
        except AuthError as exc:
            log(f"检测到登录失效（{exc}），尝试自动重新登录……", args.log_file)
            try:
                cookie = perform_login(username, password)
            except Exception as login_exc:
                log(f"自动重新登录失败：{login_exc}", args.log_file)
                return 2
            save_cookie(args.cookie_file, cookie)
            log("自动重新登录成功，已写入 Cookie 文件", args.log_file)
            session.headers["Cookie"] = cookie
            try:
                enter_selection(session, tab)
                rows = query(session, tab, params)
            except Exception as exc2:
                log(f"查询失败：{exc2}", args.log_file)
                return 2
        except Exception as exc:
            log(f"查询失败：{exc}", args.log_file)
            return 2
        cands = eligible(rows, args.codes, args.campus, args.filter_conflict)
        for row in cands:
            log("发现可选：" + describe(row), args.log_file)
        if not cands:
            log(f"查询正常：返回 {len(rows)} 个班，符合条件 0 个", args.log_file)
        return 0

    scope = f"课程={','.join(args.codes)}" if args.codes else "课程=全部"
    extra = f"，通选类别={args.szjylb}" if args.tab == "ggxxk" else ""
    log(f"开始监控（自动登录版）：[{tab['label']}] {scope}{extra}，校区={args.campus or '不限'}，"
        f"过滤 已满={args.filter_full} 冲突={args.filter_conflict} 限选={args.filter_restricted}；"
        f"{args.threads} 线程 × 每线程每 {args.interval:g}s 查询一次，线程错峰 {args.stagger:g}s；"
        f"日志每线程每 {LOG_EVERY} 次查询记一次心跳"
        + (f"；开始 {start:%H:%M}" if start else "")
        + (f"；截止 {deadline:%H:%M}" if deadline else "")
        + ("；dry-run（不选课）" if args.dry_run else "；自动选课"), args.log_file)

    stop = threading.Event()
    select_lock = threading.Lock()
    login_lock = threading.Lock()
    seen_lock = threading.Lock()
    seen = set()
    cookie_state = {"value": cookie, "gen": 0, "next_login": 0.0}
    state = {"code": 0, "next_select": 0.0}

    def relogin(tag, seen_gen):
        """登录锁内只重登一次：其他线程已刷新过则复用新 Cookie；返回 ok/fatal/retry。"""
        with login_lock:
            if cookie_state["gen"] != seen_gen:
                return "ok"
            now_mono = time.monotonic()
            if now_mono < cookie_state["next_login"]:
                return "retry"
            cookie_state["next_login"] = now_mono + LOGIN_COOLDOWN
            try:
                new_cookie = perform_login(username, password)
            except CredentialError as exc:
                log(f"[{tag}] 自动重新登录失败（账号或密码被拒绝，停止）：{exc}", args.log_file)
                return "fatal"
            except Exception as exc:
                log(f"[{tag}] 自动重新登录失败（系统可能未开启，继续重试）：{exc}", args.log_file)
                return "retry"
            cookie_state["value"] = new_cookie
            cookie_state["gen"] += 1
            try:
                save_cookie(args.cookie_file, new_cookie)
                saved = "，已写入 Cookie 文件"
            except OSError as exc:
                saved = f"，但写入 Cookie 文件失败：{exc}"
            log(f"[{tag}] 自动重新登录成功（第{cookie_state['gen']}次）{saved}", args.log_file)
            return "ok"

    def worker(idx):
        tag = f"T{idx + 1}"
        session = make_session(cookie, tab)
        if idx and stop.wait(idx * args.stagger):
            return
        start_mono = time.monotonic()
        next_at = start_mono
        polls = 0
        last_total = None
        last_cands = None
        err_streak = 0
        last_err_msg = None
        entered_gen = None

        def note_error(msg):
            nonlocal err_streak, last_err_msg
            if msg != last_err_msg:
                err_streak = 0
                last_err_msg = msg
            err_streak += 1
            if err_streak == 1 or err_streak % LOG_EVERY == 0:
                log(f"[{tag}] {msg}", args.log_file)

        while not stop.is_set():
            if deadline and datetime.now() >= deadline:
                stop.set()
                return
            polls += 1
            gen = cookie_state["gen"]
            session.headers["Cookie"] = cookie_state["value"]
            try:
                if entered_gen != gen:
                    enter_selection(session, tab)
                    entered_gen = gen
                rows = query(session, tab, params)
                cands = eligible(rows, args.codes, args.campus, args.filter_conflict)
            except AuthError as exc:
                entered_gen = None
                result = relogin(tag, gen)
                if result == "fatal":
                    state["code"] = 2
                    stop.set()
                    return
                if result == "ok":
                    err_streak = 0
                    last_err_msg = None
                else:
                    note_error(f"登录失效且暂未能重新登录（{exc}），继续重试")
                    stop.wait(args.interval)
                next_at = time.monotonic()
                continue
            except Exception as exc:
                entered_gen = None
                note_error(f"查询异常（系统可能未开启，继续重试）：{exc}")
                stop.wait(args.interval)
                next_at = time.monotonic()
                continue
            err_streak = 0
            last_err_msg = None

            if cands:
                for row in cands:
                    key = row.get("jx0404id")
                    with seen_lock:
                        first_time = key not in seen
                        seen.add(key)
                    if first_time:
                        log(f"[{tag}] 发现可选：" + describe(row), args.log_file)
                if not args.dry_run and not stop.is_set() and select_lock.acquire(blocking=False):
                    try:
                        if time.monotonic() >= state["next_select"]:
                            state["next_select"] = time.monotonic() + SELECT_COOLDOWN
                            row = cands[0]
                            gen = cookie_state["gen"]
                            session.headers["Cookie"] = cookie_state["value"]
                            res = None
                            try:
                                if entered_gen != cookie_state["gen"]:
                                    enter_selection(session, tab)
                                    entered_gen = cookie_state["gen"]
                                res = enroll(session, tab, row)
                            except AuthError as exc:
                                result = relogin(tag, gen)
                                if result == "fatal":
                                    state["code"] = 2
                                    stop.set()
                                    return
                                if result == "ok":
                                    session.headers["Cookie"] = cookie_state["value"]
                                    entered_gen = None
                                    try:
                                        enter_selection(session, tab)
                                        entered_gen = cookie_state["gen"]
                                        res = enroll(session, tab, row)
                                    except Exception as exc2:
                                        log(f"[{tag}] 选课请求异常：{exc2}", args.log_file)
                                else:
                                    log(f"[{tag}] 选课请求登录失效且暂未能重新登录（{exc}），稍后重试", args.log_file)
                            except Exception as exc:
                                log(f"[{tag}] 选课请求异常：{exc}", args.log_file)
                            if res is not None:
                                if res.get("success") in (True, 1, "true", "1"):
                                    log(f"[{tag}] 选课成功：" + describe(row) + f"；服务器返回：{res.get('message')}", args.log_file)
                                    stop.set()
                                    return
                                log(f"[{tag}] 选课失败：" + describe(row) + f"；服务器返回：{res.get('message')}", args.log_file)
                    finally:
                        select_lock.release()

            if polls % LOG_EVERY == 1 or len(rows) != last_total or len(cands) != last_cands:
                elapsed = time.monotonic() - start_mono
                log(f"[{tag}] 第{polls}次查询正常（本线程已运行 {elapsed:.1f}s）：返回 {len(rows)} 个班，符合条件 {len(cands)} 个", args.log_file)
                last_total = len(rows)
                last_cands = len(cands)

            next_at += args.interval
            delay = next_at - time.monotonic()
            if delay < 0:
                next_at = time.monotonic()
                delay = 0
            stop.wait(delay)

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(args.threads)]
    for t in threads:
        t.start()
    stop.wait()
    stop.set()
    for t in threads:
        t.join(timeout=2)
    if deadline and datetime.now() >= deadline:
        log("到达截止时间，停止", args.log_file)
    return state["code"]


if __name__ == "__main__":
    raise SystemExit(main())
