#!/usr/bin/env python3
"""ゆづ荘 (yuzuki-hirakawa-official.com) 更新监控。

网页是 Nuxt 客户端渲染 + 反爬（匿名 SSR 返回空列表），所以直接打站点自己的
公开 GraphQL（api.thefam.jp/graphql，匿名可读，只需带 X-Referer）。
发现新条目时用 Server酱 推送一条「版块 + 标题 + 链接」的通知，状态写在
yuzuki_state.json 里提交回仓库（只在有变化时提交）。
"""
import json
import os
import sys
import urllib.parse
import urllib.request

API = "https://api.thefam.jp/graphql"
SITE = "https://yuzuki-hirakawa-official.com"
STATE_FILE = os.environ.get("STATE_FILE", "yuzuki_state.json")
KEEP = 50

HEADERS = {
    "Content-Type": "application/json",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Origin": SITE,
    "Referer": SITE + "/",
    "X-Referer": SITE,  # 缺这个会 422 INVALID_QUERY
}

# (显示名, state key, 列表查询, 条目标题字段, 条目路径)
SECTIONS = [
    ("お知らせ", "news",
     'query{newsListV2(paginationOptions:{type:CURSOR,cursorOptions:{first:20}},'
     'sortKey:PUBLICATION_START_AT){edges{node{id subject releaseDay}}}}',
     "subject", "/news/{}"),
    ("日記", "blog",
     'query{blogPostsV2(blogSlug:"posts",paginationOptions:{type:CURSOR,cursorOptions:{first:20}},'
     'sortKey:PUBLICATION_START_AT){edges{node{id subject startAt}}}}',
     "subject", "/blog/posts/{}"),
    ("動画", "movie",
     'query{moviesV2(paginationOptions:{type:CURSOR,cursorOptions:{first:20}},'
     'sortKey:PUBLICATION_START_AT){edges{node{id name releaseDay}}}}',
     "name", "/movie/{}"),
    ("ギャラリー", "gallery",
     'query{galleriesV2(paginationOptions:{type:CURSOR,cursorOptions:{first:20}},'
     'sortKey:PUBLICATION_START_AT){edges{node{id name releaseDay}}}}',
     "name", "/gallery/pictures/{}"),
]


def gql(query):
    req = urllib.request.Request(API, data=json.dumps({"query": query}).encode(), headers=HEADERS)
    with urllib.request.urlopen(req, timeout=30) as r:
        body = json.loads(r.read())
    if body.get("errors"):
        raise RuntimeError("graphql error: " + json.dumps(body["errors"], ensure_ascii=False)[:300])
    return body["data"]


def notify(section, items):
    """items: [(title, date, url)] —— 一个版块一条推送，省 Server酱 额度。"""
    key = os.environ["SCT_KEY"]
    desp = "\n\n".join(f"[{date}] {title}\n{url}" for title, date, url in items)
    form = urllib.parse.urlencode(
        {"title": f"ゆづ荘 - {section} 有更新：", "desp": desp, "channel": "66"}
    ).encode()
    req = urllib.request.Request(f"https://sctapi.ftqq.com/{key}.send", data=form)
    with urllib.request.urlopen(req, timeout=30) as r:
        resp = json.loads(r.read())
    if resp.get("code", 1) != 0:
        raise RuntimeError("serverchan error: " + json.dumps(resp, ensure_ascii=False)[:300])


def main():
    state = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)

    for name, key, query, title_field, path in SECTIONS:
        try:
            data = gql(query)
            field = next(iter(data))
            nodes = [e["node"] for e in data[field]["edges"]]
        except Exception as e:  # 版块查询失败就跳过，别把旧 state 覆盖掉
            print(f"[{key}] query failed: {e}", file=sys.stderr)
            continue

        items = [
            (n[title_field] or "(no title)", n.get("releaseDay") or n.get("startAt", "")[:10],
             SITE + path.format(n["id"]))
            for n in nodes
        ]
        ids = [n["id"] for n in nodes]

        def save():
            with open(STATE_FILE, "w", encoding="utf-8") as f:  # 逐版块落盘，推送成功才记账
                json.dump(state, f, ensure_ascii=False, indent=1, sort_keys=True)

        known = state.get(key)
        if known is None:  # 首次运行只建基线，不推送历史条目
            state[key] = ids[:KEEP]
            save()
            print(f"[{key}] baseline: {len(ids)} items")
            continue
        if not ids:  # 空列表视为抓取异常（站点抖动），保留旧 state 避免恢复后重复刷屏
            print(f"[{key}] empty list, keep state")
            continue

        new_items = [it for n, it in zip(nodes, items) if n["id"] not in known]
        if not new_items:
            print(f"[{key}] no change")
            continue

        notify(name, new_items)
        print(f"[{key}] notified: {[i[0] for i in new_items]}")
        state[key] = (ids + [x for x in known if x not in ids])[:KEEP]
        save()


if __name__ == "__main__":
    main()
