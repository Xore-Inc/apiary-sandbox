#!/usr/bin/env python3
"""The dynamic web-page analysis of a URL run (#4338 addendum 2, #4221).

Built on the sandbox host after the run, from what the run already captured:

  * the interception gateway's flows (webpage_mitm.py's mitm-extract.json and
    bodies.bin): every request and response in full, the upstream certificate
    chain and its verification;
  * the browser's DOM snapshots (the URL launcher reads the rendered page over
    the browser's local DevTools port inside the guest, Logs\\browser\\dom);
  * the run's recorded feed (DNS answers, connections);
  * the screen frames the host took, and the browser's own network log.

Nothing here fetches anything: no page, no domain lookup (RDAP happens in the
backend, on demand, with the domain name only). Output is one JSON file per run
(<job>.webpages.jsonl), bounded in pages, rows, diff lines and bytes.

    webpage.py --out FILE --job JOB --target URL [--extract DIR] [--browser-dir DIR]
               [--browser-json FILE] [--feed FILE] [--frames FILE] [--webtech DIR] [--geo FILE]
"""

from __future__ import annotations

import argparse
import calendar
import difflib
import hashlib
import html as htmllib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
if len(Path(__file__).resolve().parents) > 2:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "live"))

MAX_PAGES = 12
MAX_SNAPSHOT = 4 * 1024 * 1024
MAX_SNAPSHOTS = 24
SNAPSHOT_TRIGGERS = ("timer", "navigation", "close")
# A guest frame counts as the snapshot's screenshot when it is this close in time.
FRAME_PAIR_SECONDS = 15
# The timeline carries each snapshot's HTML; bounded per snapshot and per page.
MAX_TIMELINE_HTML = 1024 * 1024
MAX_TIMELINE_TOTAL = 12 * 1024 * 1024
MAX_DIFF_LINES = 4000
MAX_DIFF_BYTES = 512 * 1024
MAX_ROWS = 1500
MAX_PAGE_FRAMES = 60
# How far the guest's clock (snapshots) may run behind the host's (flows, frames).
CLOCK_SLACK = 2.0
# Why a snapshot or a screen frame belongs to no page (#55, #56).
UNASSIGNED = {
    "no-address": "the snapshot names no web address",
    "no-time": "its time, or the time of a page, is not known",
    "several-visits": "the address was opened more than once and nothing says which visit it shows",
    "before-visit": "it is older than every recorded visit of its address",
    "before-first-page": "no page was open yet",
    "page-change": "one page was being replaced by the next",
    "several-tabs": "more than one tab may have been open",
    "browser-closed": "the browser was being closed",
    "page-limit": "it belongs to a visit beyond the page limit",
}
MAX_NAVIGATION = 300
# A browser follows a redirect at once; a later request for its target is another one.
REDIRECT_SECONDS = 5.0
# Why an entry of the navigation graph names no parent (APIARY#4713).
UNLINKED = {
    "browser-started": "the browser itself started it, not a page",
    "no-referrer": "the request names no page it came from",
    "no-request": "no request was recorded for it (cache, script or an unread connection)",
    "parent-not-recorded": "the page it names was not recorded",
    "several-parents": "more than one recorded visit fits",
    "limit": "its parent is beyond the limit of recorded entries",
}
MAX_OUT = 24 * 1024 * 1024
HTML_TYPES = ("text/html", "application/xhtml")
# Second-level public suffixes common enough to matter for the registrable
# domain shown in the summary row (the backend's RDAP lookup uses its own list).
TWO_LEVEL = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "com.tr",
    "co.za",
    "co.in",
    "com.mx",
    "com.ar",
    "com.sg",
    "com.hk",
    "co.kr",
    "com.tw",
}
BRANDS = {
    "Microsoft": (
        r"microsoft|office\s?365|outlook|onedrive|sharepoint|azure",
        (
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "office.com",
            "office365.com",
            "outlook.com",
            "sharepoint.com",
            "onedrive.com",
            "azure.com",
            "bing.com",
            "msn.com",
        ),
    ),
    "Google": (
        r"\bgoogle\b|gmail",
        ("google.com", "gmail.com", "googleusercontent.com", "youtube.com"),
    ),
    "Apple": (r"\bapple\s?id\b|icloud", ("apple.com", "icloud.com")),
    "PayPal": (r"paypal", ("paypal.com",)),
    "DHL": (r"\bdhl\b", ("dhl.com", "dhl.de")),
    "DocuSign": (r"docusign", ("docusign.com", "docusign.net")),
    "Adobe": (r"adobe\s?(sign|document|acrobat)", ("adobe.com",)),
}


def registrable(host: str) -> str:
    host = host.lower().rstrip(".")
    if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def header(headers, name: str) -> str:
    name = name.lower()
    for k, v in headers or []:
        if str(k).lower() == name:
            return str(v)
    return ""


def head(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit)


def load_json(path: Path | None, limit: int = 200_000_000):
    if not path or not path.is_file() or path.is_symlink():
        return None
    try:
        return json.loads(head(path, limit).decode("utf-8", "replace"))
    except ValueError:
        return None


class Bodies:
    def __init__(self, path: Path | None):
        self.path = path if path and path.is_file() and not path.is_symlink() else None

    def read(self, ref: dict | None, limit: int = MAX_SNAPSHOT) -> bytes:
        if not self.path or not isinstance(ref, dict) or ref.get("offset") is None:
            return b""
        with self.path.open("rb") as handle:
            handle.seek(int(ref["offset"]))
            return handle.read(min(int(ref.get("len") or 0), limit))


def text_of(raw: bytes, content_type: str) -> str:
    charset = re.search(r"charset=([\w-]+)", content_type or "", re.I)
    try:
        return raw.decode(charset.group(1) if charset else "utf-8", "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def dom_snapshots(browser_dir: Path | None) -> list[dict]:
    """The launcher's DOM snapshots: each file a DevTools Runtime.evaluate
    answer whose value is a JSON string the page script built."""
    out: list[dict] = []
    folder = browser_dir / "dom" if browser_dir else None
    if not folder or not folder.is_dir() or folder.is_symlink():
        return out
    for path in sorted(folder.glob("*.json"))[: MAX_SNAPSHOTS * 3]:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            answer = json.loads(head(path, MAX_SNAPSHOT * 2).decode("utf-8", "replace"))
            value = answer["result"]["result"]["value"]
            snap = json.loads(value) if isinstance(value, str) else value
        except (ValueError, KeyError, TypeError):
            continue
        if not isinstance(snap, dict):
            continue
        meta = answer.get("apiary") if isinstance(answer.get("apiary"), dict) else {}
        trigger = str(meta.get("trigger") or "timer")
        shot = path.with_suffix(".jpg")
        out.append(
            {
                "file": path.name,
                "t": float(meta.get("t") or 0) or None,
                "seq": int(meta.get("seq") or len(out)),
                "trigger": trigger if trigger in SNAPSHOT_TRIGGERS else "timer",
                # dash#612 item 26: the page screenshot the launcher took with it.
                "shot": shot.name if shot.is_file() and not shot.is_symlink() else "",
                "target": str(meta.get("target", ""))[:64],
                "url": str(snap.get("url", ""))[:8192],
                "title": str(snap.get("title", ""))[:1024],
                "html": str(snap.get("html", ""))[:MAX_SNAPSHOT],
                "counts": {
                    k: int(v)
                    for k, v in (snap.get("counts") or {}).items()
                    if isinstance(v, (int, float))
                },
                "forms": [f for f in (snap.get("forms") or []) if isinstance(f, dict)][:20],
                "scripts": [str(s)[:2048] for s in (snap.get("scripts") or [])][:300],
                "links": [str(s)[:2048] for s in (snap.get("links") or [])][:500],
                "cookies": str(snap.get("cookies", ""))[:8192],
            }
        )
    out.sort(key=lambda s: (s["t"] or 0, s["seq"]))
    return out[:MAX_SNAPSHOTS]


def iso_at(t: float | None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else ""


def snapshot_timeline(snaps: list[dict], job: str, frames: list[dict]) -> list[dict]:
    """dash#612 item 26: each DOM snapshot of a page with its time, trigger and
    screenshot, ready to show. The screenshot is the one the launcher took at
    the same instant (`<job>.dom-<NNN>-<target>.jpg`). Without one it is the
    guest frame (`<job>.shot-NN.png`) nearest in time within
    FRAME_PAIR_SECONDS that lies between the navigations around the snapshot
    (never a frame of the page before or after), else null."""
    stamps = []
    for frame in frames:
        try:
            at = calendar.timegm(time.strptime(str(frame.get("at", "")), "%Y-%m-%dT%H:%M:%SZ"))
            stamps.append((at, int(frame["index"])))
        except (ValueError, KeyError, TypeError):
            continue
    navs = sorted(s["t"] for s in snaps if s["trigger"] == "navigation" and s["t"])
    out = []
    budget = MAX_TIMELINE_TOTAL
    for s in snaps:
        html = s["html"][: min(MAX_TIMELINE_HTML, budget)]
        budget -= len(html)
        shot = f"{job}.dom-{s['shot']}" if s.get("shot") else None
        if not shot and s["t"] and stamps:
            low = max([s["t"] - FRAME_PAIR_SECONDS] + [n for n in navs if n <= s["t"]])
            high = min([s["t"] + FRAME_PAIR_SECONDS] + [n for n in navs if n > s["t"]])
            near = [(abs(at - s["t"]), index) for at, index in stamps if low <= at < high]
            if near:
                shot = f"{job}.shot-{min(near)[1]:02d}.png"
        out.append(
            {
                "seq": s["seq"],
                "t": s["t"],
                "at": iso_at(s["t"]),
                "trigger": s["trigger"],
                "target": s["target"],
                "url": s["url"],
                "title": s["title"],
                "html": html,
                "html_size": len(s["html"]),
                "html_truncated": len(html) < len(s["html"]),
                "screenshot_file": shot,
            }
        )
    return out


def is_redirect(flow: dict) -> bool:
    """A 3xx that names a target. A 304 answers with the cached page: a visit."""
    return 300 <= int(flow.get("status") or 0) < 400 and bool(
        header(flow.get("response_headers"), "location")
    )


def document_of(url: str) -> str:
    """The address without its fragment, which no request carries."""
    return url.partition("#")[0]


def new_visit(url: str, start: float, nav: dict | None = None, tab: str | None = None) -> dict:
    return {
        "url": url,
        "start": start,
        # When it can have replaced the page before, and when it was there at the latest.
        "since": start,
        "loaded": max(start, float(nav.get("ts_end") or 0)) if nav else start,
        "nav": nav,
        "tab": tab,
        "snaps": [],
    }


def assign_snapshots(navs: list[dict], snaps: list[dict]) -> tuple[list[dict], list[tuple]]:
    """#55: one visit per navigation, and each snapshot in at most one of them.
    The browser tab decides first: a tab that still shows the address is still
    on its visit, and a visit seen in one tab is not another tab's. Then the
    exact address and the time, if they leave one visit. A page no navigation
    was recorded for (from the cache, a script's own address change, HTTP/3)
    is a visit of its own. Returns the visits and (snapshot, reason) for the rest."""
    answered = {f["url"] for f in navs if f.get("status")}
    visits = [
        new_visit(f["url"], float(f.get("ts_start") or 0), f)
        for f in navs
        if not is_redirect(f) and (f.get("status") or f["url"] not in answered)
    ]
    recorded = sorted(visits, key=lambda v: v["start"])
    one_tab = len({s["target"] for s in snaps}) <= 1
    rest: list[tuple] = []
    shown: dict[str, tuple] = {}  # tab: its last snapshot and that one's visit

    def put(visit: dict, snap: dict) -> dict:
        if not visit["snaps"] and visit["nav"]:
            visit["url"] = snap["url"]  # the same document, with its fragment
        visit["tab"] = snap["target"]
        visit["snaps"].append(snap)
        return visit

    for s in sorted(snaps, key=lambda s: (s["t"] is None, s["t"] or 0, s["seq"])):
        if not s["url"].startswith(("http://", "https://")):
            rest.append((s, "no-address"))
            continue
        same = [v for v in recorded if document_of(v["url"]) == document_of(s["url"])]
        if s["t"] is None:
            known = [v for v in visits if document_of(v["url"]) == document_of(s["url"])]
            if len(known) > 1:
                rest.append((s, "several-visits"))
                continue
            if not known:
                known = [new_visit(s["url"], 0.0)]
                visits += known
            put(known[0], s)
            continue
        before, current = shown.get(s["target"], (None, None))
        started = [v for v in same if v["start"] <= s["t"]] or [
            v for v in same if v["start"] <= s["t"] + CLOCK_SLACK
        ]
        # Visits no tab has shown yet, and that this tab can have reached since
        # its last snapshot.
        options = [
            v
            for v in started
            if v["tab"] is None and (before is None or v["loaded"] >= before["t"])
        ]
        if before and before["url"] == s["url"]:
            if current is None and not options:
                rest.append((s, "several-visits"))
                continue
            if current:
                options = [current, *options]
        visit = None
        if one_tab and options:
            visit = options[-1]  # the later navigation replaced the earlier in the only tab
        elif len(options) == 1:
            visit = options[0]
        elif options:
            rest.append((s, "several-visits"))
        elif same and not started:
            rest.append((s, "before-visit"))
        else:
            visit = new_visit(s["url"], s["t"], tab=s["target"])
            if before:
                visit["since"] = before["t"]
            visits.append(visit)
        if visit:
            put(visit, s)
            visit["loaded"] = max(visit["start"], min(visit["loaded"], s["t"]))
        shown[s["target"]] = (s, visit)
    return visits, rest


def keep_visits(visits: list[dict]) -> list[dict]:
    """At most MAX_PAGES, in time order. The first visit of every address goes
    before any return to one, so a page that reloads itself hides no other."""
    seen: set[str] = set()
    first, again = [], []
    for v in sorted(visits, key=lambda v: v["start"]):
        (again if v["url"] in seen else first).append(v)
        seen.add(v["url"])
    return sorted((first + again)[:MAX_PAGES], key=lambda v: v["start"])


def assign_frames(
    frames: list[dict], visits: list[dict], snaps: list[dict]
) -> tuple[dict[int, list[dict]], list[tuple]]:
    """#56: each screen frame with the one visit that was on the screen, by
    id() of the visit; (frame, reason) for the rest. A frame is the whole
    screen, so it has an owner only when one tab can have been open."""
    owned: dict[int, list[dict]] = {}
    rest: list[tuple] = []
    timed = [s for s in snaps if s["t"]]
    closed = max((s["t"] for s in timed if s["trigger"] == "close"), default=float("inf"))
    tabs: dict[str, tuple[float, float]] = {}
    for tab in {s["target"] for s in timed}:
        own = [s for s in timed if s["target"] == tab]
        # One round reads the tabs one after another under one number, so only
        # another round shows a tab missing. Between two rounds it may have been
        # open already, or still.
        opened = [v["since"] for v in visits if v["tab"] == tab]
        opened.append(max((s["t"] for s in timed if s["seq"] < own[0]["seq"]), default=own[0]["t"]))
        gone = min((s["t"] for s in timed if s["seq"] > own[-1]["seq"]), default=float("inf"))
        tabs[tab] = (min(opened), gone)
    order = sorted(visits, key=lambda v: v["since"])

    def owner(frame: dict) -> dict | str:
        try:
            at = calendar.timegm(time.strptime(str(frame.get("at", "")), "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            return "no-time"
        if not all(v["start"] for v in visits):
            return "no-time"
        end = at + 1  # the frame's time is cut to the second
        if end > closed:
            return "browser-closed"
        there = [v for v in order if v["since"] < end]
        if not there:
            return "before-first-page"
        if len(tabs) > 1:
            open_tabs = [t for t, (low, high) in tabs.items() if low < end and at < high]
            if len(open_tabs) != 1:
                return "several-tabs"
            there = [v for v in there if v["tab"] in (None, open_tabs[0])]
            if not there or there[-1]["tab"] is None:
                return "several-tabs"
        return "page-change" if there[-1]["loaded"] > at else there[-1]

    for frame in frames:
        who = owner(frame)
        if isinstance(who, str):
            rest.append((frame, who))
        else:
            owned.setdefault(id(who), []).append(frame)
    return owned, rest


def split_or_none(url: str):
    """urlsplit, or an empty address for one no parser reads (a header is the site's text)."""
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("")


def redirect_target(base: str, location: str) -> str:
    try:
        return document_of(urljoin(base, location))
    except ValueError:
        return ""


def origin_of(url: str) -> tuple[str, str]:
    parts = split_or_none(url)
    return parts.scheme, parts.netloc.lower()


def navigation_graph(
    navs: list[dict], embedded: list[dict], visits: list[dict], kept: list[dict]
) -> dict:
    """APIARY#4713: every document request and visit once, each with the one it came
    from. Only two things prove a link: a redirect whose target was requested right
    after it, and the page a request names in its Referer. Order in time alone never
    does. Without proof, or with more than one fitting visit, the reason stands
    instead. A parent is always earlier, so going round in circles is a longer path
    here, not a loop."""
    pages = {id(v): str(n) for n, v in enumerate(kept, 1)}
    by_flow = {id(v["nav"]): v for v in visits if v["nav"]}
    items = []
    for f, frame in [(f, False) for f in navs] + [(f, True) for f in embedded]:
        visit = by_flow.get(id(f))
        kind = "redirect" if is_redirect(f) else "frame" if frame else "page"
        items.append({"flow": f, "url": f["url"], "t": float(f.get("ts_start") or 0),
                      "kind": kind, "frame": frame, "visit": visit})  # fmt: skip
    items += [
        {"flow": None, "url": v["url"], "t": v["start"], "kind": "page", "frame": False, "visit": v}
        for v in visits
        if not v["nav"]
    ]
    items.sort(key=lambda x: x["t"])
    followed: set[int] = set()

    def parent(at: int) -> tuple[dict | None, str, str, str]:
        """(parent, relation, confidence, reason)"""
        item = items[at]
        if not item["flow"]:
            return None, "", "", "no-request"
        before = items[:at]
        sources = [
            r
            for r in before
            if r["kind"] == "redirect"
            and id(r) not in followed
            and r["frame"] == item["frame"]
            and redirect_target(r["url"], header(r["flow"].get("response_headers"), "location"))
            == item["url"]
            and item["t"] <= max(r["t"], float(r["flow"].get("ts_end") or 0)) + REDIRECT_SECONDS
        ]
        if len(sources) == 1:
            followed.add(id(sources[0]))
            return sources[0], "redirect", "confirmed", ""
        if sources:
            return None, "", "", "several-parents"
        headers = item["flow"].get("request_headers")
        referer = document_of(header(headers, "referer"))
        if not referer:
            own = header(headers, "sec-fetch-site").lower() == "none"
            return None, "", "", "browser-started" if own else "no-referrer"
        # To another site browsers send only the origin, which may stand for any page of it.
        trimmed = split_or_none(referer).path in ("", "/") and origin_of(referer) != origin_of(
            item["url"]
        )
        fits = [
            b
            for b in before
            if b["kind"] != "redirect"
            and (
                origin_of(b["url"]) == origin_of(referer)
                if trimmed
                else document_of(b["url"]) == referer
            )
        ]
        if len(fits) != 1:
            return None, "", "", "several-parents" if fits else "parent-not-recorded"
        tabs = [x["visit"]["tab"] if x["visit"] else None for x in (fits[0], item)]
        relation = (
            "frame" if item["frame"] else "new-tab" if all(tabs) and tabs[0] != tabs[1] else "link"
        )
        return fits[0], relation, "likely" if trimmed else "confirmed", ""

    links = [parent(at) for at in range(len(items))]
    # The listed pages first; the rest in time order, as far as there is room.
    ranked = sorted(range(len(items)), key=lambda n: (id(items[n]["visit"]) not in pages, n))
    room = set(ranked[:MAX_NAVIGATION])
    ids = {id(items[n]): f"n{n + 1}" for n in sorted(room)}
    entries = []
    for n in sorted(room):
        item, (source, relation, confidence, reason) = items[n], links[n]
        if source is not None and id(source) not in ids:
            source, relation, confidence, reason = None, "", "", "limit"
        proof = source if relation == "redirect" else item if source else None
        entries.append(
            {
                "id": ids[id(item)],
                "kind": item["kind"],
                "url": item["url"][:4096],
                "at": item["t"] or None,
                "page": pages.get(id(item["visit"]), ""),
                "tab": (item["visit"]["tab"] or "") if item["visit"] else "",
                "status": int(item["flow"].get("status") or 0) if item["flow"] else 0,
                "request": item["flow"].get("i") if item["flow"] else None,
                "from": ids[id(source)] if source else None,
                "relation": relation,
                "confidence": confidence,
                "proof": proof["flow"].get("i") if proof else None,
                "reason": reason,
                "reason_text": UNLINKED.get(reason, ""),
            }
        )
    return {"entries": entries, "omitted": len(items) - len(entries)}


def html_lines(html: str) -> list[str]:
    html = re.sub(r">\s*<", ">\n<", html.replace("\r", ""))
    return [line.strip()[:2000] for line in html.split("\n") if line.strip()][:60000]


def dom_diff(before: str, after: str) -> dict:
    a, b = html_lines(before), html_lines(after)
    lines, size = [], 0
    added = removed = 0
    cut = False
    for line in difflib.unified_diff(a, b, "served", "rendered", n=1, lineterm=""):
        if line.startswith("+") and not line.startswith("+++"):
            added += line[1:2] == "<"
        elif line.startswith("-") and not line.startswith("---"):
            removed += line[1:2] == "<"
        if len(lines) < MAX_DIFF_LINES and size + len(line) < MAX_DIFF_BYTES:
            lines.append(line)
            size += len(line) + 1
        else:
            cut = True
    return {
        "added_elements": added,
        "removed_elements": removed,
        "changes": added + removed,
        "diff": "\n".join(lines),
        "cut": cut,
    }


def detections(page: dict, html: str, scripts_text: str, tls: dict | None) -> list[dict]:
    """Rules over what was observed on the page; each says why it fired."""
    out: list[dict] = []
    host = page["url_parts"]["fqdn"]
    reg = page["url_parts"]["domain"]

    def add(group, name, severity, detail):
        out.append({"group": group, "name": name, "severity": severity, "detail": detail[:500]})

    low = html.lower()
    forms = page.get("forms") or []
    password = (
        'type="password"' in low
        or "type='password'" in low
        or "type=password" in low
        or any(f.get("password") for f in forms)
    )
    if password:
        add(
            "Credentials",
            "Password field on the page",
            "low",
            "the rendered page has an input of type password",
        )
        actions = [str(f.get("action", "")) for f in forms if f.get("action")]
        foreign = [
            a
            for a in actions
            if urlsplit(a).hostname and registrable(urlsplit(a).hostname or "") != reg
        ]
        if foreign:
            add(
                "Credentials",
                "Credentials form posts to another domain",
                "high",
                f"form action {foreign[0]}",
            )
        if page["url_parts"]["scheme"] == "http":
            add(
                "Credentials",
                "Credentials form served without TLS",
                "high",
                "the page with the password field came over plain HTTP",
            )
        title = f"{page.get('title', '')} {html[:20000]}".lower()
        for brand, (pattern, domains) in BRANDS.items():
            if re.search(pattern, title, re.I) and not any(
                reg == d or reg.endswith("." + d) for d in domains
            ):
                add(
                    "Phishing",
                    f"Possible fake {brand} sign-in page",
                    "high",
                    f"the page names {brand} and asks for a password, but is served from {reg}",
                )
                break
    if (
        re.search(r"toDataURL\s*\(", scripts_text)
        and re.search(r"getContext\s*\(\s*['\"]2d", scripts_text)
        and re.search(r"fillText|measureText", scripts_text)
    ):
        add(
            "Fingerprinting",
            "Canvas fingerprinting present",
            "low",
            "a script draws text on a canvas and reads it back (toDataURL)",
        )
    if re.search(r"WEBGL_debug_renderer_info|UNMASKED_RENDERER_WEBGL", scripts_text):
        add(
            "Fingerprinting",
            "WebGL renderer fingerprinting",
            "low",
            "a script reads the unmasked WebGL renderer",
        )
    if (
        re.search(r"AudioContext|OfflineAudioContext", scripts_text)
        and re.search(r"createOscillator", scripts_text)
        and re.search(r"getChannelData|startRendering", scripts_text)
    ):
        add(
            "Fingerprinting",
            "Audio fingerprinting",
            "low",
            "a script renders an oscillator offline and reads the samples",
        )
    if re.search(
        r"navigator\.clipboard\.writeText|execCommand\s*\(\s*['\"]copy", scripts_text
    ) and re.search(
        r"powershell|mshta|cmd(\.exe)?\s*/c|Win\s*\+\s*R|\\bcurl\b.*\|\s*(ba)?sh",
        scripts_text,
        re.I,
    ):
        add(
            "Social engineering",
            "Page copies a command to the clipboard",
            "high",
            "a script writes a shell command to the clipboard (paste-and-run lure)",
        )
    if re.search(r"eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(", scripts_text) or re.search(
        r"String\.fromCharCode\((\s*\d+\s*,){40}", scripts_text
    ):
        add(
            "Obfuscation",
            "Obfuscated script",
            "medium",
            "a script evaluates decoded text or builds code from character codes",
        )
    if re.search(
        r"<iframe[^>]{0,500}(width\s*=\s*['\"]?0|height\s*=\s*['\"]?0|display\s*:\s*none|visibility\s*:\s*hidden)",
        low,
    ):
        add(
            "Hidden content",
            "Hidden iframe",
            "medium",
            "the page has an iframe of zero size or hidden by style",
        )
    for d in page.get("downloads") or []:
        add(
            "Downloads",
            "The page started a download",
            "medium",
            f"{d.get('url', '')} ({d.get('content_type', '')})",
        )
    if len(page.get("redirects") or []) >= 3:
        add("Navigation", "Long redirect chain", "medium", " -> ".join(page["redirects"][:6]))
    if tls and tls.get("valid") is False:
        add(
            "TLS",
            "Invalid TLS certificate",
            "medium",
            tls.get("error", "the upstream certificate did not verify"),
        )
    if re.fullmatch(r"[\d.]+", host or ""):
        add("Navigation", "Page served from a bare IP address", "medium", host)
    return out


def verdict_of(dets: list[dict]) -> str:
    if any(d["severity"] == "high" for d in dets):
        return "malicious"
    if any(d["severity"] == "medium" for d in dets):
        return "suspicious"
    return "no-threats"


# The browsers' own start and new-tab pages, which a URL run's fresh profile
# fetches as top-level documents beside the target.
START_PAGES = re.compile(
    r"^https://(www\.bing\.com/WS/Init|ntp\.msn\.com/|www\.msn\.com/[a-z-]+/feed|www\.google\.com/_/chrome/newtab)",
    re.I,
)


def is_navigation(flow: dict) -> bool:
    h = flow.get("request_headers") or []
    dest = header(h, "sec-fetch-dest").lower()
    return flow.get("method") == "GET" and (
        dest == "document"
        or (
            not dest
            and str(flow.get("content_type", "")).startswith(HTML_TYPES)
            and header(h, "sec-fetch-mode") == "navigate"
        )
    )


def system_request(flow: dict) -> bool:
    """The browser's own background traffic (updates, telemetry): no sec-fetch
    metadata, the marker every request a page makes carries."""
    return not header(flow.get("request_headers") or [], "sec-fetch-site")


def build(args) -> dict:
    target = args.target
    extract = load_json(args.extract / "mitm-extract.json") if args.extract else None
    bodies = Bodies(args.extract / "bodies.bin" if args.extract else None)
    flows = (extract or {}).get("flows") or []
    certs = (extract or {}).get("certs") or {}
    chains = (extract or {}).get("chains") or {}
    browser = load_json(args.browser_json) or {}
    frames = load_json(args.frames) or {}
    snaps = dom_snapshots(args.browser_dir)
    feed_dns: list[dict] = []
    conn_ips: set[str] = set()
    if args.feed and args.feed.is_file() and not args.feed.is_symlink():
        with args.feed.open("rb") as handle:
            for line in handle:
                if len(line) > 1_000_000:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("k") == "dns" and ev.get("response"):
                    for a in ev.get("answers") or []:
                        if isinstance(a, dict) and a.get("type") in ("A", "AAAA", "CNAME"):
                            feed_dns.append(
                                {
                                    "name": str(ev.get("qname", "")).lower()[:253],
                                    "type": a["type"],
                                    "value": str(a.get("value", ""))[:253],
                                    "t": ev.get("t"),
                                }
                            )
                elif ev.get("k") == "conn" and ev.get("server_ip"):
                    conn_ips.add(str(ev["server_ip"]))
    geo = None
    if args.geo:
        try:
            import geo_mmdb

            geo = geo_mmdb.Reader(args.geo)
        except Exception:  # noqa: BLE001 - no country data, the page says so
            geo = None
    fingerprints = None
    if args.webtech:
        try:
            import webtech

            fingerprints = webtech.Fingerprints(args.webtech)
            if not len(fingerprints):
                fingerprints = None
        except Exception:  # noqa: BLE001
            fingerprints = None

    # Pages: the top-level navigations the gateway saw, else what the browser's
    # log and DOM snapshots name; the first is always the target.
    navs = sorted((f for f in flows if is_navigation(f)), key=lambda f: f.get("ts_start") or 0)
    all_navs = list(navs)
    # The browser's own start pages (a new-tab page fetch looks like any other
    # navigation) come before the target: pages start at the target's first one.
    target_host = (urlsplit(target).hostname or "").lower()
    anchor = next(
        (
            f
            for f in navs
            if f["url"] == target or (urlsplit(f["url"]).hostname or "").lower() == target_host
        ),
        None,
    )
    if anchor:
        # The target's redirect chain (each 3xx's Location is the next hop), then
        # only navigations the page itself started (Sec-Fetch-Site other than
        # "none"): the browser's own new-tab fetches start from nothing.
        later = [f for f in navs if (f.get("ts_start") or 0) >= (anchor.get("ts_start") or 0)]
        chain, url = [], anchor["url"]
        for _ in range(12):
            hop = next((f for f in later if f["url"] == url and f not in chain), None)
            if hop is None:
                break
            chain.append(hop)
            location = header(hop.get("response_headers"), "location")
            if not (300 <= int(hop.get("status") or 0) < 400) or not location:
                break
            url = redirect_target(hop["url"], location)
        navs = chain + [
            f
            for f in later
            if f not in chain
            and header(f.get("request_headers"), "sec-fetch-site").lower() not in ("", "none")
        ]
    else:
        # The target's own hops were not seen (e.g. it was reached over HTTP/3, which
        # the gateway does not intercept): every navigation but the browser's start pages.
        navs = [f for f in navs if not START_PAGES.match(f["url"])]
    # #55, #56: tell the visits apart first; title, content, changes and
    # pictures of a page then come from its own visit only.
    all_frames = [fr for fr in (frames.get("frames") or []) if isinstance(fr, dict)]
    visits, loose_snaps = assign_snapshots(navs, snaps)
    if not visits:
        visits = [new_visit(browser.get("final_url") or target, 0.0)]
    page_frames, loose_frames = assign_frames(all_frames, visits, snaps)
    kept = keep_visits(visits)
    for v in visits:
        if not any(v is k for k in kept):
            loose_snaps += [(s, "page-limit") for s in v["snaps"]]
            loose_frames += [(fr, "page-limit") for fr in page_frames.get(id(v), [])]

    since = min((float(f.get("ts_start") or 0) for f in navs), default=0.0)
    embedded = [
        f
        for f in flows
        if header(f.get("request_headers"), "sec-fetch-dest").lower() in ("iframe", "frame")
        and float(f.get("ts_start") or 0) >= since
    ]

    # Top-level documents that are not one of the pages (a new-tab page) belong to none of them.
    foreign = {f["i"] for f in all_navs if f not in navs}

    redirects = []
    for f in sorted(
        (f for f in navs if is_redirect(f)),
        key=lambda f: f.get("ts_start") or 0,
    ):
        redirects.append(f["url"])

    countries: dict[str, str] = {}

    def cc(ip: str) -> str:
        if not geo or not ip:
            return ""
        if ip not in countries:
            countries[ip] = geo.country(ip)
        return countries[ip]

    for ip in sorted(conn_ips)[:4000]:
        cc(ip)

    pages = []
    visited: dict[str, int] = {}
    for v in sorted(visits, key=lambda v: v["start"]):
        v["number"] = visited[v["url"]] = visited.get(v["url"], 0) + 1
    for index, visit in enumerate(kept):
        url, start, nav = visit["url"], visit["start"], visit["nav"]
        end = (kept[index + 1]["start"] if index + 1 < len(kept) else 0) or float("inf")
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        rows = [
            f
            for f in flows
            if (start - 0.25 <= float(f.get("ts_start") or 0) < end if start else True)
            and f.get("i") not in foreign
        ]
        content_rows = [f for f in rows if not system_request(f)] or rows
        page_snaps = visit["snaps"]
        own_frames = page_frames.get(id(visit), [])
        served = (
            text_of(bodies.read(nav.get("response_body")), nav.get("content_type", ""))
            if nav
            else ""
        )
        rendered = page_snaps[-1]["html"] if page_snaps else ""
        html = rendered or served
        title = (page_snaps[-1]["title"] if page_snaps else "") or (
            htmllib.unescape(m.group(1).strip())
            if (m := re.search(r"<title[^>]*>(.{0,1024}?)</title>", served, re.I | re.S))
            else ""
        )
        scripts_text = ""
        for f in content_rows:
            ctype = str(f.get("content_type", "")).lower()
            if "javascript" in ctype or "ecmascript" in ctype:
                scripts_text += (
                    text_of(bodies.read(f.get("response_body"), 512 * 1024), ctype)[: 512 * 1024]
                    + "\n"
                )
                if len(scripts_text) > 8 * 1024 * 1024:
                    break
        scripts_text += "\n".join(
            re.findall(
                r"<script\b[^>]*>(.*?)</script\b[^>]*>", html[: 4 * 1024 * 1024], re.I | re.S
            )
        )[: 4 * 1024 * 1024]
        tls = None
        if nav and nav.get("chain") and nav["chain"] in chains:
            chain = chains[nav["chain"]]
            tls = {
                "server_name": chain.get("server_name", ""),
                "valid": bool(chain.get("valid")),
                "error": chain.get("error", ""),
                "chain": [certs[c] for c in chain.get("chain", []) if c in certs],
                "tls_version": nav.get("tls_version", ""),
                "alpn": nav.get("alpn", ""),
            }
        dns_rows = [d for d in feed_dns if d["name"] == host]
        a_records = list(dict.fromkeys((d["type"], d["value"]) for d in dns_rows))
        if (
            nav
            and nav.get("server_ip")
            and ("A", nav["server_ip"]) not in a_records
            and ("AAAA", nav["server_ip"]) not in a_records
        ):
            a_records.append(("A" if ":" not in nav["server_ip"] else "AAAA", nav["server_ip"]))
        # A download is what the page handed the user as a file: an attachment, or
        # a navigation (not a script's fetch) that answered with an executable or archive.
        downloads = [
            {
                "url": f["url"],
                "content_type": f.get("content_type", ""),
                "size": (f.get("response_body") or {}).get("size", 0),
            }
            for f in content_rows
            if "attachment" in header(f.get("response_headers"), "content-disposition").lower()
            or (
                header(f.get("request_headers"), "sec-fetch-dest").lower() in ("document", "iframe")
                and re.search(
                    r"application/(x-msdownload|x-dosexec|octet-stream|zip|x-7z|vnd\.ms-cab|x-msi)",
                    str(f.get("content_type", "")),
                    re.I,
                )
            )
        ][:20]
        hosts = {(urlsplit(f["url"]).hostname or "").lower() for f in content_rows}
        hosts.discard("")
        ips = {f.get("server_ip", "") for f in content_rows if f.get("server_ip")}
        last = page_snaps[-1] if page_snaps else {}
        counts = last.get("counts") or {}
        stats = {
            "requests": len(content_rows),
            "http": sum(1 for f in content_rows if f.get("scheme") == "http"),
            "https": sum(1 for f in content_rows if f.get("scheme") == "https"),
            "unique_domains": len({registrable(h) for h in hosts}),
            "unique_hosts": len(hosts),
            "hosting_countries": sorted({c for c in (cc(ip) for ip in ips) if c}),
            "scripts": int(counts.get("scripts", 0))
            or sum(1 for f in content_rows if "javascript" in str(f.get("content_type", ""))),
            "images": int(counts.get("images", 0))
            or sum(1 for f in content_rows if str(f.get("content_type", "")).startswith("image/")),
            "links": int(counts.get("links", 0))
            or len(re.findall(r"<a\s[^>]*href", html[: 4 * 1024 * 1024], re.I)),
            "forms": int(counts.get("forms", 0))
            or len(re.findall(r"<form\b", html[: 4 * 1024 * 1024], re.I)),
            "iframes": int(counts.get("iframes", 0))
            or len(re.findall(r"<iframe\b", html[: 4 * 1024 * 1024], re.I)),
            "total_bytes": sum(
                int((f.get("response_body") or {}).get("size") or 0) for f in content_rows
            ),
            "transfer_bytes": sum(int(f.get("response_raw_size") or 0) for f in content_rows),
            "upload_bytes": sum(
                int((f.get("request_body") or {}).get("size") or 0) for f in content_rows
            ),
        }
        diffs = []
        baseline = served or (page_snaps[0]["html"] if page_snaps else "")
        for s in page_snaps if served else page_snaps[1:]:
            d = dom_diff(baseline, s["html"])
            diffs.append(
                {
                    "t": s["t"],
                    "url": s["url"],
                    "title": s["title"],
                    "size": len(s["html"]),
                    "counts": s["counts"],
                    **d,
                }
            )
        page = {
            "id": str(index + 1),
            "url": url,
            "title": title[:1024],
            "first_seen": start or None,
            # Which visit of this address it is, in which tab, and what shows it.
            "visit": {
                "number": visit["number"],
                "tab": visit["tab"] or "",
                "source": "navigation" if nav else "snapshot" if page_snaps else "target",
            },
            "url_parts": {
                "scheme": parts.scheme,
                "domain": registrable(host),
                "fqdn": host,
                "port": parts.port,
                "path": parts.path or "/",
                "params": parse_qsl(parts.query, keep_blank_values=True)[:100],
                "fragment": parts.fragment[:1024],
            },
            "status": int(nav.get("status") or 0) if nav else 0,
            "server_ip": nav.get("server_ip", "") if nav else "",
            "server_country": cc(nav.get("server_ip", "")) if nav else "",
            "forms": last.get("forms") or [],
            "redirects": redirects if index == 0 else [],
            "downloads": downloads,
        }
        page["detections"] = detections(page, html, scripts_text, tls)
        page["verdict"] = verdict_of(page["detections"])
        page.update(
            {
                "tls": tls,
                "dns": [
                    {"type": t, "value": v, "country": cc(v) if t in ("A", "AAAA") else ""}
                    for t, v in a_records
                ][:50],
                "stats": stats,
                "dom": {
                    "served": {
                        "size": len(served),
                        "sha256": hashlib.sha256(served.encode()).hexdigest() if served else "",
                    },
                    # dash#612 item 26: the snapshots themselves, in time order.
                    "snapshots": snapshot_timeline(page_snaps, args.job, own_frames),
                    "snapshot_count": len(page_snaps),
                    "changes": sum(d["changes"] for d in diffs),
                    "diffs": diffs,
                },
                "requests": [f["i"] for f in rows][:MAX_ROWS],
                "indicators": sorted(
                    {("domain", h) for h in hosts}
                    | {("ip", ip) for ip in ips}
                    | {
                        ("url", f["url"][:2048])
                        for f in content_rows
                        if f.get("method") != "GET" or f in navs
                    }
                )[:500],
                # Only its own; the limit comes after the assignment (#56).
                "screenshots": own_frames[:MAX_PAGE_FRAMES],
                "screenshot_count": len(own_frames),
                "technologies": [],
            }
        )
        if fingerprints and (nav or html):
            cookie_header = header(nav.get("request_headers") if nav else [], "cookie")
            cookies = dict(
                part.strip().split("=", 1) for part in cookie_header.split(";") if "=" in part
            )
            for f in content_rows:
                for k, v in f.get("response_headers") or []:
                    if str(k).lower() == "set-cookie" and "=" in str(v):
                        name, _, rest = str(v).partition("=")
                        cookies.setdefault(name.strip(), rest.split(";")[0])
            import webtech

            both = (
                served + "\n" + rendered if served and rendered else html
            )  # the served page's meta tags, the rendered page's scripts
            page["technologies"] = fingerprints.detect(
                {
                    "url": url,
                    "headers": nav.get("response_headers") if nav else [],
                    "cookies": cookies,
                    "html": both,
                    "meta": {**webtech.meta_tags(rendered), **webtech.meta_tags(served)},
                    "script_src": list(
                        dict.fromkeys((last.get("scripts") or []) + webtech.script_sources(both))
                    ),
                }
            )
        pages.append(page)

    requests = []
    for f in flows[:MAX_ROWS]:
        requests.append(
            {
                k: f.get(k)
                for k in (
                    "i",
                    "ts_start",
                    "ts_end",
                    "method",
                    "url",
                    "scheme",
                    "host",
                    "http_version",
                    "status",
                    "reason",
                    "content_type",
                    "server_ip",
                    "server_port",
                    "sni",
                    "tls_version",
                    "alpn",
                    "error",
                )
            }
            | {
                "country": cc(f.get("server_ip", "")),
                "system": system_request(f),
                "pseudo_headers": f.get("pseudo_headers") or [],
                "request_headers": f.get("request_headers") or [],
                "response_headers": f.get("response_headers") or [],
                "request_body": f.get("request_body"),
                "response_body": f.get("response_body"),
                "response_raw_size": f.get("response_raw_size", 0),
            }
        )
    return {
        "version": 1,
        "job": args.job,
        "target": target,
        "browser": {
            k: browser.get(k) for k in ("browser", "mode", "final_url", "source", "request_count")
        },
        "pages": pages,
        # What belongs to no page, each once, with the reason in words.
        "unassigned": {
            "snapshots": [
                {**entry, "reason": reason, "reason_text": UNASSIGNED[reason]}
                for entry, (_, reason) in zip(
                    snapshot_timeline([s for s, _ in loose_snaps], args.job, []),
                    loose_snaps,
                    strict=True,
                )
            ],
            "frames": [
                {**fr, "reason": reason, "reason_text": UNASSIGNED[reason]}
                for fr, reason in loose_frames
            ],
        },
        "navigation": navigation_graph(navs, embedded, visits, kept),
        "requests": requests,
        "countries": {ip: c for ip, c in countries.items() if c},
        "bodies": {"file": f"{args.job}.bodies.bin", "bytes": (extract or {}).get("body_bytes", 0)}
        if extract
        else None,
        "sources": {
            "gateway_flows": bool(extract),
            "dom_snapshots": len(snaps),
            "fingerprints": (
                {
                    "name": "HTTP Archive Wappalyzer technologies",
                    "licence": "GPL-3.0",
                    **(fingerprints.meta if fingerprints else {}),
                }
                if fingerprints
                else None
            ),
            "countries": "GeoLite2-Country (local)" if geo else "",
        },
        "notes": (
            []
            if extract
            else [
                "The run did not intercept TLS: request bodies, certificates and technologies need the mitm mode or TLS interception."
            ]
        )
        + (
            []
            if snaps
            else [
                "The browser left no DOM snapshot (not a Chromium browser, or the page never finished loading): DOM changes are not available."
            ]
        )
        + (
            [
                f"Not assigned to a page: {len(loose_snaps)} DOM snapshots and {len(loose_frames)} screen frames. They are kept with the run, each with its reason."
            ]
            if loose_snaps or loose_frames
            else []
        )
        + (
            [f"Visits beyond the limit of {MAX_PAGES} pages: {len(visits) - len(kept)}."]
            if len(visits) > len(kept)
            else []
        ),
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--job", required=True)
    p.add_argument("--target", required=True)
    for name in ("extract", "browser-dir", "browser-json", "feed", "frames", "webtech", "geo"):
        p.add_argument(f"--{name}", type=Path)
    args = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", args.job):
        raise SystemExit("bad job name")
    data = build(args)
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    while len(text) > MAX_OUT and data["requests"]:
        data["requests"] = data["requests"][: len(data["requests"]) // 2]
        data["notes"].append(
            "The request list was shortened to fit the size limit; the PCAP and the gateway flows have every request."
        )
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    if args.out.is_symlink():
        raise SystemExit("output is a symlink")
    part = args.out.with_name(f".{args.out.name}.part")
    part.write_text(text, encoding="utf-8")
    part.chmod(0o640)
    part.replace(args.out)
    print(
        json.dumps(
            {"pages": len(data["pages"]), "requests": len(data["requests"]), "bytes": len(text)}
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
