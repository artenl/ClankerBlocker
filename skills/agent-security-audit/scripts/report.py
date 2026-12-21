#!/usr/bin/env python3
"""Build the audit report (HTML, optionally PDF) from scan.json and review.json.

    python3 report.py scan.json [--review review.json] --out report.html [--pdf]

Scores are computed here, deterministically, so two runs on the same inputs
give the same numbers. Everything from the audited repository is HTML-escaped
and the page ships with a Content-Security-Policy that blocks scripts.
"""
import argparse
import glob
import html
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rules import SECTORS, SEVERITIES  # noqa: E402

WEIGHT = {"critical": 4.0, "high": 2.0, "medium": 1.0, "low": 0.4, "info": 0.0}
CONF = {"high": 1.0, "medium": 0.8, "low": 0.5}
SEV_COLOR = {"critical": "#b42318", "high": "#c2410c", "medium": "#a16207", "low": "#1d4ed8", "info": "#475467"}
REQUIRED = ("sector", "severity", "title", "description", "fix")


def esc(v):
    return html.escape(str(v if v is not None else ""), quote=True)


def die(msg):
    sys.exit(f"error: {msg}")


# ------------------------------------------------------------------ merge
def merge(scan, review):
    findings = [dict(f, status="unreviewed") for f in scan.get("findings", [])]
    by_id = {f["id"]: f for f in findings}
    for fid, t in (review.get("triage") or {}).items():
        if fid not in by_id:
            die(f"review.json triage refers to unknown finding id {fid}")
        status = t.get("status")
        if status not in ("confirmed", "false_positive"):
            die(f"triage status for {fid} must be confirmed or false_positive, got {status!r}")
        f = by_id[fid]
        f["status"], f["triage_note"] = status, t.get("note", "")
        if t.get("severity"):
            if t["severity"] not in SEVERITIES:
                die(f"triage severity for {fid} is not one of {SEVERITIES}")
            f["severity"] = t["severity"]
    for n, f in enumerate(review.get("findings") or [], 1):
        missing = [k for k in REQUIRED if not f.get(k)]
        if missing:
            die(f"review finding #{n} is missing {missing}")
        if f["sector"] not in SECTORS:
            die(f"review finding #{n}: unknown sector {f['sector']!r}; use one of {list(SECTORS)}")
        if f["severity"] not in SEVERITIES:
            die(f"review finding #{n}: unknown severity {f['severity']!r}")
        g = dict(f)
        g.setdefault("id", f"CB-R{n:02d}")
        g.setdefault("rule_id", "REVIEW")
        g.setdefault("confidence", "high")
        g.setdefault("references", [])
        g.setdefault("monitor", "")
        g.setdefault("file", "")
        g.setdefault("line", 0)
        g.setdefault("evidence", "")
        g.update(source="review", status="confirmed")
        findings.append(g)
    sectors = {}
    for sid, meta in SECTORS.items():
        s = dict(scan.get("sectors", {}).get(sid, {"applicable": True, "signal": ""}))
        r = (review.get("sectors") or {}).get(sid, {})
        if "applicable" in r:
            s["applicable"] = bool(r["applicable"])
        s["reviewed"] = bool(r.get("reviewed"))
        s["note"] = r.get("note", "")
        s["extra_monitor"] = list(r.get("monitor") or [])
        s["name"], s["about"] = meta["name"], meta["about"]
        sectors[sid] = s
    for sid in (review.get("sectors") or {}):
        if sid not in SECTORS:
            die(f"review.json: unknown sector {sid!r}")
    return findings, sectors


def score_sector(items):
    """10 minus weighted deductions. Repeats of one rule count half each time."""
    seen, total, has_critical = {}, 0.0, False
    for f in sorted(items, key=lambda f: -WEIGHT[f["severity"]]):
        mult = 1.0 if f["status"] == "confirmed" else CONF.get(f.get("confidence", "medium"), 0.8)
        key = f["rule_id"] if f["rule_id"] != "REVIEW" else f["id"]
        n = seen.get(key, 0)
        seen[key] = n + 1
        total += WEIGHT[f["severity"]] * mult * (0.5 ** n)
        if f["severity"] == "critical" and (f["status"] == "confirmed" or f.get("confidence") == "high"):
            has_critical = True
    score = max(0.0, 10.0 - total)
    if has_critical:
        score = min(score, 4.0)
    return round(score, 1)


def grade(score):
    if score >= 8.5:
        return "Strong", "#15803d"
    if score >= 7:
        return "Good", "#4d7c0f"
    if score >= 5:
        return "Needs work", "#a16207"
    if score >= 3:
        return "Weak", "#c2410c"
    return "Critical", "#b42318"


# ------------------------------------------------------------------- html
CSS = """
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1d2433;background:#f4f5f7;
 -webkit-print-color-adjust:exact;print-color-adjust:exact}
.wrap{max-width:980px;margin:0 auto;padding:0 28px}
header.top{background:#101828;color:#fff;padding:36px 0 32px}
header.top .wrap{display:flex;gap:32px;align-items:center;justify-content:space-between}
.kicker{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#98a2b3;margin:0 0 6px}
h1{font-size:28px;line-height:1.2;margin:0 0 10px;font-weight:650}
.meta{color:#d0d5dd;font-size:14px;margin:0}
.overall{text-align:center;min-width:150px}
.overall .num{font-size:52px;font-weight:700;line-height:1}
.overall .num small{font-size:20px;font-weight:500;color:#98a2b3}
.overall .lbl{display:inline-block;margin-top:8px;padding:3px 12px;border-radius:99px;font-size:13px;font-weight:600;color:#fff}
main{padding:28px 0 60px}
section{background:#fff;border:1px solid #e4e7ec;border-radius:10px;padding:24px 28px;margin:0 0 20px}
h2{font-size:19px;margin:0 0 14px}
h3{font-size:16px;margin:0 0 4px}
p{margin:0 0 10px}
.muted{color:#5b6475}
.small{font-size:13px}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 0}
.count{border:1px solid #e4e7ec;border-radius:8px;padding:8px 14px;min-width:92px}
.count b{display:block;font-size:22px;line-height:1.1}
.count span{font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.card{border:1px solid #e4e7ec;border-radius:10px;padding:14px 16px;break-inside:avoid}
.card .nm{font-weight:600;font-size:14px;min-height:40px}
.card .sc{font-size:30px;font-weight:700;line-height:1.1}
.card .sc small{font-size:14px;font-weight:500;color:#5b6475}
.bar{height:8px;border-radius:99px;background:#eaecf0;margin:8px 0;overflow:hidden}
.bar i{display:block;height:100%;border-radius:99px}
.tag{display:inline-block;font-size:11.5px;font-weight:600;padding:2px 8px;border-radius:99px;border:1px solid #d0d5dd;color:#344054;background:#f9fafb;white-space:nowrap}
.sev{color:#fff;border:0;text-transform:uppercase;letter-spacing:.05em}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eaecf0;vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#5b6475}
.sector-head{display:flex;justify-content:space-between;gap:20px;align-items:flex-start}
.sector-head .sc{font-size:26px;font-weight:700;white-space:nowrap}
.finding{border:1px solid #e4e7ec;border-left-width:5px;border-radius:8px;padding:14px 18px;margin:14px 0 0;break-inside:avoid}
.finding h4{margin:6px 0 4px;font-size:15.5px}
.loc{font:12.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#344054;word-break:break-all}
pre{background:#101828;color:#e4e7ec;border-radius:6px;padding:10px 12px;margin:8px 0;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
dl{margin:8px 0 0;display:grid;grid-template-columns:118px 1fr;gap:6px 14px}
dt{font-weight:600;font-size:13px;color:#344054}
dd{margin:0}
ul{margin:6px 0 0;padding-left:20px}
li{margin:0 0 4px}
.ok{color:#15803d;font-weight:600}
.note{background:#f9fafb;border:1px solid #eaecf0;border-radius:8px;padding:10px 14px;margin-top:12px}
footer{color:#5b6475;font-size:12.5px;text-align:center;padding:0 0 40px}
@media (max-width:760px){.grid{grid-template-columns:1fr 1fr}header.top .wrap{flex-direction:column;align-items:flex-start}dl{grid-template-columns:1fr}}
@page{size:A4;margin:12mm}
@media print{body{background:#fff;font-size:12.5px}section{border:0;padding:0 0 8px;margin-bottom:18px}
 header.top{padding:24px 0}.wrap{padding:0 12px;max-width:none}h2{break-after:avoid}.sector-head{break-after:avoid}}
"""


def sev_tag(sev):
    return f'<span class="tag sev" style="background:{SEV_COLOR[sev]}">{esc(sev)}</span>'


def location(f):
    if not f.get("file"):
        return ""
    return esc(f["file"]) + (f":{int(f['line'])}" if f.get("line") else "")


def render_finding(f):
    status = {"confirmed": "Confirmed", "unreviewed": "Scanner finding, not manually confirmed"}[f["status"]]
    rows = [("Why it matters", esc(f["description"])), ("How to fix", esc(f["fix"]))]
    if f.get("monitor"):
        rows.append(("What to monitor", esc(f["monitor"])))
    if f.get("locations"):
        locs = f["locations"]
        shown = "<br>".join(esc(x) for x in locs[:30])
        more = f"<br>and {len(locs) - 30} more; the full list is in scan.json" if len(locs) > 30 else ""
        rows.insert(0, ("Locations", f'<span class="loc">{shown}</span>{more}'))
    if f.get("triage_note"):
        rows.append(("Auditor note", esc(f["triage_note"])))
    if f.get("references"):
        rows.append(("References", esc(" · ".join(f["references"]))))
    dl = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows)
    ev = f"<pre>{esc(f['evidence'])}</pre>" if f.get("evidence") else ""
    loc = f'<div class="loc">{location(f)}</div>' if f.get("file") else ""
    return (f'<div class="finding" style="border-left-color:{SEV_COLOR[f["severity"]]}">'
            f'{sev_tag(f["severity"])} <span class="tag">{esc(f["id"])}</span> '
            f'<span class="tag">{esc(f["rule_id"])}</span> <span class="tag">{esc(status)}</span>'
            f'<h4>{esc(f["title"])}</h4>{loc}{ev}<dl>{dl}</dl></div>')


def build(scan, review):
    findings, sectors = merge(scan, review)
    active = [f for f in findings if f["status"] != "false_positive"]
    dismissed = [f for f in findings if f["status"] == "false_positive"]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    active.sort(key=lambda f: (order[f["severity"]], f["sector"], f.get("file", ""), f.get("line", 0)))
    for sid, s in sectors.items():
        s["items"] = [f for f in active if f["sector"] == sid]
        s["score"] = score_sector(s["items"]) if s["applicable"] else None
    scored = [s["score"] for s in sectors.values() if s["score"] is not None]
    overall = round(sum(scored) / len(scored), 1) if scored else None
    counts = {sev: sum(1 for f in active if f["severity"] == sev) for sev in SEVERITIES}
    meta = review.get("meta") or {}
    target = meta.get("target_name") or scan.get("target", "")
    date = (scan.get("generated_at") or "")[:10]
    unreviewed_sectors = [s["name"] for s in sectors.values() if s["applicable"] and not s["reviewed"]]

    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           f"<title>Agent security audit: {esc(target)}</title><style>{CSS}</style></head><body>"]
    # header
    if overall is None:
        ov = '<div class="num">n/a</div>'
    else:
        lbl, col = grade(overall)
        ov = (f'<div class="num">{overall:.1f}<small> / 10</small></div>'
              f'<span class="lbl" style="background:{col}">{lbl}</span>')
    out.append(f'<header class="top"><div class="wrap"><div><p class="kicker">Agent workflow security audit</p>'
               f'<h1>{esc(target)}</h1><p class="meta">{esc(date)} · static analysis · '
               f'{scan.get("stats", {}).get("files_scanned", 0)} files examined'
               f'{" · " + esc(meta["auditor"]) if meta.get("auditor") else ""}</p></div>'
               f'<div class="overall"><p class="kicker">Overall score</p>{ov}</div></div></header><main><div class="wrap">')
    # summary
    out.append("<section><h2>Executive summary</h2>")
    if meta.get("summary"):
        for para in str(meta["summary"]).split("\n\n"):
            out.append(f"<p>{esc(para)}</p>")
    else:
        worst = sorted((s for s in sectors.values() if s["score"] is not None), key=lambda s: s["score"])[:3]
        names = ", ".join(f'{esc(s["name"])} ({s["score"]:.1f})' for s in worst)
        out.append(f"<p>The audit found {len(active)} issue(s) across {len(scored)} assessed sector(s). "
                   f"Lowest-scoring sectors: {names or 'none'}.</p>")
    out.append('<div class="counts">' + "".join(
        f'<div class="count" style="border-top:4px solid {SEV_COLOR[s]}"><b>{counts[s]}</b><span>{s}</span></div>'
        for s in SEVERITIES if s != "info" or counts[s]) + "</div>")
    if unreviewed_sectors:
        out.append('<div class="note small"><b>Coverage note.</b> These sectors carry automated scanner results only '
                   f'and were not manually reviewed: {esc(", ".join(unreviewed_sectors))}. Their scores can '
                   'overstate security, because design-level flaws are not visible to pattern matching.</div>')
    out.append("</section>")
    # scorecard
    out.append('<section><h2>Scorecard</h2><div class="grid">')
    for sid, s in sectors.items():
        if s["score"] is None:
            out.append(f'<div class="card"><div class="nm">{esc(s["name"])}</div><div class="sc muted">n/a</div>'
                       f'<div class="bar"></div><div class="small muted">Not applicable: {esc(s.get("note") or s.get("signal"))}</div></div>')
            continue
        lbl, col = grade(s["score"])
        cov = "Reviewed" if s["reviewed"] else "Scanner only"
        out.append(f'<div class="card"><div class="nm">{esc(s["name"])}</div>'
                   f'<div class="sc" style="color:{col}">{s["score"]:.1f}<small> / 10</small></div>'
                   f'<div class="bar"><i style="width:{s["score"] * 10:.0f}%;background:{col}"></i></div>'
                   f'<div class="small"><b style="color:{col}">{lbl}</b> · {len(s["items"])} finding(s) · '
                   f'<span class="muted">{cov}</span></div></div>')
    out.append("</div></section>")
    # priorities
    top = [f for f in active if f["severity"] in ("critical", "high")][:8]
    if top:
        out.append("<section><h2>Fix first</h2><table><tr><th>Severity</th><th>Issue</th><th>Where</th><th>Sector</th></tr>")
        for f in top:
            out.append(f'<tr><td>{sev_tag(f["severity"])}</td><td>{esc(f["title"])}</td>'
                       f'<td class="loc">{location(f)}</td><td>{esc(SECTORS[f["sector"]]["name"])}</td></tr>')
        out.append("</table></section>")
    # sectors
    for sid, s in sectors.items():
        out.append('<section><div class="sector-head"><div>'
                   f'<h2>{esc(s["name"])}</h2><p class="muted">{esc(s["about"])}</p></div>')
        if s["score"] is None:
            out.append('<div class="sc muted">n/a</div></div>'
                       f'<p>Not applicable to this target: {esc(s.get("note") or s.get("signal"))}.</p></section>')
            continue
        lbl, col = grade(s["score"])
        out.append(f'<div class="sc" style="color:{col}">{s["score"]:.1f} / 10</div></div>')
        if s["note"]:
            out.append(f'<div class="note"><b>Auditor assessment.</b> {esc(s["note"])}</div>')
        if not s["items"]:
            out.append('<p class="ok">No findings in this sector.</p>' if s["reviewed"] else
                       '<p>No scanner findings. This sector was not manually reviewed, so treat the score as provisional.</p>')
        for f in s["items"]:
            out.append(render_finding(f))
        out.append("</section>")
    # monitoring
    out.append('<section><h2>Monitoring plan</h2><p class="muted">Controls to keep running after the fixes are in. '
               "Items specific to a finding are listed first.</p><table><tr><th>Sector</th><th>What to monitor</th></tr>")
    for sid, s in sectors.items():
        if s["score"] is None:
            continue
        seen, items = set(), []
        for text in [f.get("monitor") for f in s["items"]] + s["extra_monitor"] + SECTORS[sid]["monitor"]:
            if text and text not in seen:
                seen.add(text)
                items.append(text)
        out.append(f'<tr><td style="width:26%"><b>{esc(s["name"])}</b></td><td><ul>'
                   + "".join(f"<li>{esc(t)}</li>" for t in items) + "</ul></td></tr>")
    out.append("</table></section>")
    # method
    inv = scan.get("inventory", {})
    fw = ", ".join(inv.get("frameworks", [])) or "none detected"
    art = "".join(f"<li>{esc(k.replace('_', ' '))}: {len(v)}</li>" for k, v in inv.get("artefacts", {}).items() if v)
    out.append("<section><h2>Method and limits</h2>"
               "<p>This is a static, read-only audit. Files were parsed and matched against "
               f'{scan.get("stats", {}).get("rules", 0)} rules, then an auditor reviewed the code paths the scanner '
               "cannot judge (trust boundaries, tool design, approval flows). Nothing in the audited repository was "
               "executed and no running system was probed.</p>"
               "<p><b>Scoring.</b> Each sector starts at 10. Findings deduct 4 (critical), 2 (high), 1 (medium) or "
               "0.4 (low) points; repeats of the same rule count half each time; unconfirmed scanner findings are "
               "weighted by rule confidence (0.5 to 1.0). A sector with a critical finding cannot score above 4. "
               "The overall score is the mean of the applicable sectors.</p>"
               "<p><b>What this does not cover.</b> Runtime behaviour, model-level robustness to injection, cloud "
               "account configuration outside the repository, and a complete CVE scan of dependencies. A high score "
               "means no issues were found by these checks, not that the system is secure.</p>"
               f"<p><b>Detected frameworks:</b> {esc(fw)}.</p>" + (f"<ul>{art}</ul>" if art else "") + "</section>")
    if dismissed:
        out.append("<section><h2>Appendix: scanner findings dismissed in review</h2><table>"
                   "<tr><th>Id</th><th>Rule</th><th>Where</th><th>Reason</th></tr>")
        for f in dismissed:
            out.append(f'<tr><td>{esc(f["id"])}</td><td>{esc(f["title"])}</td><td class="loc">{location(f)}</td>'
                       f'<td>{esc(f.get("triage_note") or "Marked as false positive")}</td></tr>')
        out.append("</table></section>")
    out.append(f'</div></main><footer>Generated by agent-security-audit {esc(scan.get("version", ""))} · '
               "defensive use, for systems you own or are authorized to assess</footer></body></html>")
    summary = {"overall": overall, "sectors": {sid: s["score"] for sid, s in sectors.items()}, "counts": counts}
    return "".join(out), summary


# -------------------------------------------------------------------- pdf
def find_browser():
    env = os.environ.get("CHROME_PATH")
    if env and os.path.exists(env):
        return env
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge", "microsoft-edge"):
        path = shutil.which(name)
        if path:
            return path
    candidates = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "/Applications/Chromium.app/Contents/MacOS/Chromium",
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                  r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"]
    candidates += sorted(glob.glob("/opt/pw-browsers/chromium*/chrome-linux*/chrome"))
    candidates += sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium*/chrome-linux*/chrome")))
    candidates.append("/opt/pw-browsers/chromium")
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def to_pdf(html_path, pdf_path):
    try:
        from weasyprint import HTML  # type: ignore
        HTML(filename=html_path).write_pdf(pdf_path)
        return "weasyprint"
    except Exception:
        pass
    browser = find_browser()
    if not browser:
        return None
    cmd = [browser, "--headless", "--no-sandbox", "--disable-gpu", "--no-pdf-header-footer",
           f"--print-to-pdf={pdf_path}", Path(html_path).resolve().as_uri()]
    try:
        subprocess.run(cmd, check=True, timeout=120, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.SubprocessError, OSError):
        return None
    return browser if os.path.exists(pdf_path) else None


def main():
    ap = argparse.ArgumentParser(description="Render the agent security audit report.")
    ap.add_argument("scan", help="scan.json produced by scan.py")
    ap.add_argument("--review", help="review.json written by the auditor")
    ap.add_argument("--out", default="agent-security-report.html")
    ap.add_argument("--pdf", action="store_true", help="also write a PDF next to the HTML")
    args = ap.parse_args()
    with open(args.scan, encoding="utf-8") as fh:
        scan = json.load(fh)
    review = {}
    if args.review:
        with open(args.review, encoding="utf-8") as fh:
            review = json.load(fh)
    page, summary = build(scan, review)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(page)
    print(f"HTML report: {args.out}")
    if args.pdf:
        pdf_path = os.path.splitext(args.out)[0] + ".pdf"
        engine = to_pdf(args.out, pdf_path)
        print(f"PDF report: {pdf_path}" if engine else
              "PDF not generated: no WeasyPrint or Chromium-based browser found. Open the HTML and print to PDF.")
    print("Scores: " + json.dumps(summary))


if __name__ == "__main__":
    main()
