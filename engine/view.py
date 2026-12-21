"""Self-contained offline reviewer interface. No external resources or active scripts."""

from collections import Counter
from html import escape

from engine.models import Draft, Review, fingerprint_of
from engine.policy import RULES
from engine.report import utc

STYLE = """
*{box-sizing:border-box}body{margin:0;color:#192e35;background:#f1f4f3;font:15px/1.48 system-ui,sans-serif}
header{color:white;background:#112d34}header>div,main{max-width:1180px;margin:auto;padding:0 28px}
header>div,.line{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header>div{height:74px}header strong{font-size:19px;letter-spacing:-.5px}header b{color:#72e2bc;margin-right:12px}
header small{color:#b8d3d4}main{padding-bottom:48px}small,.tag,dt,.head{font-size:11px;font-weight:700;letter-spacing:1.3px;text-transform:uppercase}
small,dt,p,.head{color:#50686e}h1{font-size:36px;line-height:1.18;letter-spacing:-1.3px;margin:7px 0}
h2{font-size:18px;margin:0 0 12px}p{margin:5px 0 12px}section{margin-top:26px}
.cards,article{display:grid;gap:18px;grid-template-columns:repeat(3,1fr)}
article{grid-template-columns:minmax(0,2fr) minmax(255px,.86fr)}
.panel{border:1px solid #d5e0dd;border-radius:12px;background:white;box-shadow:0 2px 3px #27424507}
.pad,.cards .panel{padding:21px 23px}.cards b{display:block;font-size:34px;letter-spacing:-1px;margin:3px 0}
.cards p{font-size:13px;margin:0}.tag{border-radius:6px;background:#dbf5ec;color:#12584c;padding:6px 10px}
.warn{color:#973913}.warn.tag{background:#ffead7}aside .panel+div{margin-top:18px}
label{cursor:pointer;font-weight:600;font-size:13px;padding:7px 10px;border-radius:5px;color:#476165;display:inline-block}
label:has(input:checked){color:white;background:#126b60}label:focus-within{outline:2px solid #d39328}
input{opacity:0;position:absolute;width:1px;height:1px}
.list:has(#selected:checked) details.other,.list:has(#flagged:checked) details:not(.flag){display:none}
.head,summary{display:grid;gap:6px;grid-template-columns:1.1fr 1fr 1.2fr 1.5fr 14px;align-items:center;padding:14px 20px}
summary{cursor:pointer;font-size:13px}summary:hover,details[open]{background:#f6fbfa}
summary::-webkit-details-marker{display:none}summary:after{content:"+";font-size:18px;color:#126b60}details[open]>summary:after{content:"−"}
.head{background:#f4f8f7;font-size:10px;letter-spacing:.7px}details{border-top:1px solid #e2eae8}
details p{font-size:13px;color:#213d43}.detail{padding:4px 20px 16px}
code{font:12px/1.6 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.meter{background:#e7efec;height:8px;margin:7px 0 14px;border-radius:3px}.meter div{height:100%;background:#148474;border-radius:3px}
aside{font-size:13px}dd{margin:2px 0 14px}dt{font-size:10px}.muted{font-size:12px;color:#5e7174}
#proof{margin-top:20px}#proof code{display:block;margin:5px 0 15px}
@media(max-width:900px){article{grid-template-columns:1fr}.cards{gap:8px}.cards .panel{padding:14px}.cards p{display:none}}
@media(max-width:620px){header>div,main{padding-left:12px;padding-right:12px}header small{display:none}
.cards b{font-size:24px}.cards small{font-size:10px;letter-spacing:.2px}.cards .panel{padding:10px}
.head,summary{padding:12px;grid-template-columns:1fr 1fr 1fr 10px}.head span:nth-child(3),summary span:nth-child(3){display:none}
h1{font-size:28px}.pad{padding:16px}summary,code{font-size:11px}}
@media print{header,nav{display:none}.list details{display:block!important}article{display:block}.panel{break-inside:auto}details{break-inside:avoid}}
"""


def render(draft: Draft, review: Review | None = None, actor=""):
    # Identifiers are restricted by the signed contracts. Escape all free-form content.
    m = draft.order.mandate
    rows = draft.result.rows
    evidence = draft.submission.evidence
    records = {s.predicate.id: s for s in evidence.statements}
    tickets = {t.id: t for t in evidence.tickets}
    selected = [row.deployment for row in rows if row.selected]
    hits = sum(bool(row.rules) for row in rows)
    counts = Counter(r.stratum for r in rows)
    sampled = Counter(r.stratum for r in rows if r.selected)
    table = []
    for row in sorted(rows, key=lambda r: (not bool(r.rules), not r.selected, r.deployment)):
        st = records[row.deployment]
        ev = st.predicate
        t = tickets.get(row.ticket or "")
        cls = "flag" if row.rules else ("sample" if row.selected else "other")
        title = ", ".join(row.rules) if row.rules else ("Sampled" if row.selected else "Screened")
        reasons = "".join(f"<p><b>{k} · {RULES[k][1]}</b> — {RULES[k][2]}</p>" for k in row.rules)
        info = "No linked ticket."
        if t:
            info = f"""Requested by {t.requester} · Approved by {t.approver or "unknown"}<br>
Approval {utc(t.approved_at) if t.approved_at else "missing"} · Expiry {utc(t.expires_at) if t.expires_at else "missing"}<br>
Approved for {t.environment} <code>{t.artifact}</code>"""
        table.append(f"""<details class="{cls}"><summary><b>{row.deployment}</b><code>{row.ticket or "Missing"}</code>
<span>{escape(row.stratum)}</span><strong class="{"warn" if row.rules else ""}">{title}</strong></summary>
<div class="detail">{reasons}<p>{info}</p><p>Deployed {st.subject[0].name} by {ev.operator} · {utc(ev.deployed_at)}<br>
Observed on {ev.environment} <code>{st.subject[0].digest.sha256}</code></p></div></details>""")
    bars = "".join(
        f"""<div class="line"><b>{escape(k)}</b><span>{sampled[k]} / {n}</span></div>
<div class="meter"><div style="width:{100 * sampled[k] / n:.2f}%"></div></div>"""
        for k, n in sorted(counts.items())
    )
    status = (
        "Awaiting review"
        if review is None
        else {"accept": "Accepted", "exceptions": "Exceptions acknowledged", "return": "Returned"}[
            review.disposition
        ]
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Change Docket · {m.docket}</title><style>{STYLE}</style></head><body>
<header><div><strong><b>◈</b>Change Docket</strong><small>Control review &nbsp; / &nbsp; CM-3 &nbsp; · &nbsp; CM-5</small></div></header>
<main><section class="line"><div><small>Deployment evidence</small><h1>{m.docket}</h1>
<p>{utc(m.start)} &nbsp;–&nbsp; {utc(m.end)} · End exclusive</p></div>
<span class="tag {"warn" if hits else ""}">{status}</span></section>
<section class="cards"><div class="panel"><small>Population</small><b>{len(rows)}</b><p>{m.expected} deployments expected</p></div>
<div class="panel"><small>Selected</small><b>{len(selected)}</b><p>{len(selected) - hits} sampled plus all exceptions</p></div>
<div class="panel"><small>Exceptions</small><b class="warn">{hits}</b><p>{len(draft.result.rules)} distinct rules triggered</p></div></section>
<article><section class="panel list"><div class="pad"><h2>Deployment register</h2>
<p>Expand a row to compare the ticket with the deployment.</p>
<nav aria-label="Show rows"><label><input type="radio" name="view" id="selected" checked>Review set · {len(selected)}</label>
<label><input type="radio" name="view" id="flagged">Exceptions · {hits}</label>
<label><input type="radio" name="view" id="all">All · {len(rows)}</label></nav></div>
<div class="head"><span>Deployment</span><span>Ticket</span><span>Stratum</span><span>Result</span></div>
{"".join(table)}</section>
<aside><section class="panel pad"><h2>Selection by stratum</h2>{bars}<div class="muted">Selected / submitted · Includes exceptions</div></section>
<div class="panel pad"><h2>Review record</h2><dl><dt>Control owner</dt><dd>{draft.order.owner.actor}</dd>
<dt>Prepared by</dt><dd>{draft.preparer.actor}</dd><dt>Frozen</dt><dd>{utc(draft.frozen_at)}</dd>
<dt>Reviewer</dt><dd>{escape(actor) or "Pending"}</dd><dt>Reference</dt><dd>{review.reference if review else "Pending"}</dd></dl>
<a href="#proof">Inspect signed inputs ↓</a></div></aside></article>
<section id="proof" class="panel pad"><h2>Verification inputs</h2><small>Draft SHA-256</small><code>{fingerprint_of(draft)}</code>
<small>Selected IDs in signing order</small><code>{",".join(selected)}</code><small>Sampling seed</small><code>{draft.seed}</code>
<p class="muted">Static review copy. Verify the original JSON package against independent public keys before relying on this report.</p></section></main></body></html>"""
