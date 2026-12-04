"""
Takes raw scan findings and turns them into a polished, client-facing PDF report
using the Claude API to write the narrative/explanations.
"""

import os
import json
import re
from datetime import date

import anthropic
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether,
)

from scanner import band as _band_of  # the one place the colour rules live

BRAND_NAME = "DomainGuard"
BRAND_TAGLINE = "Security Audit"
BRAND_GREEN = colors.HexColor("#0866FF")  # brand blue (name kept from the old palette)
BRAND_NAVY = colors.HexColor("#10162a")


class ReportWriterUnavailable(RuntimeError):
    """No AI provider could write the report (out of credit, bad key, or none configured)."""

# --- Multi-provider LLM support -------------------------------------------
# Add or edit providers here. Any OpenAI-compatible API (OpenAI, Grok/xAI,
# DeepSeek, Groq, etc.) works via the same client with a different base_url.
# Anthropic uses its own native client since it isn't OpenAI-compatible.
PROVIDERS = {
    "anthropic": {"label": "Claude (Anthropic)", "env_key": "ANTHROPIC_API_KEY", "model": "claude-sonnet-4-6", "base_url": None},
    "openai":    {"label": "GPT (OpenAI)",        "env_key": "OPENAI_API_KEY",   "model": "gpt-4o",            "base_url": None},
    "grok":      {"label": "Grok (xAI)",          "env_key": "XAI_API_KEY",      "model": "grok-2-latest",     "base_url": "https://api.x.ai/v1"},
    "deepseek":  {"label": "DeepSeek",            "env_key": "DEEPSEEK_API_KEY", "model": "deepseek-chat",     "base_url": "https://api.deepseek.com"},
}

# Order to try providers in. Only ones with their API key actually set are used.
# Override with the LLM_PROVIDER_ORDER env var, e.g. "openai,anthropic,grok"
DEFAULT_ORDER = ["anthropic", "openai", "grok", "deepseek"]

# Set by the most recent call_llm() — lets callers report which provider was
# actually used, and whether earlier ones in the chain failed first.
_last_provider_label = None
_last_attempts = []


def get_configured_providers() -> list:
    """Return provider keys (in try-order) that have their API key set in the environment."""
    order_env = os.environ.get("LLM_PROVIDER_ORDER")
    order = [p.strip() for p in order_env.split(",")] if order_env else DEFAULT_ORDER
    return [p for p in order if p in PROVIDERS and os.environ.get(PROVIDERS[p]["env_key"])]


def get_last_call_info() -> tuple:
    """Returns (provider_label_used, attempts) from the most recent call_llm() call.
    attempts is a list of (provider_key, success_bool, error_str_or_None)."""
    return _last_provider_label, _last_attempts


def _call_provider(provider_key: str, prompt: str, max_tokens: int) -> str:
    cfg = PROVIDERS[provider_key]
    api_key = os.environ.get(cfg["env_key"])

    if provider_key == "anthropic":
        client = anthropic.Anthropic(api_key=api_key)
        message = client.messages.create(
            model=cfg["model"], max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(block.text for block in message.content if block.type == "text")

    # Everything else goes through the OpenAI-compatible chat completions API
    from openai import OpenAI
    kwargs = {"api_key": api_key}
    if cfg.get("base_url"):
        kwargs["base_url"] = cfg["base_url"]
    client = OpenAI(**kwargs)
    response = client.chat.completions.create(
        model=cfg["model"], max_tokens=max_tokens,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.choices[0].message.content


def call_llm(prompt: str, max_tokens: int) -> str:
    """Try each configured provider in order until one succeeds. Records which
    provider was used (and any that failed first) in _last_provider_label / _last_attempts,
    retrievable via get_last_call_info()."""
    global _last_provider_label, _last_attempts
    candidates = get_configured_providers()
    if not candidates:
        needed = ", ".join(f"{PROVIDERS[p]['env_key']}" for p in DEFAULT_ORDER)
        raise ReportWriterUnavailable(f"No LLM provider is configured. Set at least one of: {needed}")

    attempts = []
    for provider_key in candidates:
        try:
            text = _call_provider(provider_key, prompt, max_tokens)
            attempts.append((provider_key, True, None))
            _last_attempts = attempts
            _last_provider_label = PROVIDERS[provider_key]["label"]
            return text
        except Exception as e:
            attempts.append((provider_key, False, str(e)))
            continue

    _last_attempts = attempts
    _last_provider_label = None
    raise ReportWriterUnavailable(f"All configured providers failed. Attempts: {attempts}")


def _build_letterhead(styles):
    """Small branded header block: badge + wordmark, used on every generated PDF."""
    badge = Table([["D"]], colWidths=[30], rowHeights=[30])
    badge.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), BRAND_GREEN),
        ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
        ("ALIGN", (0, 0), (0, 0), "CENTER"),
        ("VALIGN", (0, 0), (0, 0), "MIDDLE"),
        ("FONTSIZE", (0, 0), (0, 0), 15),
        ("FONTNAME", (0, 0), (0, 0), "Helvetica-Bold"),
    ]))
    wordmark = Paragraph(
        f'<font size=14 color="#10162a"><b>{BRAND_NAME}</b></font><br/>'
        f'<font size=8 color="#7c88a6">{BRAND_TAGLINE}</font>',
        styles["Normal"],
    )
    header = Table([[badge, wordmark]], colWidths=[38, 300])
    header.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (1, 0), (1, 0), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    header.hAlign = "LEFT"
    return header

REPORT_PROMPT = """You are a friendly security expert writing a report for a business owner who is NOT technical.
Below is JSON from an automated outside scan of {domain}. It already contains every score.

Write the report in Markdown with exactly this structure:

## Summary
2 to 4 short sentences in plain words. Say whether the site is in good shape, and name the one thing to fix first.

## What we found
For each item in the "issues" list, write one section. Use the issue's exact "title" as the heading, like this:
### <exact title from the data>
- What it is: one short sentence a shop owner could repeat to a friend.
- Why it matters: one or two short sentences about what could go wrong for the business or its customers.
- How to fix it: simple steps. Name a setting only when needed, and say in a few plain words what it does.

If the "issues" list is empty, write one sentence saying nothing needed fixing.

## What's already good
2 to 4 short bullets about checks that passed, based only on the data. If nothing passed, say so.

## What to fix first
A numbered list, starting with the issue that has the lowest "percent".

Rules for simple writing:
- Use everyday words and short sentences, the way you would explain it to a 14 year old.
- If you must use a technical term (like HSTS or TLS), explain it in a few plain words straight after it.
- Never write the words High, Medium, Low, Critical, risk or risk level.
- Never write percentages, scores or grades yourself. They are added automatically.
- Do not invent findings or details that are not in the data. No exclamation marks and no sales language.
- If a check could not run (an "error" in the data), say we couldn't check it. Do not say it failed.

RAW FINDINGS JSON:
{findings_json}
"""


TEASER_PROMPT = """You are a cybersecurity analyst writing a SHORT TEASER preview of a security scan, used to convince a prospective client to purchase the full paid report. This is NOT the full report — it's outreach material.

Below is raw JSON output from an automated external security scan of {domain}.

Write a short teaser in Markdown with this exact structure:

# Security Snapshot: {domain}

## What we found
Pick ONLY the single highest-risk, most concrete issue found in the data (a real missing header, an SSL problem, an actually-confirmed exposed file, etc). Explain it in 2-3 plain-English sentences: what it is and why it matters in business terms. Do NOT give the technical fix — that's part of what the full report is worth paying for.

If the scan found genuinely nothing notable (no confirmed issues at all), be honest: say the initial pass didn't surface an obvious problem, and note that the full report includes deeper verification across all categories.

## Full report includes
A short bulleted list (4 lines max) of what the complete paid report covers: full findings across security headers, SSL/TLS configuration, exposed file checks, and subdomain exposure — each with plain-English impact and concrete fix steps.

Rules:
- Reveal exactly ONE finding in detail, never more, regardless of how many issues exist in the data.
- Never invent a finding not present in the data.
- No sales hype, no exclamation points, no fake urgency. Stay factual and professional — the goal is credibility, not pressure.
- Do not mention pricing or dollar amounts — that's handled separately.

RAW FINDINGS JSON:
{findings_json}
"""


def generate_teaser_markdown(findings: dict) -> str:
    """Produce a short, single-finding teaser for outreach, via whichever LLM provider is configured."""
    prompt = TEASER_PROMPT.format(
        domain=findings["domain"],
        findings_json=json.dumps(findings, indent=2, default=str),
    )
    return call_llm(prompt, max_tokens=1200)


def generate_review_checklist_pdf(findings: dict, output_path: str):
    """Templated (no API call) internal checklist for YOU to verify before sending the client report.
    Not meant to be sent to the client — this is your own quality-control document."""
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ChkTitle", parent=styles["Heading1"], fontSize=16, spaceAfter=12, textColor=colors.HexColor("#1C1E21")))
    styles.add(ParagraphStyle(name="ChkItem", parent=styles["Normal"], leftIndent=14, spaceAfter=8, leading=14))
    styles.add(ParagraphStyle(name="ChkMeta", parent=styles["Normal"], textColor=colors.grey, fontSize=9))

    doc = SimpleDocTemplate(output_path, pagesize=letter, topMargin=0.75 * inch, bottomMargin=0.75 * inch)
    story = [
        _build_letterhead(styles),
        Spacer(1, 16),
        Paragraph(f"Internal Review Checklist — {findings['domain']}", styles["ChkTitle"]),
        Paragraph("For your own verification before sending the client report. Not for client delivery.", styles["ChkMeta"]),
        Spacer(1, 14),
    ]

    review_items = findings.get("exposed_files", {}).get("needs_manual_review", [])
    if review_items:
        story.append(Paragraph("Paths returning content that couldn't be auto-verified — visit each and confirm by eye whether it's a real exposure:", styles["ChkItem"]))
        for item in review_items:
            story.append(Paragraph(f"[ ]  https://{findings['domain']}/{item['path']}  (status {item['status']}, {item['size_bytes']} bytes)", styles["ChkItem"]))
    else:
        story.append(Paragraph("No ambiguous paths flagged — nothing needs manual file-check this time.", styles["ChkItem"]))

    if findings.get("ssl", {}).get("error"):
        story.append(Paragraph(f"[ ]  SSL check could not complete ({findings['ssl']['error']}) — verify manually in a browser.", styles["ChkItem"]))

    if findings.get("subdomains", {}).get("error"):
        story.append(Paragraph(f"[ ]  Subdomain lookup failed ({findings['subdomains']['error']}) — consider a manual check if this matters for the client.", styles["ChkItem"]))

    story.append(Spacer(1, 10))
    story.append(Paragraph("[ ]  Read the full client report once, top to bottom, before sending — confirm nothing reads oddly or overstates risk.", styles["ChkItem"]))

    doc.build(story)


def diff_findings_markdown(old: dict, new: dict) -> str:
    """Compare two findings dicts and return a Markdown section summarizing what changed.
    Purely templated (no API call) — deterministic and free."""
    lines = ["## Progress Since Last Scan\n"]

    old_missing = {h["header"] for h in old.get("headers", {}).get("missing", [])}
    new_missing = {h["header"] for h in new.get("headers", {}).get("missing", [])}
    fixed = sorted(old_missing - new_missing)
    still_open = sorted(old_missing & new_missing)
    newly_missing = sorted(new_missing - old_missing)

    old_exposed = {e["path"] for e in old.get("exposed_files", {}).get("exposed_paths", [])}
    new_exposed = {e["path"] for e in new.get("exposed_files", {}).get("exposed_paths", [])}
    fixed_exposed = sorted(old_exposed - new_exposed)
    still_exposed = sorted(old_exposed & new_exposed)
    newly_exposed = sorted(new_exposed - old_exposed)

    any_change = False
    if fixed or fixed_exposed:
        any_change = True
        lines.append("**Resolved since last scan:**")
        for h in fixed:
            lines.append(f"- {h} header is now present")
        for p in fixed_exposed:
            lines.append(f"- Exposed path `{p}` is no longer accessible")
        lines.append("")

    if still_open or still_exposed:
        any_change = True
        lines.append("**Still open:**")
        for h in still_open:
            lines.append(f"- {h} header is still missing")
        for p in still_exposed:
            lines.append(f"- `{p}` is still exposed")
        lines.append("")

    if newly_missing or newly_exposed:
        any_change = True
        lines.append("**New since last scan:**")
        for h in newly_missing:
            lines.append(f"- {h} header is now missing (was present before)")
        for p in newly_exposed:
            lines.append(f"- `{p}` is now exposed (wasn't before)")
        lines.append("")

    old_ssl = old.get("ssl", {})
    new_ssl = new.get("ssl", {})
    if old_ssl.get("weak_protocol") and not new_ssl.get("weak_protocol"):
        any_change = True
        lines.append("**Resolved:** TLS protocol upgraded away from a weak/outdated version.\n")

    if not any_change:
        lines.append("No material change detected in the checked categories since the last scan.\n")

    return "\n".join(lines)


def generate_report_markdown(findings: dict) -> str:
    """Produce the full client-facing report, via whichever LLM provider is configured."""
    prompt = REPORT_PROMPT.format(
        domain=findings["domain"],
        findings_json=json.dumps(findings, indent=2, default=str),
    )
    return call_llm(prompt, max_tokens=4000)


BAND_COLORS = {"green": colors.HexColor("#31A24C"), "orange": colors.HexColor("#F5821F"),
               "red": colors.HexColor("#E41E3F"), "grey": colors.HexColor("#8A8D91")}
BAND_WORDS = {"green": "Good", "orange": "Needs attention", "red": "Fix this first", "grey": "Couldn't check"}
TRACK = colors.HexColor("#E4E6EB")


def _hex(c):
    return "#%02x%02x%02x" % (round(c.red * 255), round(c.green * 255), round(c.blue * 255))


def _inline(text):
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    return re.sub(r"\*(.+?)\*", r"<i>\1</i>", text)


def _norm(text):
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9/ ]", "", text.lower())).strip()


def _styles():
    s = getSampleStyleSheet()
    ink, grey = colors.HexColor("#1C1E21"), colors.HexColor("#65676B")
    s.add(ParagraphStyle(name="H1Custom", parent=s["Heading1"], fontSize=18, spaceAfter=14, textColor=ink))
    s.add(ParagraphStyle(name="H2Custom", parent=s["Heading2"], fontSize=14, spaceBefore=16, spaceAfter=8, textColor=ink, keepWithNext=1))
    s.add(ParagraphStyle(name="H3Cell", parent=s["Heading3"], fontName="Helvetica-Bold", fontSize=12, spaceBefore=0, spaceAfter=0, textColor=ink))
    s.add(ParagraphStyle(name="H3Plain", parent=s["Heading3"], fontName="Helvetica-Bold", fontSize=12, spaceBefore=10, spaceAfter=6, textColor=ink, keepWithNext=1))
    s.add(ParagraphStyle(name="BulletCustom", parent=s["Normal"], leftIndent=18, spaceAfter=4, leading=15))
    s.add(ParagraphStyle(name="BodyCustom", parent=s["Normal"], spaceAfter=8, leading=15))
    s.add(ParagraphStyle(name="Meta", parent=s["Normal"], textColor=grey, fontSize=9))
    s.add(ParagraphStyle(name="Badge", parent=s["Normal"], fontSize=12, leading=14, alignment=TA_CENTER, textColor=colors.white))
    s.add(ParagraphStyle(name="BigScore", parent=s["Normal"], fontSize=40, leading=48))
    s.add(ParagraphStyle(name="Small", parent=s["Normal"], fontSize=9, leading=13, textColor=grey))
    return s


def _score_panel(findings, styles, width):
    """The score summary at the top: one big percentage, how to read the colours, and a bar for each area."""
    score = findings.get("score")
    name = findings.get("band") or _band_of(score)
    c = BAND_COLORS[name]
    big = (f'<font size="40" color="{_hex(c)}"><b>{score}%</b></font>' if score is not None
           else f'<font size="22" color="{_hex(c)}"><b>Couldn\'t check</b></font>')
    left = [Paragraph('<font size="10" color="#65676B"><b>Your security score</b></font>', styles["Normal"]),
            Paragraph(big, styles["BigScore"]),
            Paragraph(f'<font color="{_hex(c)}"><b>{BAND_WORDS[name]}</b></font>', styles["Normal"])]
    legend = Paragraph(
        '<b>How to read the colours</b><br/>'
        f'<font color="{_hex(BAND_COLORS["green"])}"><b>80 to 100%</b></font>&nbsp; Good<br/>'
        f'<font color="{_hex(BAND_COLORS["orange"])}"><b>21 to 79%</b></font>&nbsp; Needs attention<br/>'
        f'<font color="{_hex(BAND_COLORS["red"])}"><b>20% and below</b></font>&nbsp; Fix this first', styles["Small"])
    top = Table([[left, legend]], colWidths=[width * 0.55, width * 0.45])
    top.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0F2F5")), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                             ("LEFTPADDING", (0, 0), (-1, -1), 14), ("TOPPADDING", (0, 0), (-1, -1), 12), ("BOTTOMPADDING", (0, 0), (-1, -1), 12)]))
    bar_w, rows = width * 0.45, []
    for a in findings.get("areas", []):
        p, col = a["percent"], BAND_COLORS[a.get("band") or _band_of(a["percent"])]
        if p is None:
            bar = Table([[""]], colWidths=[bar_w], rowHeights=[9])
            bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), TRACK)]))
            label = Paragraph('<font color="#8A8D91">Couldn\'t check</font>', styles["Small"])
        else:
            bar = Table([["", ""]], colWidths=[max(bar_w * p / 100, 0.01), max(bar_w * (100 - p) / 100, 0.01)], rowHeights=[9])
            bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), col), ("BACKGROUND", (1, 0), (1, 0), TRACK)]))
            label = Paragraph(f'<font color="{_hex(col)}"><b>{p}%</b></font>', styles["Normal"])
        rows.append([Paragraph(a["name"], styles["Normal"]), bar, label])
    areas = Table(rows, colWidths=[width * 0.32, bar_w, width * 0.23])
    areas.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                               ("LINEBELOW", (0, 0), (-1, -2), 0.5, TRACK), ("LEFTPADDING", (2, 0), (2, -1), 10)]))
    return [top, Paragraph("Score by area", styles["H2Custom"]), areas, Spacer(1, 6)]


def _finding_heading(title, issue, styles, width):
    """Finding title on the left, its percentage in a colour badge on the right."""
    c = BAND_COLORS[_band_of(issue["percent"])]
    t = Table([[Paragraph(_inline(title), styles["H3Cell"]), Paragraph(f'<b>{issue["percent"]}%</b>', styles["Badge"])]],
              colWidths=[width - 64, 56])
    t.setStyle(TableStyle([("BACKGROUND", (1, 0), (1, 0), c), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LEFTPADDING", (0, 0), (0, 0), 0)]))
    t.keepWithNext = 1
    return t


def _build_story(markdown_text, domain, client_name=None, report_label=None, findings=None):
    styles = _styles()
    width = letter[0] - 2 * inch
    story = [_build_letterhead(styles), Spacer(1, 16)]
    story.append(Paragraph(f"Prepared for: {client_name}" if client_name else f"Website: {domain}", styles["Meta"]))
    story.append(Paragraph(f"Date: {date.today().isoformat()}", styles["Meta"]))
    if report_label:
        story.append(Paragraph(report_label, ParagraphStyle(name="Label", parent=styles["Meta"], textColor=colors.HexColor("#C25E00"), fontSize=10)))
    story.append(Spacer(1, 12))
    panel = _score_panel(findings, styles, width) if findings and findings.get("areas") else []
    lines = markdown_text.split("\n")
    if panel and not any(l.strip().startswith("# ") for l in lines):
        story.extend(panel)
        panel = []
    by_title = {_norm(i["title"]): i for i in (findings or {}).get("issues", [])}
    group = []

    def flush():
        nonlocal group
        if group:
            story.append(KeepTogether(group))  # a finding's title always stays with its text
            group = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("### "):
            flush()
            title = line[4:].strip()
            issue = by_title.get(_norm(title))
            if issue:
                group = [Spacer(1, 10), _finding_heading(title, issue, styles, width), Spacer(1, 4)]
            else:
                story.append(Paragraph(_inline(title), styles["H3Plain"]))
        elif line.startswith(("- ", "* ")):
            item = Paragraph("• " + _inline(line[2:]), styles["BulletCustom"])
            (group if group else story).append(item)
        else:
            flush()
            if line.startswith("## "):
                story.append(Paragraph(_inline(line[3:]), styles["H2Custom"]))
            elif line.startswith("# "):
                story.append(Paragraph(_inline(line[2:]), styles["H1Custom"]))
                story.extend(panel)  # the score panel sits right under the report title
                panel = []
            elif re.match(r"^\d+\.\s", line):
                story.append(Paragraph(_inline(line), styles["BulletCustom"]))
            else:
                story.append(Paragraph(_inline(line), styles["BodyCustom"]))
    flush()
    return story


def _markdown_to_pdf(markdown_text, output_path, domain, client_name=None, report_label=None, findings=None):
    """Write the PDF. Pass the scan findings to get the score panel and the coloured percentage badges."""
    doc = SimpleDocTemplate(output_path, pagesize=letter, topMargin=0.75 * inch, bottomMargin=0.75 * inch,
                            title=f"DomainGuard report for {domain}", author="DomainGuard")
    doc.build(_build_story(markdown_text, domain, client_name, report_label, findings))


def build_report(findings: dict, output_path: str, client_name: str = None, report_type: str = "full") -> str:
    """Full pipeline: findings dict -> LLM-written markdown -> PDF file.
    report_type: 'full' for the complete paid report, 'teaser' for a short free preview."""
    if report_type == "teaser":
        markdown_text = generate_teaser_markdown(findings)
        label = "FREE PREVIEW — full report available on request"
    else:
        markdown_text = generate_report_markdown(findings)
        label = None
    _markdown_to_pdf(markdown_text, output_path, findings["domain"], client_name, report_label=label)
    return markdown_text
