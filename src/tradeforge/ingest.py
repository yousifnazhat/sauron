"""Source-only ingestion: arXiv papers and CVE advisories.

Never ingest from hand-off prose — fetch from the primary source (arXiv API,
CVE Project cvelistV5). Unfilled fields keep {FILL} markers so triage can't
silently skip them. Writes are atomic (temp + rename) — no partial notes.
"""
from __future__ import annotations

import json
import re
import tempfile
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

import requests

from . import templates, vault as V

ARXIV_API = "https://export.arxiv.org/api/query?id_list={id}"
CVELIST_RAW = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
    "cves/{year}/{bucket}/{cve}.json"
)
ATOM = "{http://www.w3.org/2005/Atom}"

UA = {"User-Agent": "tradeforge/0.1.0 (security research ingestion)"}
TIMEOUT = 30


def _fetch(url: str) -> str:
    resp = requests.get(url, headers=UA, timeout=TIMEOUT)
    if resp.status_code != 200:
        raise SystemExit(
            f"error: fetch failed ({resp.status_code}) for {url} — nothing written"
        )
    return resp.text


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with open(fd, "w") as fh:
        fh.write(content)
    tmp_path = Path(tmp)
    tmp_path.chmod(0o644)
    tmp_path.replace(path)


def fetch_paper(vault_path: Path, arxiv_id: str) -> dict:
    """Fetch an arXiv paper from the API; write P-NNN note + index row."""
    url = ARXIV_API.format(id=arxiv_id)
    raw = _fetch(url)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as e:
        raise SystemExit(f"error: arXiv returned unparseable XML for {arxiv_id}: {e}")
    entry = root.find(f"{ATOM}entry")
    if entry is None:
        raise SystemExit(f"error: arXiv has no entry for {arxiv_id} — nothing written")

    title = (entry.findtext(f"{ATOM}title") or "").strip().replace("\n", " ")
    summary = (entry.findtext(f"{ATOM}summary") or "").strip()
    published = (entry.findtext(f"{ATOM}published") or "")[:10]
    authors = [a.findtext(f"{ATOM}name") for a in entry.findall(f"{ATOM}author")]
    author_line = ", ".join(a for a in authors if a) or "{FILL}"
    clean_id = re.sub(r"v\d+$", "", arxiv_id)
    nnn = V.next_id(vault_path, "P")
    slug = V.slugify(title)
    note_rel = f"Research/inbox/{nnn}_{slug}.md"
    note_path = vault_path / note_rel
    content = templates.PAPER_TEMPLATE.format(
        NNN=nnn.split("-")[1],
        TITLE=title,
        ARXIV=clean_id,
        PUBLISHED=published or "{FILL}",
        AUTHORS=author_line,
        DATE=date.today().isoformat(),
    )
    _atomic_write(note_path, content)


    V.update_index(vault_path, "research", [
        nnn,
        date.today().isoformat(),
        title,
        "{FILL}",
        "{FILL}",
        "Inbox",
        "none",
    ])
    return {
        "note": str(note_path),
        "id": nnn,
        "title": title,
        "arxiv": clean_id,
        "authors": author_line,
        "published": published,
        "summary_head": " ".join(summary.split())[:200],
        "next": "fill {FILL} fields, then: tradeforge triage "
        f"{nnn} --decision promote|append|reference",
    }


def _cve_url(cve_id: str) -> str:
    m = re.match(r"^CVE-(\d{4})-(\d{4,})$", cve_id.upper())
    if not m:
        raise SystemExit(f"error: malformed CVE id: {cve_id} (expected CVE-YYYY-NNNN...)")
    year, num = m.groups()
    bucket = f"{num[:2]}xxx" if len(num) == 4 else f"{num[:3]}xxx"
    return CVELIST_RAW.format(year=year, bucket=bucket, cve=cve_id.upper())


def fetch_advisory(vault_path: Path, cve_or_url: str) -> dict:
    """Fetch a CVE record (or a plain URL) and write an A-NNN advisory note."""
    cve_or_url = cve_or_url.strip()
    is_cve = bool(re.match(r"(?i)^CVE-\d{4}-\d{4,}$", cve_or_url))

    if is_cve:
        cve = cve_or_url.upper()
        raw = _fetch(_cve_url(cve))
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise SystemExit(f"error: CVE record for {cve} is not valid JSON")
        m = data.get("cveMetadata", {})
        descs = data.get("containers", {}).get("cna", {}).get("descriptions", [])
        desc = ""
        for d in descs:
            if d.get("lang", "en").startswith("en"):
                desc = d.get("value", "")
                break
        refs = [
            r.get("url", "") for r in
            data.get("containers", {}).get("cna", {}).get("references", [])
        ][:5]
        title = desc.split(".")[0][:100] if desc else cve
        source = refs[0] if refs else _cve_url(cve)
        pub = (m.get("datePublished") or "")[:10]
    else:
        if not cve_or_url.startswith("http"):
            raise SystemExit(
                f"error: advisory argument must be a CVE id or an http(s) URL, got: {cve_or_url}"
            )
        raw = _fetch(cve_or_url)
        m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
        title = (m.group(1).strip() if m else cve_or_url)[:100]
        desc = ""
        refs = []
        source = cve_or_url
        pub = "{FILL}"
        cve = "{FILL}"

    nnn = V.next_id(vault_path, "A")
    slug = V.slugify(title)
    note_path = vault_path / "Advisories/inbox" / f"{nnn}_{slug}.md"
    content = templates.ADVISORY_TEMPLATE.format(
        NNN=nnn.split("-")[1],
        TITLE=title,
        TYPE="CVE / vendor-advisory" if is_cve else "vendor-advisory",
        CVE=cve,
        PUBLISHED=pub,
        SOURCE=source,
        DATE=date.today().isoformat(),
    )
    _atomic_write(note_path, content)

    V.update_index(vault_path, "advisory", [
        nnn,
        date.today().isoformat(),
        title[:60],
        cve if is_cve else "N/A",
        "{FILL}",
        "{FILL}",
        "Inbox",
    ])
    return {
        "note": str(note_path),
        "id": nnn,
        "title": title,
        "cve": cve,
        "source": source,
        "description_head": desc[:200],
        "references": refs if is_cve else [],
    }
