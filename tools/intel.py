"""Checks, builds, signs and verifies the PlugScope threat intelligence bundle.

    python tools/intel.py check                    validate every source file
    python tools/intel.py build --out dist         build dist/intel.json, sign it when INTEL_SIGNING_KEY is set
    python tools/intel.py verify dist              check dist/intel.json against keys/intel-ed25519.pub
    python tools/intel.py diff OLD NEW             markdown summary of changes between two bundles

Sources: campaigns/*.yml (one campaign with its indicators per file), hashes/plugins.csv, allowlist.yml and
rules/*.yaml. Requires PyYAML; signing and verification also need cryptography.
"""

import argparse
import base64
import csv
import datetime
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FORMAT = 1
SEVERITIES = ("malicious", "suspicious", "pua")
CONFIDENCE = ("high", "medium", "low")
STATUS = ("active", "inactive", "sinkholed", "unknown")
ROLES = ("c2", "dead_drop", "payload_host", "license_server", "token", "artifact", "marker", "stage", "exfiltration")
VERDICTS = ("dangerous", "suspicious")
RULE_SEVERITIES = ("info", "low", "medium", "high", "critical")
RULE_KEYS = {"id", "title", "title_en", "severity", "category", "description", "description_en", "match", "hidden", "kind", "enabled"}
MATCHERS = {"call", "import", "attr", "string", "source", "entropy", "blob", "meta", "parse_error", "event", "all", "any", "not"}
# Services everyone uses: as bare hosts they would flag every plugin that talks to them.
GENERIC_HOSTS = {
    "github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
    "gist.githubusercontent.com", "codeload.github.com", "githubusercontent.com", "gitlab.com", "t.me", "telegram.org",
    "telegram.me", "api.telegram.org", "google.com", "docs.google.com", "drive.google.com", "googleapis.com",
    "pastebin.com", "discord.com", "discordapp.com", "cdn.discordapp.com", "firebaseio.com", "cloudflare.com",
    "workers.dev", "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "dropbox.com", "yandex.ru", "mail.ru",
}
PHONE = re.compile(r"\+\d[\d\s()-]{9,}\d")
TYPES = {
    "domain": re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"),
    "ip": None,
    "url": re.compile(r"^https?://[^\s/]+(/\S*)?$"),
    "url_path": re.compile(r"^/[\w./%-]{4,200}$"),
    "token": re.compile(r"^[A-Za-z0-9_\-+/=]{12,200}$"),
    "string": re.compile(r"^.{8,300}$"),
    "github_account": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"),
    "gdoc_id": re.compile(r"^[A-Za-z0-9_-]{25,80}$"),
    "telegram_channel": re.compile(r"^[A-Za-z][A-Za-z0-9_]{4,31}$"),
    "file_path": re.compile(r"^[\w.\-]+(/[\w.\-]+)+$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}


class Problems(list):
    def add(self, where, message):
        self.append(f"{where}: {message}")


def load_yaml(path, problems):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except Exception as e:
        problems.add(path.relative_to(ROOT), f"cannot parse: {e}")
        return None


def check_date(value, where, problems):
    if value is None:
        return None
    try:
        return datetime.date.fromisoformat(str(value)).isoformat()
    except ValueError:
        problems.add(where, f"bad date {value!r}, use YYYY-MM-DD")
        return None


def check_text(value, where, problems, required=True):
    if not isinstance(value, dict) or not all(isinstance(value.get(k), str) and value.get(k).strip() for k in ("en", "ru")):
        if required:
            problems.add(where, "needs both en and ru texts")
        return {}
    for lang, text in value.items():
        if PHONE.search(text):
            problems.add(where, f"{lang} text contains what looks like a phone number")
    return {"en": value["en"].strip(), "ru": value["ru"].strip()}


def check_indicator(item, where, problems):
    if not isinstance(item, dict):
        problems.add(where, "indicator must be a mapping")
        return None
    kind, value = item.get("type"), item.get("value")
    if kind not in TYPES:
        problems.add(where, f"unknown type {kind!r}; one of {', '.join(TYPES)}")
        return None
    if not isinstance(value, str) or not value.strip():
        problems.add(where, "value is required")
        return None
    value = value.strip()
    if kind in ("domain", "sha256"):
        value = value.lower()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
            if not address.is_global:
                problems.add(where, f"{value} is not a public address")
        except ValueError:
            problems.add(where, f"{value!r} is not an IP address")
    elif not TYPES[kind].match(value):
        problems.add(where, f"{value!r} does not look like a {kind}")
    if kind == "domain" and value in GENERIC_HOSTS:
        problems.add(where, f"{value} is a shared service; use a url, github_account, gdoc_id or telegram_channel indicator")
    if kind == "url":
        host = value.split("/")[2].lower()
        path = value.split(host, 1)[1] if host in value else ""
        if host in GENERIC_HOSTS and len(path.strip("/")) < 3:
            problems.add(where, f"{value} points at a shared service without a specific path")
    if item.get("role") not in ROLES:
        problems.add(where, f"role must be one of {', '.join(ROLES)}")
    if item.get("confidence") not in CONFIDENCE:
        problems.add(where, f"confidence must be one of {', '.join(CONFIDENCE)}")
    if item.get("status", "unknown") not in STATUS:
        problems.add(where, f"status must be one of {', '.join(STATUS)}")
    note = str(item.get("note") or "")
    if PHONE.search(note):
        problems.add(where, "note contains what looks like a phone number")
    unknown = set(item) - {"type", "value", "role", "confidence", "status", "first_seen", "last_seen", "note"}
    if unknown:
        problems.add(where, f"unknown fields {sorted(unknown)}")
    return {"type": kind, "value": value, "role": item.get("role"), "confidence": item.get("confidence"),
            "status": item.get("status", "unknown"), "first_seen": check_date(item.get("first_seen"), where, problems),
            "last_seen": check_date(item.get("last_seen"), where, problems), "note": note or None}


def load_campaigns(problems):
    campaigns, indicators = [], []
    for path in sorted((ROOT / "campaigns").glob("*.yml")):
        where = path.relative_to(ROOT).as_posix()
        data = load_yaml(path, problems)
        if not isinstance(data, dict):
            continue
        cid = data.get("id")
        if cid != path.stem:
            problems.add(where, f"id {cid!r} must match the file name {path.stem!r}")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,40}", str(cid or "")):
            problems.add(where, "id must be lowercase letters, digits, '-' or '_'")
        if data.get("severity") not in SEVERITIES:
            problems.add(where, f"severity must be one of {', '.join(SEVERITIES)}")
        campaign = {
            "id": cid, "name": check_text(data.get("name"), f"{where} name", problems),
            "description": check_text(data.get("description"), f"{where} description", problems),
            "severity": data.get("severity"), "first_seen": check_date(data.get("first_seen"), where, problems),
            "last_seen": check_date(data.get("last_seen"), where, problems),
            "techniques": [str(t) for t in data.get("techniques") or []],
            "references": [str(r) for r in data.get("references") or []],
        }
        unknown = set(data) - {"id", "name", "description", "severity", "first_seen", "last_seen", "techniques", "references", "indicators"}
        if unknown:
            problems.add(where, f"unknown fields {sorted(unknown)}")
        items = data.get("indicators") or []
        if not items:
            problems.add(where, "a campaign needs at least one indicator")
        for i, item in enumerate(items):
            checked = check_indicator(item, f"{where} indicator {i + 1}", problems)
            if checked:
                checked["campaign"] = cid
                indicators.append(checked)
        campaigns.append(campaign)
    seen = {}
    for ind in indicators:
        key = (ind["type"], ind["value"].lower())
        if key in seen:
            problems.add("campaigns", f"{ind['type']} {ind['value']} is listed in both {seen[key]} and {ind['campaign']}")
        seen[key] = ind["campaign"]
    return campaigns, indicators


def load_hashes(campaign_ids, problems):
    path = ROOT / "hashes" / "plugins.csv"
    out, seen = [], set()
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != ["sha256", "verdict", "campaign", "name"]:
            problems.add("hashes/plugins.csv", "header must be sha256,verdict,campaign,name")
            return out
        for n, row in enumerate(reader, start=2):
            where = f"hashes/plugins.csv line {n}"
            sha = (row.get("sha256") or "").strip().lower()
            if not TYPES["sha256"].match(sha):
                problems.add(where, "bad sha256")
            if row.get("verdict") not in VERDICTS:
                problems.add(where, f"verdict must be one of {', '.join(VERDICTS)}")
            if row.get("campaign") and row["campaign"] not in campaign_ids:
                problems.add(where, f"unknown campaign {row['campaign']!r}")
            if sha in seen:
                problems.add(where, "duplicate sha256")
            seen.add(sha)
            out.append({"sha256": sha, "verdict": row.get("verdict"), "campaign": row.get("campaign") or None,
                        "name": (row.get("name") or "").strip()[:120]})
    return out


def load_allowlist(problems):
    data = load_yaml(ROOT / "allowlist.yml", problems) or {}
    hashes, hosts = [], []
    for i, item in enumerate(data.get("hashes") or []):
        where = f"allowlist.yml hashes {i + 1}"
        sha = str((item or {}).get("sha256", "")).lower()
        if not TYPES["sha256"].match(sha):
            problems.add(where, "bad sha256")
        if not (item or {}).get("reason"):
            problems.add(where, "a reason is required")
        hashes.append({"sha256": sha, "name": str(item.get("name") or "")[:120], "reason": str(item.get("reason") or "")[:200]})
    for i, item in enumerate(data.get("hosts") or []):
        where = f"allowlist.yml hosts {i + 1}"
        host = str((item or {}).get("host", "")).lower()
        if not TYPES["domain"].match(host):
            problems.add(where, f"{host!r} is not a host name")
        if host in GENERIC_HOSTS:
            problems.add(where, f"{host} is a shared service and cannot be allowlisted as a whole")
        if not (item or {}).get("reason"):
            problems.add(where, "a reason is required")
        hosts.append({"host": host, "reason": str(item.get("reason") or "")[:200]})
    return {"hashes": hashes, "hosts": hosts}


def check_regexes(node, where, problems):
    """Compiles every regex a rule matcher carries."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("string", "source") and isinstance(value, str):
                try:
                    re.compile(value)
                except re.error as e:
                    problems.add(where, f"bad regex in {key}: {e}")
            elif key in ("where", "not_where") and isinstance(value, dict):
                for field, pattern in value.items():
                    try:
                        re.compile(str(pattern))
                    except re.error as e:
                        problems.add(where, f"bad regex in {key}.{field}: {e}")
            else:
                check_regexes(value, where, problems)
    elif isinstance(node, list):
        for value in node:
            check_regexes(value, where, problems)


def load_rules(problems):
    rules, ids = [], set()
    for path in sorted((ROOT / "rules").glob("*.yaml")):
        where = path.relative_to(ROOT).as_posix()
        data = load_yaml(path, problems) or {}
        for i, rule in enumerate(data.get("rules") or []):
            rwhere = f"{where} rule {i + 1}"
            if not isinstance(rule, dict):
                problems.add(rwhere, "rule must be a mapping")
                continue
            rid = str(rule.get("id", ""))
            if not re.fullmatch(r"intel_[a-z0-9_]{2,60}", rid):
                problems.add(rwhere, "id must look like intel_something")
            if rid in ids:
                problems.add(rwhere, f"duplicate id {rid}")
            ids.add(rid)
            unknown = set(rule) - RULE_KEYS
            if unknown:
                problems.add(rwhere, f"unknown fields {sorted(unknown)}")
            if rule.get("severity") not in RULE_SEVERITIES:
                problems.add(rwhere, f"severity must be one of {', '.join(RULE_SEVERITIES)}")
            if not rule.get("hidden") and not (rule.get("title") and rule.get("title_en")):
                problems.add(rwhere, "visible rules need title and title_en")
            match = rule.get("match")
            if not isinstance(match, dict) or not match or set(match) - MATCHERS:
                problems.add(rwhere, f"match must use only {', '.join(sorted(MATCHERS))}")
            check_regexes(match, rwhere, problems)
            rules.append(rule)
    for rule in rules:
        for key in ("all", "any"):
            for ref in (rule.get("match") or {}).get(key) or []:
                if str(ref).startswith("intel_") and ref not in ids:
                    problems.add(f"rule {rule.get('id')}", f"refers to unknown rule {ref}")
    return rules


def collect():
    problems = Problems()
    campaigns, indicators = load_campaigns(problems)
    ids = {c["id"] for c in campaigns}
    hashes = load_hashes(ids, problems)
    allowlist = load_allowlist(problems)
    rules = load_rules(problems)
    bad = {h["sha256"] for h in hashes}
    for item in allowlist["hashes"]:
        if item["sha256"] in bad:
            problems.add("allowlist.yml", f"{item['sha256']} is also listed as {next(h['verdict'] for h in hashes if h['sha256'] == item['sha256'])}")
    hosts = {h["host"] for h in allowlist["hosts"]}
    for ind in indicators:
        if ind["type"] == "domain" and (ind["value"] in hosts or any(ind["value"].endswith("." + h) for h in hosts)):
            problems.add("allowlist.yml", f"{ind['value']} is an indicator of {ind['campaign']}")
    bundle = {"format": FORMAT, "campaigns": campaigns, "indicators": indicators, "hashes": hashes, "allowlist": allowlist,
              "rules": rules}
    return bundle, problems


def cmd_check(_args):
    bundle, problems = collect()
    if problems:
        print("Problems found:")
        for p in problems:
            print(" -", p)
        return 1
    print(f"OK: {len(bundle['campaigns'])} campaigns, {len(bundle['indicators'])} indicators, {len(bundle['hashes'])} hashes, "
          f"{len(bundle['allowlist']['hashes'])} allowlisted hashes, {len(bundle['rules'])} rules")
    return 0


def public_key():
    return base64.b64decode((ROOT / "keys" / "intel-ed25519.pub").read_text().strip())


def cmd_build(args):
    bundle, problems = collect()
    if problems:
        cmd_check(args)
        return 1
    now = datetime.datetime.now(datetime.timezone.utc)
    bundle["version"] = int(args.version or now.strftime("%Y%m%d%H%M%S"))
    bundle["generated"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    (out / "intel.json").write_bytes(data)
    index = {"format": FORMAT, "version": bundle["version"], "generated": bundle["generated"], "size": len(data),
             "sha256": hashlib.sha256(data).hexdigest(), "key_id": hashlib.sha256(public_key()).hexdigest()[:16],
             "counts": {k: len(bundle[k]) for k in ("campaigns", "indicators", "hashes", "rules")}}
    key = os.environ.get("INTEL_SIGNING_KEY", "").strip()
    if key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        signer = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key))
        if signer.public_key().public_bytes_raw() != public_key():
            print("INTEL_SIGNING_KEY does not match keys/intel-ed25519.pub")
            return 1
        signature = base64.b64encode(signer.sign(data)).decode()
        (out / "intel.json.sig").write_text(signature)
        index["signature"] = signature
    elif args.require_signature:
        print("INTEL_SIGNING_KEY is not set")
        return 1
    (out / "index.json").write_text(json.dumps(index, indent=1))
    print(f"built version {bundle['version']}: {index['counts']}, {'signed' if key else 'unsigned'}")
    return 0


def cmd_verify(args):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    folder = Path(args.folder)
    data = (folder / "intel.json").read_bytes()
    signature = base64.b64decode((folder / "intel.json.sig").read_text().strip())
    Ed25519PublicKey.from_public_bytes(public_key()).verify(signature, data)
    print("signature OK")
    return 0


def cmd_diff(args):
    def load(path):
        empty = {"indicators": [], "hashes": [], "rules": [], "allowlist": {"hashes": [], "hosts": []}, "campaigns": []}
        try:
            data = json.loads(Path(path).read_bytes())
        except Exception:
            return empty
        # The first publication compares against nothing: fill whatever the old file lacks.
        merged = {**empty, **(data if isinstance(data, dict) else {})}
        merged["allowlist"] = {**empty["allowlist"], **(merged.get("allowlist") or {})}
        return merged

    old, new = load(args.old), load(args.new)
    lines = ["### Database changes", ""]

    def section(title, before, after):
        added, removed = sorted(after - before), sorted(before - after)
        if added or removed:
            lines.append(f"**{title}**: +{len(added)} / -{len(removed)}")
            lines.extend(f"- added `{x}`" for x in added[:50])
            lines.extend(f"- removed `{x}`" for x in removed[:50])
            lines.append("")

    section("Campaigns", {c["id"] for c in old["campaigns"]}, {c["id"] for c in new["campaigns"]})
    section("Indicators", {f"{i['campaign']}: {i['type']} {i['value']}" for i in old["indicators"]},
            {f"{i['campaign']}: {i['type']} {i['value']}" for i in new["indicators"]})
    section("Hashes", {f"{h['sha256'][:16]} {h['verdict']}" for h in old["hashes"]}, {f"{h['sha256'][:16]} {h['verdict']}" for h in new["hashes"]})
    section("Allowlisted hashes (maintainer review)", {h["sha256"][:16] for h in old["allowlist"]["hashes"]},
            {h["sha256"][:16] for h in new["allowlist"]["hashes"]})
    section("Allowlisted hosts (maintainer review)", {h["host"] for h in old["allowlist"]["hosts"]}, {h["host"] for h in new["allowlist"]["hosts"]})
    section("Rules (maintainer review)", {r["id"] for r in old["rules"]}, {r["id"] for r in new["rules"]})
    if len(lines) == 2:
        lines.append("No changes.")
    print("\n".join(lines))
    return 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    b = sub.add_parser("build")
    b.add_argument("--out", default="dist")
    b.add_argument("--version")
    b.add_argument("--require-signature", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("folder")
    d = sub.add_parser("diff")
    d.add_argument("old")
    d.add_argument("new")
    args = parser.parse_args()
    return {"check": cmd_check, "build": cmd_build, "verify": cmd_verify, "diff": cmd_diff}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
