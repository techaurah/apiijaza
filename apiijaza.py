#!/usr/bin/env python3
"""ApiIjaza: permission and rate-limit preflight for generated API clients.

Read-only, stdlib only, no network. It audits a JSON plan describing a
client built from a website's own endpoints (by hand or by an agent) and
checks the things that decide whether running it is fair to the site:
permission basis, terms and robots checks, rate limits, stop conditions,
honest identification, write approval, credential handling, and personal
data retention. It never contacts the site and never echoes secret values.
"""
import argparse
import datetime
import json
import re
import sys

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
VALID_BASES = {"own_site", "written_permission", "public_data", "official_api"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SENSITIVE_FIELDS = {"password", "ssn", "national_id", "credit_card", "cvv", "otp", "session_cookie"}
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"Bearer\s+[A-Za-z0-9._-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def finding(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def audit(plan, today=None):
    today = today or datetime.date.today()
    findings = []
    if not isinstance(plan, dict):
        return [finding("high", "plan_not_object", "Plan must be a JSON object.")]

    if not plan.get("site"):
        findings.append(finding("high", "site_missing", "Name the site this client talks to."))
    if not plan.get("purpose"):
        findings.append(finding("medium", "purpose_missing", "State the purpose in one plain sentence."))

    basis = plan.get("permission_basis")
    if basis not in VALID_BASES:
        findings.append(finding(
            "high", "permission_basis_missing",
            "Set permission_basis to own_site, written_permission, public_data or official_api. "
            "If none of those is true, do not run the client."))
    methods = [str(m).upper() for m in plan.get("methods", ["GET"])]
    writes = [m for m in methods if m in WRITE_METHODS]
    if basis == "public_data" and writes:
        findings.append(finding(
            "high", "public_data_writes",
            "A public_data basis covers reading public pages, not write methods: " + ", ".join(writes)))
    if (writes or plan.get("writes_enabled")) and not plan.get("write_approval"):
        findings.append(finding(
            "high", "writes_without_approval",
            "Write methods need write_approval true, meaning a human approves each write or batch."))
    if "DELETE" in methods and basis not in {"own_site", "official_api"}:
        findings.append(finding(
            "high", "delete_without_ownership",
            "DELETE against a site you do not own or have no official API for is a hard stop."))

    checked = plan.get("terms_checked_on")
    if not checked:
        findings.append(finding(
            "medium", "terms_not_checked",
            "Record terms_checked_on (YYYY-MM-DD) after reading the site terms yourself."))
    else:
        try:
            checked_date = datetime.date.fromisoformat(str(checked))
            age = (today - checked_date).days
            if age < 0:
                findings.append(finding("medium", "terms_date_future", "terms_checked_on is in the future."))
            elif age > 180:
                findings.append(finding(
                    "medium", "terms_check_stale",
                    f"Terms were checked {age} days ago. Re-read them before running again."))
        except ValueError:
            findings.append(finding("medium", "terms_date_invalid", "terms_checked_on must be YYYY-MM-DD."))
    if plan.get("robots_checked") is not True:
        findings.append(finding(
            "medium", "robots_not_checked",
            "Set robots_checked true only after reading robots.txt for the paths you will call."))

    rate = plan.get("rate_limit_per_minute")
    if not isinstance(rate, (int, float)) or rate <= 0:
        findings.append(finding(
            "high", "rate_limit_missing",
            "Set rate_limit_per_minute. An unbounded generated client can hammer a small site."))
    elif rate > 120:
        findings.append(finding("high", "rate_limit_high", f"{rate}/min is aggressive for an unofficial client."))
    elif rate > 30:
        findings.append(finding("medium", "rate_limit_warm", f"{rate}/min is fast. Justify it or slow down."))
    if not plan.get("max_requests") and not plan.get("max_pages"):
        findings.append(finding(
            "medium", "no_run_cap",
            "Set max_requests or max_pages so one run cannot paginate forever."))
    elif isinstance(plan.get("max_requests"), (int, float)) and plan["max_requests"] > 10000:
        findings.append(finding("medium", "run_cap_huge", "max_requests above 10000 needs a written reason."))
    if plan.get("backoff_on_429") is not True:
        findings.append(finding(
            "medium", "no_429_backoff",
            "Set backoff_on_429 true and honour Retry-After instead of retrying straight away."))
    stop = {int(s) for s in plan.get("stop_on_status", []) if str(s).isdigit()}
    missing_stop = [s for s in (403, 429) if s not in stop]
    if missing_stop:
        findings.append(finding(
            "medium", "stop_conditions_missing",
            "stop_on_status should include " + " and ".join(str(s) for s in missing_stop) +
            ". A 403 or 429 is the site saying stop, not an obstacle to work around."))

    ua = str(plan.get("user_agent", ""))
    if not ua:
        findings.append(finding(
            "medium", "user_agent_missing",
            "Send an honest user_agent naming your client, for example MyClient/1.0 (+contact URL)."))
    elif "mozilla" in ua.lower() or "chrome/" in ua.lower() or "safari" in ua.lower():
        findings.append(finding(
            "high", "user_agent_impersonation",
            "The user_agent imitates a browser. Identify your client honestly instead."))
    if not plan.get("contact"):
        findings.append(finding(
            "low", "contact_missing",
            "Add a contact URL or email so the site owner can reach you before blocking you."))

    auth = plan.get("auth") or {}
    if isinstance(auth, dict) and auth.get("source") not in (None, "env", "none", "official_key"):
        findings.append(finding(
            "high", "auth_source_unsafe",
            "Credentials must come from an environment variable or an official key, never from the plan or code."))
    if any(SECRET_RE.search(s) for s in _strings(plan)):
        findings.append(finding(
            "high", "secret_in_plan",
            "A secret-looking value is inside the plan. Remove it, rotate it, and load it from the environment. The value is not shown here."))

    fields = [str(f).lower() for f in plan.get("personal_data_fields", [])]
    bad = [f for f in fields if f in SENSITIVE_FIELDS]
    if bad:
        findings.append(finding(
            "high", "sensitive_fields_collected",
            "Never collect these through an unofficial client: " + ", ".join(sorted(bad))))
    if fields:
        retention = plan.get("retention_days")
        if not isinstance(retention, (int, float)) or retention <= 0:
            findings.append(finding(
                "medium", "retention_missing",
                "Personal data fields are listed but retention_days is not set. Decide when you delete them."))
        elif retention > 90:
            findings.append(finding(
                "medium", "retention_long",
                f"Keeping personal data {retention} days needs a clear reason and a deletion step."))
    if plan.get("cache") is False:
        findings.append(finding(
            "low", "cache_off",
            "Caching responses you already fetched is kinder to the site than refetching them."))
    return findings


def summarise(findings):
    counts = {"high": 0, "medium": 0, "low": 0}
    for item in findings:
        counts[item["severity"]] += 1
    verdict = "block" if counts["high"] else "review" if counts["medium"] else "pass"
    return counts, verdict


def roman_urdu(counts, verdict):
    if verdict == "pass":
        return "Ijaza saaf hai: permission, rate limit aur stop rules sab likhe hue hain. Client chal sakta hai, had mein reh kar."
    if verdict == "review":
        return (f"Ruko, pehle theek karo: {counts['medium']} darmiyani aur {counts['low']} chhoti kamiyan hain. "
                "Terms, robots aur rate limit wali baatein plan mein saaf likho, phir chalao.")
    return (f"Mat chalao: {counts['high']} bari kamiyan hain. Permission ya rate limit saaf nahi, "
            "ya write bina approval ke hai. Pehle ijaza aur had tay karo, phir client banao.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Permission and rate-limit preflight for generated API clients.")
    parser.add_argument("plan", help="Path to the plan JSON file")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"], default=None,
                        help="Exit 1 when a finding at or above this severity exists")
    parser.add_argument("--today", default=None, help="Override today (YYYY-MM-DD), mainly for tests")
    args = parser.parse_args(argv)
    with open(args.plan, encoding="utf-8") as handle:
        plan = json.load(handle)
    today = datetime.date.fromisoformat(args.today) if args.today else None
    findings = audit(plan, today=today)
    counts, verdict = summarise(findings)
    report = {
        "tool": "apiijaza",
        "site": plan.get("site") if isinstance(plan, dict) else None,
        "verdict": verdict,
        "counts": counts,
        "findings": findings,
        "roman_urdu": roman_urdu(counts, verdict),
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"ApiIjaza verdict: {verdict} "
              f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']})")
        for item in findings:
            print(f"- [{item['severity']}] {item['code']}: {item['message']}")
        print(report["roman_urdu"])
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[item["severity"]] >= threshold for item in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
