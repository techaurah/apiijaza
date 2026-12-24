# ApiIjaza

Permission and rate-limit preflight for generated API clients, by [TechAura](https://techaurah.com).

Ijaza means permission. Agents can now turn a website into a typed API client in minutes. The client is the easy part. The questions that decide whether running it is fair to the site usually never get written down: Do you own the site, have written permission, or is this public data? Did anyone read the terms and robots.txt? How fast will it call, when does it stop, and who does the site owner contact?

ApiIjaza audits a small JSON plan that answers those questions, before the client runs. It is read-only, standard library only, and makes no network calls. It never contacts the site and never prints secret values it finds.

## What it checks

- Permission basis: `own_site`, `written_permission`, `public_data` or `official_api`. Public data never justifies write methods, and DELETE against a site you do not own is a hard stop.
- Terms checked date, flagged when missing or older than 180 days, and whether robots.txt was checked for the paths you call.
- Rate limit per minute, a per-run request or page cap, backoff on 429, and stop conditions. A 403 or 429 is the site saying stop, not an obstacle to work around.
- Honest identification: a user agent naming your client. Browser impersonation is flagged as high severity.
- Write approval: write methods need a human approval step.
- Credential handling: secrets come from environment variables or official keys, never from the plan or generated code. Secret-looking values in the plan are flagged, never echoed.
- Personal data fields and retention days, with fields like passwords and national IDs blocked outright for unofficial clients.

Every report ends with a plain Roman Urdu summary, so a small business owner can read the verdict without developer English.

## Quick start

```bash
python apiijaza.py examples/plan.json
python apiijaza.py examples/unsafe-plan.json --fail-on high
python apiijaza.py examples/plan.json --json
```

Exit code is 1 when `--fail-on` is set and a finding at or above that severity exists, so it can gate CI or an agent workflow before a generated client is run or shared.

## Plan format

See `examples/plan.json`. Fields: `site`, `purpose`, `permission_basis`, `terms_checked_on`, `robots_checked`, `rate_limit_per_minute`, `max_requests` or `max_pages`, `backoff_on_429`, `stop_on_status`, `user_agent`, `contact`, `methods`, `writes_enabled`, `write_approval`, `auth` with `source` of `env`, `none` or `official_key`, `personal_data_fields`, `retention_days`, `cache`.

## Honest limits

ApiIjaza checks that the plan says the right things. It cannot verify that permission is real, that terms actually allow your use, or that the client obeys the plan at runtime. Read the terms yourself, prefer an official API when one exists, and stop when a site asks you to stop. This tool is not legal advice.

## Why this exists

Built after studying trending agent tooling that generates API clients from captured traffic, including [kalil0321/reverse-api-engineer](https://github.com/kalil0321/reverse-api-engineer) (MIT), which already does isolated runs and secret scanning well. The gap ApiIjaza fills is the permission receipt around the generated client: basis, terms, robots, rate, stop rules and contact, in one auditable file. Original TechAura code, no copied implementation.

## Development

```bash
python -m unittest -v
```

Python 3.10 or newer, no dependencies. CI runs Ubuntu and Windows on Python 3.10 and 3.12.

## License

MIT. See LICENSE.
