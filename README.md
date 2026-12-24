# modsec-summary

A small, dependency-free command-line tool that produces a readable summary of a
[ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) audit log
(native / serial format). Inspired by
[molu8bits/modsecurity-parser](https://github.com/molu8bits/modsecurity-parser),
but focused on a quick terminal overview rather than charts and spreadsheets.

## Install

```bash
pip install .
# or, for development:
pip install -e .

# with terminal charts (adds the plotext dependency):
pip install '.[charts]'

# into path with uv
uv tool install git+https://github.com/jamespo/modsecurity-summary.git
```

This installs a `modsec-summary` console script. Python 3.8+ is required. The
core tool has no third-party dependencies; the optional `charts` extra pulls in
[plotext](https://github.com/piccolomo/plotext) to draw charts as text in the
terminal.

## Usage

```bash
modsec-summary /var/log/modsec_audit.log

# top 20 entries per category
modsec-summary -n 20 modsec_audit.log

# machine-readable output
modsec-summary --json modsec_audit.log

# text charts drawn in the terminal (requires the 'charts' extra)
modsec-summary --charts modsec_audit.log

# read from stdin (e.g. over ssh / from a pipe)
ssh web01 cat /var/log/modsec_audit.log | modsec-summary -
```

### Options

| Option | Description |
| ------ | ----------- |
| `-n`, `--top N` | Show the top *N* entries in each category (default: 10). |
| `-j`, `--json` | Emit the summary as JSON instead of a text report. |
| `-c`, `--charts` | Draw text charts in the terminal (needs the `charts` extra). |
| `--no-color` | Disable ANSI colour in the text report. |
| `--version` | Print the version and exit. |

Colour is enabled automatically when writing to a terminal and disabled when the
output is piped or redirected.

## What it reports

* Transaction count, how many triggered rules, and how many were blocked (HTTP 403)
* Time range covered by the log
* Rule severities (WARNING / CRITICAL / …)
* Top triggered rules, with their IDs and messages
* Response status codes
* Top source IPs and countries (from `GEOIP_COUNTRY_NAME`)
* Top target hosts and request URIs
* Request methods
* Top OWASP CRS attack tags

## Using it as a library

```python
from modsec_summary import parse_file
from modsec_summary.summary import build_summary, to_dict

summary = build_summary(parse_file("modsec_audit.log"))
print(to_dict(summary, top=5))
```

## Log format

The parser understands the native ModSecurity audit log layout, where each
transaction is a series of sections delimited by `--<id>-<LETTER>--` boundaries
(`A` header, `B` request headers, `F` response headers, `H` trailer with the
rule-match `Message:` lines, and so on).

## License

MIT
