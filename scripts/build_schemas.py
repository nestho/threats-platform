#!/usr/bin/env python3
"""
Generate machine-readable JSON Schema for every published feed.

Why this exists as a *generated* artefact
-----------------------------------------
`scripts/validate_feeds.py` is the contract: its `CONTRACT` table is what the CI
gate enforces and what `--print-contract` renders into `docs/CONTRACT.md`. Until
now the only way to check a feed against that contract was to run this
repository's Python, which puts the strongest claim threats.top makes -- that
every record is checked before publication -- out of reach of anyone consuming
the data from another language, a browser, or a pipeline that cannot vendor this
code.

So the schemas are emitted from the same imported tables the gate reads. They are
not a second description that can disagree; they are the existing description in
a form a stranger can use. `tests/test_build_schemas.py` fails if the committed
schemas differ from a fresh generation, and fails if any published record or
envelope key is undeclared -- which is how the `ecosystem` field on GitHub
advisories was found: it had been published for months without being in the
contract, and nothing noticed because the gate only checks that declared fields
are present, never that undeclared fields are meant to be there.

Strictness is the point
-----------------------
`additionalProperties` is false everywhere. That is deliberately tighter than the
gate, and it is a feature rather than an incompatibility: adding a field to a
published feed now requires declaring it here, which means the contract changes
in the same pull request as the data that satisfies it -- the same coupling the
`Feed data` check already enforces for shapes. A schema that permits anything a
producer might write is documentation of nothing.

Two rules the gate enforces that JSON Schema cannot express, and which are
therefore listed in each schema's `x-gate-only` so a consumer is never misled
into thinking a passing schema means a passing publication:

  * cross-field arithmetic -- `domain_count` must equal `len(domains)`, a CVE
    with a score must name the CVSS version it came from;
  * the defanged-indicator rule, which is a statement about intent (a live
    phishing URL must never be published) rather than about syntax.
"""
import argparse
import json
import re
import sys
from pathlib import Path

from feed_io import write_json
from validate_feeds import CONTRACT, EXPECTED_SCHEMA_VERSION, FEED_SPECS, PRIVATE_FIELDS

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_DIR = Path("data/schema")

ISO_DATETIME = r"^([0-9]{4})-(1[0-2]|0[1-9])-(3[01]|[12][0-9]|0[1-9])T(2[0-3]|[01][0-9]):[0-5][0-9]:[0-5][0-9]Z$"
ISO_DATE = r"^([0-9]{4})-(1[0-2]|0[1-9])-(3[01]|[12][0-9]|0[1-9])$"
# The gate requires an http(s) scheme and a non-empty authority; format: uri
# alone would accept ftp:// or a bare "http://".
URL = r"^https?://[^\s/?#]+[^\s]*$"
DEFANGED_URL = r"^hxxps?://[^\s/?#]+[^\s]*$"

# Envelope keys that are specific to one feed: counts, catalog totals, and
# observation windows. Declared here rather than in CONTRACT because they are not
# shared vocabulary -- a total that means something different per feed is not the
# same field twice -- but a published key that is declared nowhere is a contract
# hole, and the completeness test treats these as the whole allowed set.
ENVELOPE_EXTRAS = {
    "advisories.json": {"total": "int"},
    "cert_eu.json": {"total": "int"},
    "cves.json": {},
    "cves_headline.json": {
        "total": "int",
        "recent_total": "int",
        "kev_total": "int",
        "kev_catalog_total": "int",
    },
    "domains.json": {
        "total_programs": "int",
        "total_unique_domains": "int",
        "platforms": "list[str]",
        "platform_warnings": "list[str] | null",
        "programs_without_domains": "int",
    },
    "epss.json": {"total": "int"},
    "exploitdb.json": {"total": "int"},
    "ghsa.json": {"total": "int"},
    "iocs.json": {"total": "int", "generated_at": "iso_datetime"},
    "live.json": {
        "window_hours": "int",
        "attribution": "object",
        "coverage": "object",
    },
    "phishing.json": {"total": "int"},
    "radar.json": {
        "total": "int",
        "window_hours": "int",
        "observed_from": "iso_datetime",
        "observed_to": "iso_datetime",
        "confidence_level": "nullable_int",
    },
    "ransomware.json": {"total": "int"},
    "wiz.json": {"total": "int", "cadence": "str"},
}

# Keys that sit beside a record list inside a nested section. cves.json reports
# how far back it looked and how many items the upstream offered versus how many
# landed here, which is the evidence behind the NVD completeness rule -- so a
# consumer can check that arithmetic without checking it in Python.
SECTION_EXTRAS = {
    ("cves.json", ("recent",)): {
        "lookback_days": "int",
        "total": "int",
        "items_parsed": "int",
        "items_available": "int",
        "normalisation_failures": "list[dict]",
    },
    ("cves.json", ("actively_exploited",)): {
        "lookback_days": "int",
        "total": "int",
        "catalog_total": "int",
    },
}

# Record fields that one feed publishes and its siblings do not. Keyed by
# (record_type, feed) so the strictness above stays strict where it can.
CONTEXTUAL_RECORD_FIELDS = {
    ("advisory", "ghsa.json"): {
        "ecosystem": "nullable_str -- npm, PyPI, Maven, Go, Rust and others as "
                     "GitHub publishes them; null when the advisory has no package",
    },
}

# Constraints the gate enforces that a schema cannot state.
GATE_ONLY = [
    "Cross-field arithmetic is checked by scripts/validate_feeds.py and is not expressible here: "
    "domain_count must equal len(domains), and a CVE with a score must name its cvss_version.",
    "Published phishing and ransomware indicators must be defanged (hxxp...) so a reader cannot "
    "click through to a live host; the schema permits the syntax either way.",
    "Feed completeness is checked against the previous commit: a feed that empties or loses more "
    "than half its items fails even though every remaining record is well-formed.",
]

ENUM_PATTERN = re.compile(r"^one of (\[.*\])$")


def _enum_members(annotation):
    """Recover the member list the contract renders from a Python set."""
    match = ENUM_PATTERN.match(annotation.strip())
    if not match:
        raise ValueError(f"unparseable enum annotation: {annotation!r}")
    return json.loads(match.group(1).replace("'", '"'))


def _scalar(token):
    """One type token from the CONTRACT vocabulary -> a JSON Schema fragment."""
    if token == "str":
        return {"type": "string"}
    if token == "int":
        return {"type": "integer"}
    if token == "float":
        return {"type": "number"}
    if token == "bool":
        return {"type": "boolean"}
    if token == "object":
        return {"type": "object"}
    if token == "iso_datetime":
        return {"type": "string", "pattern": ISO_DATETIME}
    if token == "iso_date":
        return {"type": "string", "pattern": ISO_DATE}
    if token == "url":
        # No `format`. ajv only enforces `format: uri` with the ajv-formats
        # plugin installed, and strict mode rejects an unknown format outright,
        # so declaring it would either be a no-op or a compile error. The pattern
        # below is what the gate actually checks -- an http(s) scheme and a
        # non-empty authority -- and it travels with the schema.
        return {"type": "string", "pattern": URL}
    if token == "defanged_url":
        return {"type": "string", "pattern": DEFANGED_URL}
    if token == "list[str]":
        return {"type": "array", "items": {"type": "string"}}
    if token == "list[dict]":
        return {"type": "array", "items": {"type": "object"}}
    if token.startswith("dict[str, int]"):
        return {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}}
    if token == "str | list[str]":
        return {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}
    if token == "list[str] | null":
        return {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]}
    if token == "enum":
        return None  # handled by the caller, which has the annotation
    raise ValueError(f"unhandled type token in CONTRACT: {token!r}")


def field_schema(spec):
    """Translate one CONTRACT value into a schema fragment.

    The head token carries the type and the annotation carries the enum members,
    so an unrecognised token raises rather than silently emitting a permissive
    fragment. A schema that quietly stops constraining is worse than no schema.
    """
    head, _sep, annotation = spec.partition(" -- ")
    token = head.strip()
    nullable = token.startswith("nullable_")
    base_token = token[len("nullable_"):] if nullable else token

    if base_token == "enum":
        fragment = {"enum": _enum_members(annotation or token)}
    else:
        fragment = _scalar(base_token)
        if fragment is None:
            raise ValueError(f"no schema for token {token!r}")

    if nullable:
        return {"anyOf": [fragment, {"type": "null"}]}
    return fragment


def record_properties(record_type, feed):
    declared = {}
    for field, spec in CONTRACT[record_type].items():
        declared[field] = dict(field_schema(spec))
        declared[field]["description"] = spec
    optional = {}
    for key, fields in CONTEXTUAL_RECORD_FIELDS.items():
        if key == (record_type, feed):
            for field, spec in fields.items():
                optional[field] = dict(field_schema(spec))
                optional[field]["description"] = spec
    return declared, optional


# `additionalProperties: false` already makes every tenant field impossible: the
# gate's private-field list is a subset of "not declared in the contract", so a
# separate clause would state a rule the schema already enforces. An earlier draft
# expressed it as `not: {anyOf: [{required: [...]}]}`, which ajv strict rejects --
# `required` may not name a property the schema does not define. The list is
# published in index.json instead, where it is data a reader can act on rather
# than a keyword a validator must be told to tolerate.


def envelope_schema(feed):
    required = list(CONTRACT["envelope"])
    properties = {}
    for field, spec in CONTRACT["envelope"].items():
        fragment = dict(field_schema(spec))
        fragment["description"] = spec
        properties[field] = fragment
    for field, spec in CONTRACT["envelope_optional"].items():
        fragment = dict(field_schema(spec))
        fragment["description"] = spec
        properties[field] = fragment
    for field, token in ENVELOPE_EXTRAS.get(feed, {}).items():
        fragment = dict(field_schema(token))
        fragment["description"] = f"{token} -- published only by {feed}"
        properties[field] = fragment
    return {
        "type": "object",
        "required": required,
        "properties": properties,
        "additionalProperties": False,
    }


def feed_schema(feed):
    _kind, sections = FEED_SPECS[feed]
    payload = envelope_schema(feed)
    properties = dict(payload["properties"])

    for list_path, record_type, _section in sections:
        declared, optional = record_properties(record_type, feed)
        list_node = {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": sorted(declared),
                "properties": {**declared, **optional},
                "additionalProperties": False,
            },
        }
        # Walk the container path (cves.json nests its lists one level down).
        # `container` is kept distinct from `list_node`: assigning the container
        # into its own properties is a self-reference that json.dump rejects only
        # at write time, far from the mistake.
        target = properties
        for step in list_path[:-1]:
            container = target.setdefault(step, {"type": "object", "properties": {},
                                                 "additionalProperties": False})
            for field, token in SECTION_EXTRAS.get((feed, list_path[:-1]), {}).items():
                fragment = dict(field_schema(token))
                fragment["description"] = f"{token} -- section metadata published by {feed}"
                container["properties"].setdefault(field, fragment)
            target = container["properties"]
        target[list_path[-1]] = list_node

    payload["properties"] = properties
    schema = {
        "$schema": SCHEMA_DIALECT,
        "$id": f"https://threats.top/data/schema/{feed.removesuffix('.json')}.schema.json",
        "title": f"threats.top {feed}",
        "description": (
            f"Published shape of https://threats.top/data/{feed}. Generated from the same "
            "CONTRACT table that scripts/validate_feeds.py enforces; do not edit by hand. "
            "A schema that passes is necessary but not sufficient for publication: "
            "constraints JSON Schema cannot express are listed for this file in "
            "https://threats.top/data/schema/index.json under gateOnly. Only the keywords "
            "of this dialect appear here, so the document compiles under a strict "
            "validator with no custom configuration."
        ),
        **payload,
    }
    return schema


def status_schema():
    declared, _optional = record_properties("status_source", "status.json")
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://threats.top/data/schema/status.schema.json",
        "title": "threats.top data/status.json",
        "description": (
            "Published shape of https://threats.top/data/status.json. Generated from the "
            "same CONTRACT table the gate enforces; do not edit by hand. `stale`, `overall` "
            "and `age_minutes` describe the instant this file was written -- consumers must "
            "re-derive freshness against their own clock, which is what threats.top does in "
            "the browser. See gateOnly for this file in data/schema/index.json."
        ),
        "type": "object",
        "required": ["schema_version", "generated_at", "snapshot_id", "fresh_until",
                     "overall", "sources"],
        "properties": {
            "schema_version": {"type": "integer"},
            "generated_at": {"type": "string", "pattern": ISO_DATETIME},
            "snapshot_id": {"type": "string", "pattern": "^sha256:[0-9a-f]{32}$"},
            "fresh_until": {"anyOf": [{"type": "string", "pattern": ISO_DATETIME},
                                      {"type": "null"}]},
            "overall": {"enum": ["ok", "degraded", "outage"]},
            "sources": {"type": "array", "minItems": 1, "items": {
                "type": "object",
                "required": sorted(declared),
                "properties": declared,
                "additionalProperties": False,
            }},
        },
        "additionalProperties": False,
    }


STATUS_GATE_ONLY = GATE_ONLY + [
    "The `stale`, `overall` and `age_minutes` values are decided when this file is "
    "written and are frozen after that. The site re-derives them against the reader's "
    "clock in assets/app.js; a consumer must do the same rather than trusting them.",
    "status.json is cross-checked against every feed it describes: item counts and "
    "`updated_at` must agree, and `overall` must follow from the sources.",
]


def index_document(files):
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://threats.top/data/schema/index.json",
        "title": "threats.top machine-readable contract",
        "description": (
            "One entry per published file. Each schema is generated from the CONTRACT table "
            "that scripts/validate_feeds.py enforces, so it cannot drift from the gate. "
            "Metadata that is not a JSON Schema keyword lives here rather than in the schema "
            "documents, so every schema compiles under a strict validator without the reader "
            "having to register custom keywords."
        ),
        "source": "scripts/build_schemas.py",
        "dialect": SCHEMA_DIALECT,
        "privateFields": sorted(PRIVATE_FIELDS),
        "privateFieldsNote": (
            "These fields belong to subscription tenants and must never appear in a published "
            "file. No schema declares them, so additionalProperties: false already rejects "
            "them; they are listed here so a consumer can name the rule rather than infer it."
        ),
        "files": files,
    }


def build():
    """Every schema this repo publishes, keyed by output filename."""
    files = []
    for feed in sorted(FEED_SPECS):
        _kind, sections = FEED_SPECS[feed]
        files.append({
            "feed": feed,
            "schema": f"{feed.removesuffix('.json')}.schema.json",
            "endpoint": f"https://threats.top/data/{feed}",
            "schemaVersion": EXPECTED_SCHEMA_VERSION[feed],
            "envelopeKind": FEED_SPECS[feed][0],
            "recordTypes": sorted({record_type for _path, record_type, _key in sections}),
            "gateOnly": GATE_ONLY,
        })
    files.append({
        "feed": "status.json",
        "schema": "status.schema.json",
        "endpoint": "https://threats.top/data/status.json",
        "schemaVersion": 1,
        "envelopeKind": "status",
        "recordTypes": ["status_source"],
        "gateOnly": STATUS_GATE_ONLY,
    })

    out = {"index.json": index_document(files)}
    for feed in sorted(FEED_SPECS):
        out[f"{feed.removesuffix('.json')}.schema.json"] = feed_schema(feed)
    out["status.schema.json"] = status_schema()
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail if the committed schemas differ from a fresh generation")
    args = parser.parse_args()

    # SCHEMA_DIR is a module constant, not a flag. There is exactly one place
    # these belong -- they are served from the same origin as the feeds they
    # describe, and index.json and the Feed data job both resolve them by that
    # path -- so a caller-supplied destination would only add a filesystem path
    # controlled by a command line.
    outdir = SCHEMA_DIR
    generated = build()

    if args.check:
        stale = []
        for name, document in sorted(generated.items()):
            path = outdir / name
            try:
                on_disk = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                stale.append(f"{name} (missing or unreadable)")
                continue
            if on_disk != document:
                stale.append(name)
        missing = sorted(set(outdir.glob("*.json")) -
                         {outdir / name for name in generated})
        if stale or missing:
            print("::error::data/schema is out of step with the contract. "
                  "Run: python3 scripts/build_schemas.py", file=sys.stderr)
            for name in stale:
                print(f"  differs: {name}", file=sys.stderr)
            for path in missing:
                print(f"  undeclared file published: {path.name}", file=sys.stderr)
            return 1
        print(f"{len(generated)} schemas match the contract.")
        return 0

    outdir.mkdir(parents=True, exist_ok=True)
    for name, document in generated.items():
        write_json(outdir / name, document)
    print(f"Wrote {len(generated)} schemas to {outdir}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
