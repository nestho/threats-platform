"""
Does the published data actually satisfy the schemas we publish?

These tests exist because a generated schema is only trustworthy if something
checks it against reality. Two failure modes are in scope, and both are silent:

  * **Under-declaration.** A collector starts publishing a field, the contract
    never mentions it, and the schema quietly omits it. This already happened:
    `ghsa.json` has published `ecosystem` on all 100 records for months while
    `advisory` never listed it. The gate could not catch that -- it checks that
    declared fields are *present*, never that undeclared fields are *absent*.
  * **Drift.** Someone edits `data/schema/*.json` by hand, or changes CONTRACT
    without regenerating, and the published contract stops describing the gate.

The validator below implements the subset of JSON Schema these schemas use. It
is deliberately small and lives in a test, so the repository keeps its zero
runtime dependencies: consumers who want a full implementation point at the
`$schema` dialect every emitted file declares.
"""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import build_schemas
import validate_feeds

DATA_DIR = Path("data")
SCHEMA_DIR = DATA_DIR / "schema"


def validate(instance, schema, path="$"):
    """Yield human-readable violations for the subset used by these schemas."""
    if "anyOf" in schema:
        if not any(not list(validate(instance, branch, path))
                   for branch in schema["anyOf"]):
            yield f"{path}: matches no anyOf branch"
        return

    if "not" in schema:
        for violation in _check_core(instance, schema, path):
            yield violation
        for branch in schema["not"].get("anyOf", []):
            if not list(_check_core(instance, branch, path)):
                yield f"{path}: contains a private field ({branch.get('required')})"
        return

    for violation in _check_core(instance, schema, path):
        yield violation


def _check_core(instance, schema, path):
    expected = schema.get("type")
    if expected:
        types = {
            "object": dict, "array": list, "string": str,
            "integer": int, "number": (int, float), "boolean": bool, "null": type(None),
        }
        if not isinstance(instance, types[expected]) or (
                expected in ("integer", "number") and isinstance(instance, bool)):
            yield f"{path}: expected {expected}, got {type(instance).__name__}"
            return

    if "enum" in schema and instance not in schema["enum"]:
        yield f"{path}: {instance!r} is not one of {schema['enum']}"

    if isinstance(instance, str) and "pattern" in schema:
        if not re.match(schema["pattern"], instance):
            yield f"{path}: {instance!r} does not match {schema['pattern']}"

    if isinstance(instance, dict):
        for field in schema.get("required", []):
            if field not in instance:
                yield f"{path}: missing required field {field!r}"
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for field in instance:
                if field not in properties:
                    yield f"{path}: undeclared field {field!r}"
        for field, sub in properties.items():
            if field in instance:
                yield from validate(instance[field], sub, f"{path}.{field}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            yield f"{path}: fewer than {schema['minItems']} items"
        items = schema.get("items")
        if items:
            for index, element in enumerate(instance):
                yield from validate(element, items, f"{path}[{index}]")


class SchemaGenerationTests(unittest.TestCase):
    def test_committed_schemas_match_a_fresh_generation(self):
        """A hand-edited schema or an un-regenerated CONTRACT fails here."""
        generated = build_schemas.build()
        for name, document in generated.items():
            path = SCHEMA_DIR / name
            with self.subTest(schema=name):
                self.assertTrue(path.exists(), f"{path} is not committed")
                self.assertEqual(json.loads(path.read_text(encoding="utf-8")), document,
                                 f"{path} differs from build_schemas.build(); run "
                                 f"python3 scripts/build_schemas.py")

    def test_no_undeclared_schema_files_are_published(self):
        expected = {SCHEMA_DIR / name for name in build_schemas.build()}
        self.assertEqual(set(SCHEMA_DIR.glob("*.json")), expected)

    def test_every_schema_declares_its_dialect_and_points_at_the_gate_notes(self):
        for name, document in build_schemas.build().items():
            if name == "index.json":
                continue
            with self.subTest(schema=name):
                self.assertEqual(document["$schema"], build_schemas.SCHEMA_DIALECT)
                self.assertIn("gateOnly", document["description"],
                              "a schema must tell the reader where the rules it cannot "
                              "express are stated")

    def test_schemas_use_only_standard_keywords(self):
        """
        A published schema that a strict validator refuses to compile is unusable.

        ajv 8 -- the most common implementation -- defaults to strict mode, which
        rejects keywords outside the declared vocabularies. Custom `x-*` members
        are legal for a validator to ignore, but requiring every reader to know
        that, and to configure it, moves the cost onto the person we are trying
        to let check us. So metadata lives in index.json, which is data and not a
        schema, and these documents stay inside the vocabulary.
        """
        allowed_root = {"$schema", "$id", "title", "description", "type", "required",
                        "properties", "additionalProperties"}
        for name, document in build_schemas.build().items():
            if name == "index.json":
                continue
            with self.subTest(schema=name):
                self.assertEqual(set(document) - allowed_root, set(),
                                 f"{name} carries a keyword a strict validator would reject")

    def test_index_carries_the_metadata_the_schemas_decline_to(self):
        index = json.loads((SCHEMA_DIR / "index.json").read_text(encoding="utf-8"))
        for entry in index["files"]:
            with self.subTest(feed=entry["feed"]):
                self.assertTrue(entry["gateOnly"], "every file must state its gate-only rules")
                self.assertTrue(entry["recordTypes"])
                self.assertGreaterEqual(entry["schemaVersion"], 1)
                self.assertIn("envelopeKind", entry)

    def test_every_type_token_in_the_contract_is_translatable(self):
        """
        A new token must raise here rather than emit a permissive fragment.

        A schema that quietly stops constraining is worse than no schema, because
        it moves the reader's trust from the gate to a document that passes
        everything.
        """
        for scope, fields in validate_feeds.CONTRACT.items():
            for name, spec in fields.items():
                with self.subTest(scope=scope, field=name):
                    fragment = build_schemas.field_schema(spec)
                    self.assertTrue(
                        fragment.get("type") or fragment.get("enum") or fragment.get("anyOf")
                        or fragment.get("additionalProperties") is not None,
                        f"{scope}.{name} produced a fragment that constrains nothing",
                    )


class PublishedDataConformsTests(unittest.TestCase):
    """The real corpus, checked against the real published schemas."""

    def test_every_feed_satisfies_its_schema(self):
        for feed in sorted(validate_feeds.FEED_SPECS):
            schema = json.loads((SCHEMA_DIR / f"{feed.removesuffix('.json')}.schema.json")
                                .read_text(encoding="utf-8"))
            document = json.loads((DATA_DIR / feed).read_text(encoding="utf-8"))
            with self.subTest(feed=feed):
                violations = list(validate(document, schema))
                self.assertEqual(violations, [], "\n".join(violations[:12]))

    def test_status_json_satisfies_its_schema(self):
        schema = json.loads((SCHEMA_DIR / "status.schema.json").read_text(encoding="utf-8"))
        document = json.loads((DATA_DIR / "status.json").read_text(encoding="utf-8"))
        violations = list(validate(document, schema))
        self.assertEqual(violations, [], "\n".join(violations[:12]))

    def test_an_undeclared_field_is_rejected(self):
        """
        The regression that motivated this file.

        `ecosystem` was published on every GitHub advisory without appearing in
        the contract, and nothing noticed. An unknown key must now be a failure,
        in either direction: a record field or an envelope field.
        """
        schema = json.loads((SCHEMA_DIR / "ghsa.schema.json").read_text(encoding="utf-8"))
        document = json.loads((DATA_DIR / "ghsa.json").read_text(encoding="utf-8"))
        self.assertEqual(list(validate(document, schema)), [], "the shipped feed must be clean")

        document["items"][0]["mystery_field"] = "x"
        self.assertIn("mystery_field", " ".join(validate(document, schema)))

        document = json.loads((DATA_DIR / "ghsa.json").read_text(encoding="utf-8"))
        document["mystery_envelope_field"] = 1
        self.assertIn("mystery_envelope_field", " ".join(validate(document, schema)))

    def test_a_private_field_is_rejected_because_it_is_undeclared(self):
        """
        Tenant fields cannot appear, and the reason is structural.

        No schema declares `email`, `tenant_id`, `api_key` or the rest, and every
        record forbids undeclared properties -- so the gate's private-field rule
        is already enforced by the shape, without a keyword a strict validator
        would reject. index.json names the list so a consumer can see the intent
        rather than infer it from an absence.
        """
        schema = json.loads((SCHEMA_DIR / "iocs.schema.json").read_text(encoding="utf-8"))
        document = json.loads((DATA_DIR / "iocs.json").read_text(encoding="utf-8"))
        document["items"][0]["email"] = "buyer@example.invalid"
        self.assertIn("email", " ".join(validate(document, schema)))

        index = json.loads((SCHEMA_DIR / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(set(index["privateFields"]), set(validate_feeds.PRIVATE_FIELDS))
        for field in validate_feeds.PRIVATE_FIELDS:
            self.assertNotIn(field, schema["properties"]["items"]["items"]["properties"],
                             f"{field} must never be declared in a published schema")

    def test_a_defanged_indicator_that_is_not_defanged_fails_the_gate_not_the_schema(self):
        """
        Documents the deliberate gap rather than papering over it.

        The schema cannot tell `https://` from `hxxps://` without becoming a
        second copy of a rule the gate owns, so the schema permits both and says
        so in x-gate-only. If that note is ever dropped, this test fails.
        """
        schema = json.loads((SCHEMA_DIR / "phishing.schema.json").read_text(encoding="utf-8"))
        document = json.loads((DATA_DIR / "phishing.json").read_text(encoding="utf-8"))
        document["items"][0]["url_defanged"] = "https://live-phishing.example/payload"
        self.assertEqual(list(validate(document, schema)), [],
                         "the schema intentionally does not enforce defanging")
        index = json.loads((SCHEMA_DIR / "index.json").read_text(encoding="utf-8"))
        entry = next(item for item in index["files"] if item["feed"] == "phishing.json")
        self.assertTrue(any("defanged" in rule for rule in entry["gateOnly"]),
                        "gateOnly must disclose the defanging rule the schema cannot express")

    def test_the_index_lists_every_published_file(self):
        index = json.loads((SCHEMA_DIR / "index.json").read_text(encoding="utf-8"))
        listed = {entry["feed"] for entry in index["files"]}
        # status.json is described here too: it is not a feed the gate globs, but
        # it is a published endpoint a consumer validates against the same table.
        self.assertEqual(listed, set(validate_feeds.FEED_SPECS) | {"status.json"})
        for entry in index["files"]:
            self.assertTrue((SCHEMA_DIR / entry["schema"]).exists())
            self.assertTrue(entry["endpoint"].startswith("https://threats.top/data/"))


if __name__ == "__main__":
    unittest.main()
