"""Identity federation mapping primitives.

The module covers the narrow path from an external identity assertion to a
local account: parse the assertion, establish that its provider is trusted,
translate the declared attributes, guard uniqueness and merging, and record
the resulting link for later audit.
"""

from __future__ import annotations

SUPPORTED_TYPES = {"str": str, "int": int, "bool": bool, "list": list}
REQUIRED_FIELDS = ("source", "target", "type")


def parse_assertion(doc):
    """Parse an assertion document.

    Returns a dictionary with the provider, the external identifier and a
    copy of the assertion attributes.
    """
    if not isinstance(doc, dict):
        raise ValueError("assertion document must be an object")

    provider = doc.get("provider", "")
    external_id = doc.get("subject", "")
    attributes = doc.get("attributes", {})
    if not isinstance(provider, str) or not provider:
        raise ValueError("assertion is missing a provider")
    if not isinstance(external_id, str) or not external_id:
        raise ValueError("assertion is missing a subject")
    if not isinstance(attributes, dict):
        raise ValueError("assertion attributes must be an object")

    return {
        "provider": provider,
        "external_id": external_id,
        "attributes": dict(attributes),
    }


def check_provider(doc, trusted):
    """Return True when the assertion provider is explicitly trusted."""
    provider = doc.get("provider") if isinstance(doc, dict) else None
    allowed = [item for item in (trusted or []) if isinstance(item, str)]

    if not allowed:
        return False
    if not isinstance(provider, str) or not provider:
        return False
    return provider in allowed


def map_identity(assertion, mapping):
    """Translate assertion attributes according to the declared mapping."""
    if not isinstance(assertion, dict):
        raise ValueError("assertion must be an object")

    attributes = assertion.get("attributes") or {}
    if not isinstance(attributes, dict):
        raise ValueError("assertion attributes must be an object")

    translated = {}
    for field in mapping or []:
        if not isinstance(field, dict):
            continue
        source = field.get("source", "")
        target = field.get("target", "")
        if source and target and source in attributes:
            translated[target] = attributes[source]
    return translated


def check_unique(store, provider, external_id):
    """Return True when the external identity may be linked to a local account."""
    if not isinstance(store, dict):
        raise ValueError("store must be an object")

    links = store.get("links", [])
    if not isinstance(links, list):
        raise ValueError("store links must be a list")

    matches = [
        item
        for item in links
        if isinstance(item, dict)
        and item.get("provider") == provider
        and item.get("external_id") == external_id
    ]
    return len(matches) == 0


def link(store, external, local, now):
    """Create a local link record and return it."""
    if not isinstance(store, dict):
        raise ValueError("store must be an object")
    if not isinstance(external, dict) or not isinstance(local, dict):
        raise ValueError("external and local must be objects")

    provider = external.get("provider")
    external_id = external.get("external_id")
    if not isinstance(provider, str) or not provider:
        raise ValueError("external identity is missing a provider")
    if not isinstance(external_id, str) or not external_id:
        raise ValueError("external identity is missing an identifier")

    if not check_unique(store, provider, external_id):
        raise ValueError("external identity is already linked")

    record = {
        "provider": provider,
        "external_id": external_id,
        "local_id": local.get("local_id"),
        "email": external.get("email") or local.get("email") or "",
        "ts": now,
    }

    links = store.setdefault("links", [])
    if not isinstance(links, list):
        raise ValueError("store links must be a list")
    links.append(record)

    audit = store.setdefault("audit", [])
    if not isinstance(audit, list):
        raise ValueError("store audit must be a list")
    audit.append(
        {
            "action": "link",
            "provider": provider,
            "external_id": external_id,
            "local_id": record["local_id"],
            "ts": now,
        }
    )
    return record


def check_merge(external, local):
    """Return True when the two identities may be treated as one account."""
    if not isinstance(external, dict) or not isinstance(local, dict):
        return False

    # Identities from different providers are never merged automatically,
    # even when they carry the same email address.
    provider = external.get("provider")
    if not provider or provider != local.get("provider"):
        return False

    external_id = external.get("external_id")
    if external_id and external_id == local.get("external_id"):
        return True

    external_email = external.get("email")
    local_email = local.get("email")
    return bool(
        external_email
        and local_email
        and isinstance(external_email, str)
        and isinstance(local_email, str)
        and external_email.lower() == local_email.lower()
    )


def validate_mapping(mapping):
    """Return the list of problems found in a mapping declaration."""
    problems = []

    if mapping is None:
        return problems
    if not isinstance(mapping, list):
        problems.append("mapping must be a list")
        return problems
    if not mapping:
        return problems

    for index, field in enumerate(mapping):
        if not isinstance(field, dict):
            problems.append("field %d must be an object" % index)
            continue
        for name in REQUIRED_FIELDS:
            if name not in field:
                problems.append("field %d is missing %r" % (index, name))
        source = field.get("source")
        if "source" in field and (not isinstance(source, str) or not source):
            problems.append("field %d has an invalid source" % index)
        target = field.get("target")
        if "target" in field and (not isinstance(target, str) or not target):
            problems.append("field %d has an invalid target" % index)
        field_type = field.get("type")
        if "type" in field and field_type not in SUPPORTED_TYPES:
            problems.append("field %d has unsupported type %r" % (index, field_type))
    return problems


def federation_batch(assertions, store, now):
    """Process a batch of identity assertions and return linked and failed."""
    if not isinstance(assertions, list):
        raise ValueError("assertions must be a list")

    outcome = {"linked": [], "failed": []}
    if not assertions:
        return outcome

    for doc in assertions:
        try:
            if not isinstance(doc, dict):
                raise ValueError("assertion document must be an object")
            assertion = parse_assertion(doc)
            trusted = doc.get("trusted", [])
            if not check_provider(doc, trusted):
                raise ValueError("provider is not trusted: %s" % assertion["provider"])

            mapping = doc.get("mapping", [])
            attributes = map_identity(assertion, mapping)
            email = attributes.get("email") or ""
            external = {
                "provider": assertion["provider"],
                "external_id": assertion["external_id"],
                "email": email,
            }
            local = {
                "local_id": doc.get("local_id"),
                "provider": assertion["provider"],
                "external_id": assertion["external_id"],
                "email": email,
            }
            record = link(store, external, local, now)
            outcome["linked"].append(
                {
                    "provider": record["provider"],
                    "external_id": record["external_id"],
                    "local_id": record["local_id"],
                    "attributes": dict(attributes),
                }
            )
        except Exception as exc:  # each identity is handled on its own
            outcome["failed"].append(
                {
                    "external_id": doc.get("subject", "") if isinstance(doc, dict) else "",
                    "error": str(exc),
                }
            )
    return outcome