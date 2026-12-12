"""Use loads_untrusted for JSON received from outside the application."""
import json


def _reject_type_tag(pairs):
    value = {}
    for key, item in pairs:
        if key == "__type__":
            raise ValueError("JSON type tags are not accepted")
        value[key] = item
    return value


def loads_untrusted(document):
    """Parse JSON while rejecting __type__ in any object, including nested objects."""
    return json.loads(document, object_pairs_hook=_reject_type_tag)
