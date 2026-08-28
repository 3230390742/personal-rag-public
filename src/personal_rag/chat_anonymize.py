"""Replace LLM-detected person names with stable aliases in transcript sessions.

Pure logic: the alias map is injected and mutated so the same name maps to the
same 某人X across the whole corpus. Names that are already aliases (联系人A, 某人A)
or the owner (我) are skipped. Detection is done by the caller (LLM NER); this
module only plans and applies the substitutions.
"""

from __future__ import annotations

from personal_rag.chat_review import Session
from personal_rag.safety import assign_alias, pseudonymize

MENTION_PREFIX = "某人"


def plan_replacements(names: list[str], alias_map: dict[str, str]) -> dict[str, str]:
    """Map each new person name to a stable alias, skipping existing aliases and 我."""

    replacements: dict[str, str] = {}
    for raw in names:
        name = raw.strip()
        if not name or name == "我" or name.startswith(("联系人", MENTION_PREFIX)):
            continue
        replacements.setdefault(name, assign_alias(name, alias_map, prefix=MENTION_PREFIX))
    return replacements


def apply_replacements(session: Session, replacements: dict[str, str]) -> Session:
    """Return a session whose body has the planned names replaced by aliases."""

    if not replacements:
        return session
    return Session(session.header, [pseudonymize(line, replacements) for line in session.body])
