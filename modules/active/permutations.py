"""
Permutation/alteration scanning (Phase 6 stretch goal).

Takes known subdomains and generates likely variations
(e.g. "api" -> "api-dev", "dev-api", "api2") to catch subdomains
that a plain wordlist wouldn't guess. Not wired into main.py yet --
build this out when you get to that phase.
"""

COMMON_AFFIXES = ["dev", "staging", "test", "old", "new", "v2", "beta", "internal"]


def generate_permutations(known_subdomains, domain):
    """
    Given a set of already-discovered subdomains, generate plausible
    mutated candidates by adding common affixes to the leftmost label.
    Returns a set of candidate hostnames (not yet resolved/validated).
    """
    candidates = set()

    for sub in known_subdomains:
        if not sub.endswith(domain):
            continue
        label = sub[: -(len(domain) + 1)]  # strip ".domain"
        if not label:
            continue
        base = label.split(".")[0]

        for affix in COMMON_AFFIXES:
            candidates.add(f"{base}-{affix}.{domain}")
            candidates.add(f"{affix}-{base}.{domain}")

    return candidates
