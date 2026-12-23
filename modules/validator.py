import re

# Matches a well-formed hostname like "sub.example.com"
HOSTNAME_REGEX = re.compile(
    r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$'
)

# Characters that should never legitimately appear in a hostname.
# Some public sources (crt.sh, VirusTotal) occasionally return malformed
# entries (e.g. markdown-style links) -- this is a hard guard against that.
FORBIDDEN_CHARS = set('[]() <>"\'\\')


def is_valid_subdomain(sub, domain):
    """
    Returns True only if `sub` is a well-formed hostname
    that actually belongs to `domain`.
    """
    if not sub:
        return False

    sub = sub.strip()

    # Reject anything containing the exact markdown-link pattern or
    # any forbidden character, regardless of what the raw bytes turn out to be.
    if '](' in sub:
        return False
    if any(ch in FORBIDDEN_CHARS for ch in sub):
        return False

    if not sub.endswith(domain):
        return False

    if not HOSTNAME_REGEX.fullmatch(sub):
        return False

    return True
