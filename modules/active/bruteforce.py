import concurrent.futures
import dns.resolver


def resolve_subdomain(sub):
    """Try to resolve a single subdomain. Returns sub if it resolves, else None."""
    try:
        dns.resolver.resolve(sub, 'A')
        return sub
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return None
    except Exception:
        return None


def brute_force_subdomains(domain, wordlist_path, max_workers=50):
    """
    Generate candidate subdomains from a wordlist and check which resolve.
    Uses a thread pool since DNS lookups are I/O-bound and slow one at a time.
    """
    with open(wordlist_path, 'r') as f:
        words = [line.strip() for line in f if line.strip()]

    candidates = [f"{word}.{domain}" for word in words]
    found = set()

    print(f"[*] Brute-forcing {len(candidates)} candidate subdomains...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(resolve_subdomain, candidates)
        for i, result in enumerate(results, 1):
            if result:
                found.add(result)
                print(f"    [+] {result}")
            if i % 500 == 0:
                print(f"    ... checked {i}/{len(candidates)}")

    return found
