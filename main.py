import argparse
import sys

from modules.passive.crtsh import get_subdomains_crtsh
from modules.passive.virustotal import get_subdomains_virustotal
from modules.active.bruteforce import brute_force_subdomains
from modules.validator import is_valid_subdomain
from config import VT_API_KEY


def main():
    parser = argparse.ArgumentParser(description="SubHunter - Subdomain Enumeration Tool")
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("-o", "--output", help="Output file to save results")
    parser.add_argument("--brute", action="store_true", help="Enable active DNS brute-forcing")
    parser.add_argument(
        "--wordlist",
        default="wordlists/subdomains-common.txt",
        help="Path to wordlist for brute-forcing",
    )
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    print(f"[*] Enumerating subdomains for: {domain}")

    all_subdomains = set()

    print("[*] Querying crt.sh (Certificate Transparency logs)...")
    crt_subs = get_subdomains_crtsh(domain)
    print(f"    -> {len(crt_subs)} found")
    all_subdomains |= crt_subs

    print("[*] Querying VirusTotal...")
    vt_subs = get_subdomains_virustotal(domain, VT_API_KEY)
    print(f"    -> {len(vt_subs)} found")
    all_subdomains |= vt_subs

    if args.brute:
        print("[*] Starting active brute-force enumeration...")
        brute_subs = brute_force_subdomains(domain, args.wordlist)
        print(f"    -> {len(brute_subs)} found via brute-force")
        all_subdomains |= brute_subs

    # Filter out malformed/garbage entries from any source
    before_count = len(all_subdomains)
    all_subdomains = {s for s in all_subdomains if is_valid_subdomain(s, domain)}
    filtered_count = before_count - len(all_subdomains)
    if filtered_count > 0:
        print(f"[*] Filtered out {filtered_count} malformed entries")

    if not all_subdomains:
        print("[!] No subdomains found from any source.")
        sys.exit(0)

    print(f"\n[+] Total unique subdomains found: {len(all_subdomains)}\n")
    for sub in sorted(all_subdomains):
        print(sub)

    if args.output:
        with open(args.output, "w") as f:
            f.write("\n".join(sorted(all_subdomains)))
        print(f"\n[+] Results saved to {args.output}")


if __name__ == "__main__":
    main()
