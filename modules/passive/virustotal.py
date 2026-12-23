import requests


def get_subdomains_virustotal(domain, api_key):
    """
    Query VirusTotal API v3 for subdomains of a given domain.
    Handles pagination automatically.
    """
    url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
    headers = {"x-apikey": api_key}
    subdomains = set()

    if not api_key or api_key == "your_actual_key_here":
        print("[!] No VirusTotal API key configured — skipping. Edit config.py.")
        return subdomains

    try:
        while url:
            response = requests.get(url, headers=headers, timeout=20)
            response.raise_for_status()
            data = response.json()

            for item in data.get("data", []):
                sub_id = item.get("id", "")
                if sub_id:
                    subdomains.add(sub_id.strip().lower())

            # VT returns a "next" link if more results exist
            url = data.get("links", {}).get("next")

    except requests.exceptions.RequestException as e:
        print(f"[!] Error fetching data from VirusTotal: {e}")
    except ValueError:
        print("[!] Error parsing JSON response from VirusTotal")

    return subdomains
