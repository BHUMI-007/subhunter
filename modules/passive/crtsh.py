import requests
import time


def get_subdomains_crtsh(domain, retries=3, delay=5):
    """
    Query crt.sh for subdomains of a given domain using Certificate
    Transparency logs. Retries on failure since crt.sh is often
    unstable (502/503/timeouts on their end).
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()

    for attempt in range(1, retries + 1):
        try:
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            data = response.json()

            for entry in data:
                name_value = entry.get("name_value", "")
                # a single cert can list multiple names separated by newlines
                for sub in name_value.split("\n"):
                    sub = sub.strip().lower()
                    if sub.endswith(domain) and "*" not in sub:
                        subdomains.add(sub)

            return subdomains  # success, exit early

        except requests.exceptions.RequestException as e:
            print(f"[!] Attempt {attempt}/{retries} failed: {e}")
            if attempt < retries:
                print(f"[*] Retrying in {delay} seconds...")
                time.sleep(delay)
        except ValueError:
            print("[!] Error parsing JSON response from crt.sh")
            break

    if not subdomains:
        print("[!] All attempts to reach crt.sh failed.")
    return subdomains
