from flask import Flask, request, jsonify, send_from_directory

from modules.passive.crtsh import get_subdomains_crtsh
from modules.passive.virustotal import get_subdomains_virustotal
from modules.active.bruteforce import brute_force_subdomains
from modules.validator import is_valid_subdomain
from config import VT_API_KEY

app = Flask(__name__, static_folder="static", static_url_path="")


@app.route("/")
def home():
    return send_from_directory("static", "index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    domain = (data.get("domain") or "").strip().lower()
    brute = bool(data.get("brute"))

    if not domain:
        return jsonify({"error": "domain is required"}), 400

    all_subs = set()

    crt_subs = get_subdomains_crtsh(domain)
    all_subs |= crt_subs

    vt_subs = get_subdomains_virustotal(domain, VT_API_KEY)
    all_subs |= vt_subs

    brute_subs = set()
    if brute:
        brute_subs = brute_force_subdomains(domain, "wordlists/subdomains-common.txt")
        all_subs |= brute_subs

    all_subs = {s for s in all_subs if is_valid_subdomain(s, domain)}

    return jsonify({
        "domain": domain,
        "total": len(all_subs),
        "crtsh_count": len(crt_subs),
        "vt_count": len(vt_subs),
        "brute_count": len(brute_subs),
        "subdomains": sorted(all_subs),
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
