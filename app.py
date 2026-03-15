from flask import Flask, render_template, request
from urllib.parse import urlparse
import ipaddress
import requests
import base64
import re

app = Flask(__name__)

class URLScanner:
    # --- ADD YOUR API KEY HERE ---
    VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE" 
    
    SUSPICIOUS_KEYWORDS = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'free', 'bonus']
    SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly']
    SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.loan', '.stream']

    @staticmethod
    def is_ip_address(domain):
        try:
            ip = domain.split(':')[0]
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    @classmethod
    def check_virustotal(cls, url):
        """Checks the URL against VirusTotal's database using API v3."""
        if not cls.VT_API_KEY or cls.VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY_HERE":
            return 0, [] # Skip if no API key is set

        # VirusTotal v3 requires the URL to be base64 encoded without padding
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        
        headers = {
            "accept": "application/json",
            "x-apikey": cls.VT_API_KEY
        }

        try:
            response = requests.get(endpoint, headers=headers)
            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                vt_score = 0
                vt_reasons = []
                
                if malicious > 0:
                    vt_score += 50  # Heavy penalty for known malware
                    vt_reasons.append(f"🛡️ VirusTotal Alert: Flagged as malicious by {malicious} security vendors.")
                if suspicious > 0:
                    vt_score += 20
                    vt_reasons.append(f"🛡️ VirusTotal Alert: Flagged as suspicious by {suspicious} security vendors.")
                    
                return vt_score, vt_reasons
            elif response.status_code == 404:
                return 0, ["🛡️ VirusTotal: This URL is not currently in the global threat database (Proceed with caution)."]
            else:
                return 0, []
        except Exception as e:
            print(f"VirusTotal API Error: {e}")
            return 0, ["⚠️ Error connecting to live threat database."]

    @classmethod
    def scan(cls, url):
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url 

        try:
            parsed = urlparse(url)
        except Exception:
            return {"status": "❌ Invalid", "score": 100, "reasons": ["Unparseable URL structure"]}

        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        
        score = 0
        reasons = []

        # --- LIVE THREAT INTELLIGENCE (VirusTotal) ---
        vt_score, vt_reasons = cls.check_virustotal(url)
        score += vt_score
        reasons.extend(vt_reasons)

        # --- LOCAL HEURISTICS (Your existing rules) ---
        if cls.is_ip_address(domain):
            score += 40
            reasons.append("Uses an IP address instead of a standard domain name.")

        if parsed.scheme != "https":
            score += 20
            reasons.append("Does not use the secure HTTPS protocol.")

        if "@" in parsed.netloc:
            score += 50
            reasons.append("Contains an '@' symbol (often used to obscure the actual destination).")

        subdomains = domain.split('.')
        if len(subdomains) > 3 and not cls.is_ip_address(domain):
            score += 20
            reasons.append(f"Contains an unusually high number of subdomains ({len(subdomains)}).")

        if len(url) > 75:
            score += 15
            reasons.append("URL is unusually long (over 75 characters).")

        if any(shortener in domain for shortener in cls.SHORTENERS):
            score += 30
            reasons.append("Uses a known URL shortener service to hide the final destination.")

        if any(domain.endswith(tld) for tld in cls.SUSPICIOUS_TLDS):
            score += 25
            reasons.append("Uses a Top-Level Domain (TLD) frequently associated with spam.")

        found_keywords = [kw for kw in cls.SUSPICIOUS_KEYWORDS if kw in domain or kw in path]
        if found_keywords:
            score += 20
            reasons.append(f"Contains suspicious keywords commonly used in phishing: {', '.join(found_keywords)}.")

        # Calculate final risk tier
        if score >= 60:
            status = "🚨 Highly Suspicious"
        elif score >= 30:
            status = "⚠ Potentially Unsafe"
        else:
            status = "✅ Likely Safe"

        return {
            "status": status,
            "score": min(score, 100), # Cap the maximum score at 100%
            "reasons": reasons if reasons else ["No immediate red flags detected."]
        }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    url = ""
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = URLScanner.scan(url)
            
    return render_template("index.html", result=result, url=url)

if __name__ == "__main__":
    app.run(debug=True)