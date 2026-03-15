# 🛡️ URL Sentinel (Fake Website Detector)

**An advanced, AI-ready phishing and malware link scanner built for hackathons.**

URL Sentinel goes beyond basic string matching. It combines local heuristic analysis with live threat intelligence to score URLs based on their risk factor, protecting users from zero-day phishing attacks, raw IP routing, and malware-infected domains.

---

## ✨ Features

* **Live Threat Intelligence:** Integrates with the **VirusTotal API v3** to scan links against 70+ industry-leading security engines in real-time.
* **Advanced Heuristics Engine:** Parses URLs using Python's `urllib` to detect URL shorteners, raw IP addresses, suspicious TLDs (`.xyz`, `.top`), and heavily sub-domained links.
* **Weighted Threat Scoring:** Calculates a precise risk score (0-100) rather than a simple "safe/unsafe" binary, returning specific, actionable reasons for the flag.
* **Modern UI/UX:** A responsive, gradient-styled frontend built with CSS flexbox, featuring micro-interactions and dynamic status badges.

---

## 🛠️ Tech Stack

* **Backend:** Python 3, Flask
* **Frontend:** HTML5, CSS3, Jinja2 Templating
* **APIs & Libraries:** VirusTotal API, `requests`, `urllib.parse`, `ipaddress`

---

## 🚀 How to Run Locally

**1. Clone the repository**
```bash
git clone [https://github.com/Roopa2002D/fake-website-detector.git](https://github.com/Roopa2002D/fake-website-detector.git)
cd fake-website-detector
