
# URL Risk Analyzer (Full)

This project is a single-file Flask app with features:
- GeoIP (ip-api)
- WHOIS lookup (python-whois or external API)
- TLS inspection
- VirusTotal v3 (with local caching)
- AbuseIPDB lookup
- Google Safe Browsing (optional)
- Local blacklist management (SQLite)
- History and CSV export
- Geolocation threat map (Leaflet/OpenStreetMap)
- API endpoint (/api/analyze)

## Setup
1. Create a virtualenv and install requirements:
   ```bash
   pip install -r requirements.txt
   ```

2. Copy `.env.example` to `.env` and add your API keys.

3. Run the app:
   ```bash
   python app.py
   ```

The app runs on http://127.0.0.1:5000
