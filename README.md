# IOC Scrapers

This project contains Python scripts to scrape Indicators of Compromise (IOCs) 
from multiple cyber threat intelligence sources and save them into **Excel** and **JSON** formats.

## 📌 Supported Sources
- **Cyware** (`cyware_IOCs_scraper.py`) – Cybersecurity news articles
- **CSK** (`csk_IOCs_scraper.py`) – Alerts published on CSK
- **CISA** (`cisa_IOCs_scraper.py`) – Cybersecurity advisories (to be refined)

---

## ⚙️ Setup

### 1. Clone the Repository
```bash
git clone https://github.com/<your-username>/ioc-scrapers.git
cd ioc-scrapers



### 2. Create Virtual Environment (recommended)
```bash
python -m venv venv
source venv/bin/activate    # Linux/Mac
venv\Scripts\activate       # Windows


### 3. Install Dependencies
```bash
pip install -r requirements.txt


### 4. Usage
```bash
# Cyware
python scrapers/cyware_IOCs_scraper.py

# CSK
python scrapers/csk_IOCs_scraper.py

# CISA
python scrapers/cisa_IOCs_scraper.py



### 5. OUTPUT
```bash
Give output file path as per your system or filesystem.


