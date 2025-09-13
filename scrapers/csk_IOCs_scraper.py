import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import json
import re
import os
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from datetime import datetime

# Base URL
BASE_URL = "https://www.csk.gov.in/alerts.html"

# Cache file path
CACHE_FILE = "scraped_urls.txt"

# Load cached URLs
scraped_urls = set()
if os.path.exists(CACHE_FILE):
    try:
        with open(CACHE_FILE, "r") as f:
            scraped_urls = set(line.strip() for line in f)
    except Exception as e:
        print(f"⚠️ Error reading cache file: {e}")

# Fetch main alerts page
try:
    response = requests.get(BASE_URL)
    response.raise_for_status()
    soup = BeautifulSoup(response.content, "html.parser")

    # Locate "Current Threats" section
    alerts_section = soup.find("h3", string="Current Threats")
    urls = []

    if alerts_section:
        ul = alerts_section.find_next("ul")
        if ul:
            for a_tag in ul.find_all("a", href=True):
                href = a_tag['href']
                full_url = urljoin(BASE_URL, href)
                urls.append(full_url)

    print("🔗 Found article URLs:")
    for url in urls:
        print(url)
except Exception as e:
    print(f"❌ Failed to fetch main alerts page: {e}")
    urls = []

def extract_iocs(text):
    iocs = {
        "ips": re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', text),
        "domains": re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b', text),
        "urls": re.findall(r'https?://[^\s]+', text),
        "hashes": re.findall(r'\b[a-fA-F0-9]{32,64}\b', text),
        "emails": re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', text),
        "cves": re.findall(r'CVE-\d{4}-\d{4,7}', text)
    }
    return iocs

scraped_data = []

for url in urls:
    if url in scraped_urls:
        print(f"✅ Skipping already scraped URL: {url}")
        continue

    try:
        res = requests.get(url)
        res.raise_for_status()
        page_soup = BeautifulSoup(res.content, "html.parser")
        title = page_soup.title.string.strip() if page_soup.title else "No Title"
        html_text = res.text
        iocs = extract_iocs(html_text)

        scraped_data.append({
            "url": url,
            "title": title,
            "html": html_text,
            "iocs": iocs
        })

        # Append to cache file
        with open(CACHE_FILE, "a") as f:
            f.write(url + "\n")

        print(f"✅ Scraped and cached: {url}")

    except Exception as e:
        print(f"❌ Failed to scrape {url}: {e}")

# Save JSON
try:
    with open("csk_alerts_data.json", "w", encoding="utf-8") as f:
        json.dump(scraped_data, f, ensure_ascii=False, indent=2)
    print("✅ JSON file saved")
except Exception as e:
    print(f"❌ Failed to save JSON file: {e}")

# Create Excel workbook with date in filename
try:
    wb = Workbook()
    ws = wb.active
    ws.title = "CSK Alerts IOCs"

    columns = ["Title", "IP", "Domain", "URL_IOC", "Hash", "Email", "CVE"]

    header_fill = PatternFill(start_color="FFD966", end_color="FFD966", fill_type="solid")
    header_font = Font(bold=True)

    for col_num, col_name in enumerate(columns, 1):
        cell = ws.cell(row=1, column=col_num, value=col_name)
        cell.fill = header_fill
        cell.font = header_font

    row_num = 2
    for data in scraped_data:
        title = data["title"]
        iocs = data["iocs"]

        ws.cell(row=row_num, column=1, value=title)
        ws.cell(row=row_num, column=2, value="\n".join(iocs['ips']))
        ws.cell(row=row_num, column=3, value="\n".join(iocs['domains']))
        ws.cell(row=row_num, column=4, value="\n".join(iocs['urls']))
        ws.cell(row=row_num, column=5, value="\n".join(iocs['hashes']))
        ws.cell(row=row_num, column=6, value="\n".join(iocs['emails']))
        ws.cell(row=row_num, column=7, value="\n".join(iocs['cves']))

        row_num += 1

    date_str = datetime.now().strftime("%Y-%m-%d")
    excel_filename = f"csk_alerts_iocs_{date_str}.xlsx"
    wb.save(excel_filename)
    print(f"✅ Excel file saved: {excel_filename}")
except Exception as e:
    print(f"❌ Failed to create Excel file: {e}")
