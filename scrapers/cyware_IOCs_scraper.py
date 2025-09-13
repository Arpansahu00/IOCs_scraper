from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from bs4 import BeautifulSoup
import iocextract
import json
import time
import os
import requests
import re
import dateparser
from datetime import datetime, timedelta
import csv
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

# Constants
BASE_URL = "https://social.cyware.com/cyber-security-news-articles"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
}
ARTICLES_FILE = "articles.json"
SEEN_URLS_FILE = "seen_urls.json"
IOCS_JSON_FILE = "cyware_IOCs.json"
IOCS_XLSX_FILE = "cyware_IOCs.xlsx"

# Utility functions
def load_seen_urls():
    if os.path.exists(SEEN_URLS_FILE):
        with open(SEEN_URLS_FILE, "r") as f:
            return set(json.load(f))
    return set()

def save_seen_urls(urls):
    with open(SEEN_URLS_FILE, "w") as f:
        json.dump(list(urls), f)

def save_articles(articles):
    if os.path.exists(ARTICLES_FILE):
        with open(ARTICLES_FILE, "r") as f:
            old_articles = json.load(f)
    else:
        old_articles = []
    all_articles = old_articles + articles
    with open(ARTICLES_FILE, "w") as f:
        json.dump(all_articles, f, indent=2)

def save_iocs(ioc_data):
    if os.path.exists(IOCS_JSON_FILE):
        with open(IOCS_JSON_FILE, "r") as f:
            existing_iocs = json.load(f)
    else:
        existing_iocs = []
    existing_iocs.extend(ioc_data)
    with open(IOCS_JSON_FILE, "w") as f:
        json.dump(existing_iocs, f, indent=2)

# ✅ Updated with Title column for each IOC row
def save_iocs_to_csv(ioc_data, filename=IOCS_XLSX_FILE):
    wb = Workbook()
    ws = wb.active
    ws.title = "IOCs"

    headers = ["Title", "IP", "Domain", "URL_IOC", "Hash", "Email", "CVE"]
    ws.append(headers)

    header_fill = PatternFill(start_color="ADD8E6", end_color="ADD8E6", fill_type="solid")
    bold_font = Font(bold=True)
    for col in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col)
        cell.fill = header_fill
        cell.font = bold_font

    for entry in ioc_data:
        title = entry.get("title", "Unknown")
        iocs = entry.get("iocs", {})
        max_count = max(len(iocs.get("ips", [])), len(iocs.get("domains", [])), len(iocs.get("urls", [])),
                        len(iocs.get("hashes", [])), len(iocs.get("emails", [])), len(iocs.get("cves", [])))

        for i in range(max_count):
            row = [
                title,
                iocs.get("ips", [])[i] if i < len(iocs.get("ips", [])) else "",
                iocs.get("domains", [])[i] if i < len(iocs.get("domains", [])) else "",
                iocs.get("urls", [])[i] if i < len(iocs.get("urls", [])) else "",
                iocs.get("hashes", [])[i] if i < len(iocs.get("hashes", [])) else "",
                iocs.get("emails", [])[i] if i < len(iocs.get("emails", [])) else "",
                iocs.get("cves", [])[i] if i < len(iocs.get("cves", [])) else ""
            ]
            ws.append(row)

    wb.save(filename)

def fetch_full_html(url):
    try:
        for attempt in range(3):
            response = requests.get(url, headers=HEADERS, timeout=10)
            if response.status_code == 200:
                return response.text
            else:
                print(f"[!] Attempt {attempt + 1}: Failed with status {response.status_code} for {url}")
                time.sleep(2)
        return ""
    except Exception as e:
        print(f"[!] Error fetching {url}: {e}")
        return ""

def extract_iocs_from_html(html_content):
    soup = BeautifulSoup(html_content, "html.parser")
    text = soup.get_text()
    raw_iocs = list(iocextract.extract_iocs(text, refang=True))

    ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b')
    url_pattern = re.compile(r'https?://[^\s]+')
    hash_pattern = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
    email_pattern = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
    cve_pattern = re.compile(r'CVE-\d{4}-\d{4,7}')

    iocs = {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "emails": [],
        "cves": []
    }

    for item in raw_iocs:
        if ip_pattern.fullmatch(item):
            iocs["ips"].append(item)
        elif url_pattern.fullmatch(item):
            iocs["urls"].append(item)
        elif email_pattern.fullmatch(item):
            iocs["emails"].append(item)
        elif cve_pattern.fullmatch(item):
            iocs["cves"].append(item)
        elif hash_pattern.fullmatch(item):
            iocs["hashes"].append(item)
        elif domain_pattern.fullmatch(item):
            iocs["domains"].append(item)

    return iocs

def extract_articles_from_html(html, seen_urls):
    soup = BeautifulSoup(html, "html.parser")
    articles = []
    ioc_entries = []

    panels = soup.find_all("div", class_="cy-panel__body")
    print(f"[i] Found {len(panels)} panels on the page.")

    for panel in panels:
        try:
            date_span = panel.find("span", class_="cy-card__meta")
            date_str = date_span.text.strip() if date_span else "Unknown"
            parsed_date = dateparser.parse(date_str)

            if not parsed_date:
                print(f"[!] Could not parse date: {date_str}, skipping.")
                continue

            if parsed_date < datetime.now() - timedelta(days=7):
                print(f"[-] Skipping old article: {date_str}")
                continue

            formatted_date = parsed_date.strftime("%Y-%m-%d")

            a_tag = panel.find("a", href=True, target="_blank")
            if not a_tag:
                continue
            url = a_tag['href'].strip()
            title_tag = a_tag.find("h1")
            title = title_tag.text.strip() if title_tag else "No Title"

            if url in seen_urls:
                print(f"[-] Skipping already seen URL: {url}")
                continue

            print(f"[+] Fetching full HTML for: {url}")
            html_content = fetch_full_html(url)
            if not html_content.strip():
                print(f"[!] Empty HTML for {url}, skipping.")
                continue

            iocs = extract_iocs_from_html(html_content)

            articles.append({
                "title": title,
                "url": url,
                "date": formatted_date,
                "html_content": html_content
            })

            ioc_entries.append({
                "title": title,
                "url": url,
                "date": formatted_date,
                "iocs": iocs
            })

            seen_urls.add(url)

        except Exception as e:
            print(f"[!] Error extracting an article: {e}")
            continue

    return articles, ioc_entries

def scrape_all_articles():
    seen_urls = load_seen_urls()
    all_articles = []
    all_iocs = []

    chrome_options = Options()
    chrome_options.add_argument("--headless=new")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument(f"user-agent={HEADERS['User-Agent']}")

    driver = webdriver.Chrome(options=chrome_options)
    driver.get(BASE_URL)

    load_more_attempts = 8
    for i in range(load_more_attempts):
        try:
            print(f"[+] Clicking Load More button ({i + 1}/8)...")
            load_more = driver.find_element(By.CLASS_NAME, "btn-primary")
            driver.execute_script("arguments[0].click();", load_more)
            time.sleep(2)
        except Exception as e:
            print(f"[!] Load More failed: {e}")
            break

    html = driver.page_source
    driver.quit()

    new_articles, new_iocs = extract_articles_from_html(html, seen_urls)
    all_articles.extend(new_articles)
    all_iocs.extend(new_iocs)

    save_articles(all_articles)
    save_iocs(all_iocs)
    save_seen_urls(seen_urls)
    save_iocs_to_csv(all_iocs)

    print(f"[✓] Scraped {len(new_articles)} new articles from the last 7 days.")
    print(f"[✓] Extracted IOCs from {len(new_iocs)} articles.")
    print(f"[✓] Saved all IOCs to {IOCS_XLSX_FILE}")

if __name__ == "__main__":
    scrape_all_articles()
