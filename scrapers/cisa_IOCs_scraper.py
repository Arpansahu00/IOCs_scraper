import requests
from bs4 import BeautifulSoup
import json
import re
import openpyxl
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
import os
from datetime import datetime

IOC_REGEX = {
    'IP': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
    'DOMAIN': r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b',
    'URL': r'https?://[^\s]+',
    'HASH': r'\b[a-fA-F0-9]{32,64}\b',
    'EMAIL': r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+',
    'CVE': r'CVE-\d{4}-\d{4,7}'
}

BASE_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories?search_api_fulltext=&sort_by=field_release_date&url=&f%5B0%5D=advisory_type%3A94&page={}"

CACHE_FILE = 'scraped_urls_cache.json'
if os.path.exists(CACHE_FILE):
    with open(CACHE_FILE, 'r') as f:
        scraped_urls = set(json.load(f))
else:
    scraped_urls = set()

wb = Workbook()
ws = wb.active

headers = ['Title', 'Date', 'IPs', 'Domains', 'URLs', 'Hashes', 'Emails', 'CVEs']
for col_num, header in enumerate(headers, 1):
    cell = ws.cell(row=1, column=col_num, value=header)
    cell.font = Font(bold=True)
    ws.column_dimensions[cell.column_letter].width = 25
    cell.fill = PatternFill(start_color="90EE90", end_color="90EE90", fill_type="solid")

row_num = 2

for page in range(10):
    url = BASE_URL.format(page)
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')
    except Exception as e:
        print(f"Error fetching page {url}: {e}")
        continue

    for article in soup.find_all('article', class_='c-teaser'):
        try:
            title_elem = article.find('h3', class_='c-teaser__title')
            href = title_elem.find('a')['href']
            detail_url = 'https://www.cisa.gov' + href

            if detail_url in scraped_urls:
                continue

            date_elem = article.find('div', class_='c-teaser__date')
            date = date_elem.text.strip() if date_elem else ''
            title = title_elem.get_text(strip=True)

            detail_response = requests.get(detail_url, timeout=10)
            detail_response.raise_for_status()
            full_page_html = detail_response.text.strip()

            iocs = {}
            for key, pattern in IOC_REGEX.items():
                matches = re.findall(pattern, full_page_html)
                iocs[key] = list(set(matches))

            ws.cell(row=row_num, column=1, value=title)
            ws.cell(row=row_num, column=2, value=date)
            ws.cell(row=row_num, column=3, value='\n'.join(iocs['IP']))
            ws.cell(row=row_num, column=4, value='\n'.join(iocs['DOMAIN']))
            ws.cell(row=row_num, column=5, value='\n'.join(iocs['URL']))
            ws.cell(row=row_num, column=6, value='\n'.join(iocs['HASH']))
            ws.cell(row=row_num, column=7, value='\n'.join(iocs['EMAIL']))
            ws.cell(row=row_num, column=8, value='\n'.join(iocs['CVE']))

            scraped_urls.add(detail_url)
            row_num += 1

        except Exception as e:
            print(f"Error processing article: {e}")

try:
    with open(CACHE_FILE, 'w') as f:
        json.dump(list(scraped_urls), f)
except Exception as e:
    print(f"Error saving cache: {e}")

try:
    date_str = datetime.now().strftime('%Y-%m-%d')
    filename = f'cisa_advisories_iocs_{date_str}.xlsx'
    wb.save(filename)
except Exception as e:
    print(f"Error saving Excel file: {e}")
