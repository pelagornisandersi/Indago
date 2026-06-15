import requests
import os
import time
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")

def submit_url(url):

    endpoint = "https://www.virustotal.com/api/v3/urls"

    headers = {
        "x-apikey": API_KEY
    }

    data = {
        "url": url
    }

    response = requests.post(
        endpoint,
        headers=headers,
        data=data
    )

    return response.json()


def get_analysis_id(url):

    result = submit_url(url)

    return result["data"]["id"]


def get_report(analysis_id):

    endpoint = (
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    )

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        endpoint,
        headers=headers
    )

    return response.json()

def parse_results(report):

    stats = report["data"]["attributes"]["stats"]

    return {
        "malicious": stats["malicious"],
        "suspicious": stats["suspicious"],
        "harmless": stats["harmless"]
    }


def classify_risk(results):

    if results is None:
        return "UNKNOWN"

    malicious = results["malicious"]

    if malicious >= 5:
        return "HIGH RISK"
    elif malicious > 0:
        return "SUSPICIOUS"

    return "SAFE"


def scan_url(url):

    analysis_id = get_analysis_id(url)

    for _ in range(10):

        report = get_report(analysis_id)

        status = report["data"]["attributes"]["status"]

        if status == "completed":
            return parse_results(report)

        time.sleep(2)

    return None

if __name__ == "__main__":

    result = scan_url("https://google.com")

    print("RESULT:")
    print(result)

    if result:
        print(classify_risk(result))
    else:
        print("Scan failed")