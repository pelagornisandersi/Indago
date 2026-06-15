import hashlib
import os
import requests
from dotenv import load_dotenv


load_dotenv()

API_KEY = os.getenv("VT_API_KEY")

def calculate_sha256(filepath):

    sha256 = hashlib.sha256()

    with open(filepath, "rb") as file:

        while chunk := file.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def lookup_hash(file_hash):

    endpoint = (
        f"https://www.virustotal.com/api/v3/files/{file_hash}"
    )

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        endpoint,
        headers=headers
    )

    return response.json()

def parse_file_results(report):

    stats = (
        report["data"]
        ["attributes"]
        ["last_analysis_stats"]
    )

    return {
        "malicious": stats["malicious"],
        "suspicious": stats["suspicious"],
        "harmless": stats["harmless"]
    }

def classify_file_risk(results):

    if results.get("unknown"):
        return "UNKNOWN"

    malicious = results["malicious"]

    if malicious >= 5:
        return "HIGH RISK"

    elif malicious > 0:
        return "SUSPICIOUS"

    return "SAFE"


def scan_file(filepath):

    file_hash = calculate_sha256(filepath)

    report = lookup_hash(file_hash)

    if "error" in report:
        return {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "unknown": True
        }

    return parse_file_results(report)

if __name__ == "__main__":

    path = input("File path: ")

    results = scan_file(path)

    print(results)

    print(
        classify_file_risk(results)
    )