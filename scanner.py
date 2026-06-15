import ipaddress
import whois
from urllib.parse import urlparse
from datetime import datetime
import ssl
import socket
import requests


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "banking",
    "paypal",
    "account",
    "signin",
]


def is_https(url):
    return url.startswith("https://")


def has_ip_address(url):
    try:
        parsed = urlparse(url)

        domain = parsed.hostname

        ipaddress.ip_address(domain)

        return True

    except (ValueError, TypeError):
        return False
    


def contains_suspicious_keywords(url):
    url = url.lower()

    found = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in url:
            found.append(keyword)

    return found


def get_domain_age(url):
    try:
        domain = urlparse(url).netloc

        info = whois.whois(domain)

        creation_date = info.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        age_days = (datetime.now() - creation_date).days

        return age_days

    except Exception:
        return None

def get_ssl_info(url):

    try:

        hostname = urlparse(url).hostname

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_sock:

                cert = secure_sock.getpeercert()

        return cert

    except Exception:
        return None


def parse_ssl_info(cert):

    if cert is None:
        return None

    expiry = cert["notAfter"]

    expiry_date = datetime.strptime(
        expiry,
        "%b %d %H:%M:%S %Y %Z"
    )

    days_remaining = (
        expiry_date - datetime.now()
    ).days

    return {
        "expiry_date": expiry_date,
        "days_remaining": days_remaining
    }


def get_redirect_chain(url):

    try:

        response = requests.get(
            url,
            allow_redirects=True,
            timeout=10
        )

        chain = [url]

        for item in response.history:
            chain.append(item.url)

        chain.append(response.url)

        return chain

    except Exception:
        return []


def get_issuer_name(cert):

    try:

        issuer = cert["issuer"]

        for item in issuer:

            for key, value in item:

                if key == "organizationName":
                    return value

        return "Unknown"

    except Exception:
        return "Unknown"

def get_domain_info(url):

    try:

        domain = urlparse(url).netloc

        if domain.startswith("www."):
            domain = domain[4:]

        info = whois.whois(domain)

        creation_date = info.creation_date
        expiration_date = info.expiration_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]

        return {
            "registrar": info.registrar,
            "country": info.country,
            "creation_date": creation_date,
            "expiration_date": expiration_date
        }

    except Exception:
        return None


def calculate_score(url):
    score = 100
    warnings = []
    ssl_data = None
    redirect_chain = get_redirect_chain(url)

    cert = get_ssl_info(url)

    if cert:
        ssl_data = parse_ssl_info(cert)
    
    if ssl_data:

        if ssl_data["days_remaining"] < 30:

            score -= 10

            warnings.append(
                "SSL certificate expires soon"
            )
    if len(redirect_chain) > 3:

        score -= 10

        warnings.append(
            f"Multiple redirects detected ({len(redirect_chain)-1})"
        )
    if not is_https(url):
        score -= 20
        warnings.append("Website is not using HTTPS")

    if has_ip_address(url):
        score -= 25
        warnings.append("URL uses an IP address")

    keywords = contains_suspicious_keywords(url)

    if keywords:
        score -= 10 * len(keywords)
        warnings.append(
            f"Suspicious keywords found: {', '.join(keywords)}"
        )
    

    domain_info = get_domain_info(url)
    age = get_domain_age(url)

    if age is not None:
        if age < 180:
            score -= 20
            warnings.append("Domain is very new")

    score = max(0, score)

    return (
    score,
    warnings,
    age,
    ssl_data,
    redirect_chain,
    domain_info
    )





if __name__ == "__main__":

    print(
        get_domain_info(
            "https://github.com"
        )
    )