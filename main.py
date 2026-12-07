
import argparse
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import re

import requests
import certifi


SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps prevent cross-site scripting and content injection.",
    "Strict-Transport-Security": "Enforces secure HTTPS connections.",
    "X-Frame-Options": "Helps prevent clickjacking attacks.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing.",
    "Referrer-Policy": "Controls how much referrer information is shared.",
    "Permissions-Policy": "Controls access to browser features.",
}



def normalize_url(url):
    url = url.strip()

    if not url or any(char.isspace() for char in url):
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    if (
        parsed.scheme not in ("http", "https")
        or not hostname
        or not re.fullmatch(r"[A-Za-z0-9.-]+", hostname)
        or hostname.startswith(".")
        or hostname.endswith(".")
        or ".." in hostname
    ):
        raise ValueError("Please enter a valid HTTP or HTTPS URL.")

    return url

def check_headers(url):
    print("\n[1] HTTP SECURITY HEADERS AUDIT")
    print("-" * 55)

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "CodeNova-Security-Auditor/1.0"
            }
        )

        print("Final URL:", response.url)
        print("HTTP Status Code:", response.status_code)

        results = {}

        for header, description in SECURITY_HEADERS.items():
            if header in response.headers:
                print(f"[FOUND] {header}: {response.headers[header]}")
                results[header] = True
            else:
                print(f"[MISSING] {header}")
                print("Recommendation:", description)
                results[header] = False

        return results

    except requests.exceptions.RequestException as error:
        print("[ERROR] Unable to connect:", error)
        return None


def get_certificate_name(cert_field):
    if not cert_field:
        return "Not available"

    return ", ".join(
        f"{key}={value}"
        for group in cert_field
        for key, value in group
    )

def check_tls(url):
    print("\n[2] TLS CERTIFICATE AUDIT")
    print("-" * 55)

    parsed = urlparse(url)

    if parsed.scheme != "https":
        print("[NOT APPLICABLE] The URL does not use HTTPS.")
        return None

    hostname = parsed.hostname
    port = parsed.port or 443

    try:
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (hostname, port), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

                tls_details = {
                    "status": True,
                    "version": secure_connection.version(),
                    "cipher": secure_connection.cipher()[0],
                    "subject": get_certificate_name(
                        certificate.get("subject")
                    ),
                    "issuer": get_certificate_name(
                        certificate.get("issuer")
                    ),
                }

                expiry_timestamp = ssl.cert_time_to_seconds(
                    certificate["notAfter"]
                )

                expiry_date = datetime.fromtimestamp(
                    expiry_timestamp, tz=timezone.utc
                )

                current_date = datetime.now(timezone.utc)
                days_remaining = (expiry_date - current_date).days

                tls_details["expiry"] = expiry_date.isoformat()
                tls_details["days_remaining"] = days_remaining

                print("[SUCCESS] TLS certificate validation passed.")
                print("TLS Version:", tls_details["version"])
                print("Cipher:", tls_details["cipher"])
                print("Subject:", tls_details["subject"])
                print("Issuer:", tls_details["issuer"])
                print("Certificate Expiry:", tls_details["expiry"])
                print("Days Remaining:", days_remaining)

                if days_remaining <= 30:
                    print("[WARNING] Certificate expires within 30 days.")

                if days_remaining < 0:
                    print("[WARNING] Certificate has expired.")
                    tls_details["status"] = False

                return tls_details

    except (OSError, ssl.SSLError, ValueError, KeyError) as error:
        print("[FAILED] TLS certificate validation failed.")
        print("Details:", error)

        return {
            "status": False,
            "error": str(error)
        }
def calculate_score(header_results, tls_result):
    checks = []

    if header_results is not None:
        checks.extend(header_results.values())

    if isinstance(tls_result, dict):
        checks.append(tls_result.get("status", False))
    elif tls_result is not None:
        checks.append(tls_result)

    if not checks:
        return 0

    passed = sum(checks)
    total = len(checks)

    return round((passed / total) * 100)

def generate_report(header_results, tls_result, score):
    print("\n" + "=" * 60)
    print(" FINAL SECURITY AUDIT REPORT")
    print("=" * 60)

    print(f"\nSecurity Posture Score: {score}/100")

    if score >= 80:
        print("Assessment: GOOD")
    elif score >= 50:
        print("Assessment: MODERATE")
    else:
        print("Assessment: NEEDS IMPROVEMENT")

    print("\nHTTP SECURITY HEADERS")
    print("-" * 60)

    if header_results is None:
        print("Header audit could not be completed.")
    else:
        for header, found in header_results.items():
            status = "FOUND" if found else "MISSING"
            print(f"[{status}] {header}")

            if not found:
                print("  Recommendation:", SECURITY_HEADERS[header])

    print("\nTLS CERTIFICATE DETAILS")
    print("-" * 60)

    if tls_result is None:
        print("TLS audit: Not applicable (HTTP URL).")

    elif isinstance(tls_result, dict):
        if tls_result.get("status"):
            print("TLS certificate validation: PASSED")
        else:
            print("TLS certificate validation: FAILED")

        for key in (
            "version", "cipher", "subject",
            "issuer", "expiry", "days_remaining"
        ):
            if key in tls_result:
                print(f"{key.replace('_', ' ').title()}: {tls_result[key]}")

        if "error" in tls_result:
            print("Error:", tls_result["error"])

    else:
        print("TLS certificate validation:",
              "PASSED" if tls_result else "FAILED")

    print("\nNote: This score covers only the selected security headers")
    print("and TLS certificate validation. It is not a complete")
    print("assessment of the website's security.")
    print("=" * 60)

def save_audit_report(target, header_results, tls_result, score):
    report = [
        "# HTTP Security Audit Report",
        "",
        f"**Target:** {target}",
        f"**Date (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"**Security Posture Score:** {score}/100",
        "",
        "## HTTP Security Headers",
        ""
    ]

    if header_results is None:
        report.append("Header audit could not be completed.")
    else:
        for header, found in header_results.items():
            status = "FOUND" if found else "MISSING"
            report.append(f"- [{status}] {header}")

            if not found:
                report.append(
                    f"  - Recommendation: {SECURITY_HEADERS[header]}"
                )

    report.extend([
        "",
        "## TLS Certificate Audit",
        ""
    ])

    if tls_result is None:
        report.append("TLS audit not applicable (HTTP URL).")

    elif isinstance(tls_result, dict):
        status = "PASSED" if tls_result.get("status") else "FAILED"
        report.append(f"TLS certificate validation: **{status}**")

        for key in (
            "version", "cipher", "subject",
            "issuer", "expiry", "days_remaining"
        ):
            if key in tls_result:
                report.append(
                    f"- **{key.replace('_', ' ').title()}:** "
                    f"{tls_result[key]}"
                )

        if "error" in tls_result:
            report.append(f"- **Error:** {tls_result['error']}")

    else:
        status = "PASSED" if tls_result else "FAILED"
        report.append(f"TLS certificate validation: **{status}**")

    report.extend([
        "",
        "## Assessment",
        "",
        "This score covers only the selected HTTP security headers "
        "and TLS certificate validation.",
        "It is not a complete assessment of the website's security."
    ])

    with open("audit_report.md", "w", encoding="utf-8") as file:
        file.write("\n".join(report))

    print("\n[+] Audit report saved as audit_report.md")



def main():
    parser = argparse.ArgumentParser(
        description="CodeNova HTTP Security Headers and TLS Auditor"
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="Website URL to audit, for example https://example.com"
    )

    args = parser.parse_args()

    print("=" * 60)
    print(" CODENOVA HTTP SECURITY HEADERS & TLS AUDITOR")
    print("=" * 60)

    target = args.url or input("Enter website URL: ")

    try:
        target = normalize_url(target)

        print("\nTarget:", target)

        header_results = check_headers(target)
        tls_result = check_tls(target)

        if header_results is None and tls_result is None:
            print("\nAudit could not be completed.")
            return

        score = calculate_score(header_results, tls_result)
        generate_report(header_results, tls_result, score)
        save_audit_report(target, header_results, tls_result, score)

    except ValueError as error:
        print("Input Error:", error)


if __name__ == "__main__":
    main()
