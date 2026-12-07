# HTTP Security Audit Report

**Target:** https://www.google.com
**Date (UTC):** 2026-12-07T08:59:29.443978+00:00
**Security Posture Score:** 29/100

## HTTP Security Headers

- [MISSING] Content-Security-Policy
  - Recommendation: Helps prevent cross-site scripting and content injection.
- [MISSING] Strict-Transport-Security
  - Recommendation: Enforces secure HTTPS connections.
- [FOUND] X-Frame-Options
- [MISSING] X-Content-Type-Options
  - Recommendation: Prevents MIME-type sniffing.
- [MISSING] Referrer-Policy
  - Recommendation: Controls how much referrer information is shared.
- [MISSING] Permissions-Policy
  - Recommendation: Controls access to browser features.

## TLS Certificate Audit

TLS certificate validation: **PASSED**
- **Version:** TLSv1.3
- **Cipher:** TLS_AES_256_GCM_SHA384
- **Subject:** commonName=www.google.com
- **Issuer:** countryName=US, organizationName=Google Trust Services, commonName=WE2
- **Expiry:** 2027-01-26T08:29:36+00:00
- **Days Remaining:** 49

## Assessment

This score covers only the selected HTTP security headers and TLS certificate validation.
It is not a complete assessment of the website's security.