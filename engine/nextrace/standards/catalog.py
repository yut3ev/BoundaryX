"""Small curated OWASP control catalog; intentionally not a complete standard."""
from typing import Dict

# Titles are short labels written for this application, not copied normative text.
CATALOG: Dict[str, dict] = {
    "WSTG-v42-INFO-01": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Conduct search-engine discovery review",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/",
    },
    "WSTG-v42-INFO-02": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Review publicly exposed web metadata",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/",
    },
    "WSTG-v42-CONF-01": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Review deployment and configuration practices",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/",
    },
    "WSTG-v42-ATHN-01": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Review authentication mechanisms",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/",
    },
    "WSTG-v42-ATHZ-01": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Review authorization boundaries",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/",
    },
    "WSTG-v42-SESS-01": {
        "standard": "OWASP WSTG", "version": "4.2",
        "title": "Review session management",
        "url": "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/",
    },
    "ASVS-5.0.0-V1.1.1": {
        "standard": "OWASP ASVS", "version": "5.0.0",
        "title": "Document security architecture and trust boundaries",
        "url": "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en",
    },
    "ASVS-5.0.0-V2.1.1": {
        "standard": "OWASP ASVS", "version": "5.0.0",
        "title": "Review password-based authentication requirements",
        "url": "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en",
    },
    "ASVS-5.0.0-V3.1.1": {
        "standard": "OWASP ASVS", "version": "5.0.0",
        "title": "Review session management requirements",
        "url": "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en",
    },
    "ASVS-5.0.0-V4.1.1": {
        "standard": "OWASP ASVS", "version": "5.0.0",
        "title": "Review access control design",
        "url": "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en",
    },
}
