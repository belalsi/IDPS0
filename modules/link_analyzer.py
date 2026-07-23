"""
وحدة تحليل الروابط - Link Analyzer Module
Detects phishing URLs and suspicious domains
"""

import re
from datetime import datetime
from urllib.parse import urlparse


class LinkAnalyzer:
    """Analyzes URLs for phishing and other threats"""

    def __init__(self):
        self.suspicious_tlds = {
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top',
            '.buzz', '.club', '.work', '.click', '.link', '.info',
            '.online', '.site', '.website', '.space', '.pw',
        }

        self.trusted_domains = {
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'facebook.com', 'twitter.com', 'github.com', 'linkedin.com',
            'youtube.com', 'instagram.com', 'paypal.com', 'netflix.com',
        }

        self.phishing_keywords = [
            'login', 'signin', 'verify', 'account', 'secure', 'update',
            'confirm', 'password', 'credential', 'banking', 'wallet',
            'suspended', 'unusual', 'alert', 'urgent', 'limited',
            'expire', 'immediately', 'click-here', 'free-gift',
        ]

        self.brand_impersonation = [
            'paypal', 'apple', 'microsoft', 'google', 'amazon',
            'facebook', 'netflix', 'bank', 'chase', 'wellsfargo',
            'instagram', 'whatsapp', 'telegram',
        ]

    def analyze(self, url):
        """Analyze a URL for phishing indicators"""
        if not url:
            return {
                'is_phishing': False,
                'risk_score': 0,
                'scan_details': 'No URL to analyze',
                'checks': {}
            }

        risk_score = 0
        checks = {}
        warnings = []

        # Parse URL
        try:
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
        except Exception:
            return {
                'is_phishing': True,
                'risk_score': 80,
                'scan_details': 'Invalid URL format',
                'checks': {'format': {'status': 'DANGEROUS', 'value': 'Invalid URL'}}
            }

        # Check HTTPS
        if parsed.scheme != 'https':
            risk_score += 10
            checks['protocol'] = {'status': 'WARNING', 'value': 'HTTP (not secure)'}
            warnings.append('Not using HTTPS')
        else:
            checks['protocol'] = {'status': 'OK', 'value': 'HTTPS'}

        # Check IP-based URL
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}'
        if re.match(ip_pattern, domain):
            risk_score += 30
            checks['ip_based'] = {'status': 'DANGEROUS', 'value': domain}
            warnings.append('IP-based URL - common phishing indicator')
        else:
            checks['ip_based'] = {'status': 'OK', 'value': 'Domain-based'}

        # Check suspicious TLD
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                risk_score += 15
                checks['tld'] = {'status': 'WARNING', 'value': tld}
                warnings.append(f'Suspicious TLD: {tld}')
                break
        else:
            checks['tld'] = {'status': 'OK', 'value': domain.split('.')[-1] if '.' in domain else 'N/A'}

        # Check domain length
        if len(domain) > 50:
            risk_score += 15
            checks['domain_length'] = {'status': 'WARNING', 'value': f'{len(domain)} characters'}
            warnings.append('Unusually long domain name')
        else:
            checks['domain_length'] = {'status': 'OK', 'value': f'{len(domain)} characters'}

        # Check number of subdomains
        subdomain_count = domain.count('.') - 1
        if subdomain_count > 3:
            risk_score += 15
            checks['subdomains'] = {'status': 'WARNING', 'value': f'{subdomain_count} subdomains'}
            warnings.append(f'Excessive subdomains: {subdomain_count}')
        else:
            checks['subdomains'] = {'status': 'OK', 'value': f'{subdomain_count} subdomain(s)'}

        # Check phishing keywords in URL
        found_keywords = [kw for kw in self.phishing_keywords if kw in (domain + path)]
        if found_keywords:
            risk_score += len(found_keywords) * 5
            checks['keywords'] = {'status': 'WARNING', 'value': ', '.join(found_keywords[:5])}
            warnings.append(f'Suspicious keywords: {", ".join(found_keywords[:5])}')
        else:
            checks['keywords'] = {'status': 'OK', 'value': 'None found'}

        # Check brand impersonation
        found_brands = []
        for brand in self.brand_impersonation:
            if brand in domain and domain not in self.trusted_domains:
                # Check if it's not a subdomain of the real brand
                real_domain = f'{brand}.com'
                if not domain.endswith(real_domain):
                    found_brands.append(brand)
                    risk_score += 25

        if found_brands:
            checks['brand_impersonation'] = {'status': 'DANGEROUS', 'value': ', '.join(found_brands)}
            warnings.append(f'Possible brand impersonation: {", ".join(found_brands)}')
        else:
            checks['brand_impersonation'] = {'status': 'OK', 'value': 'No impersonation detected'}

        # Check special characters in domain
        special_chars = [c for c in domain if c in '-_@!~%']
        if len(special_chars) > 3:
            risk_score += 10
            checks['special_chars'] = {'status': 'WARNING', 'value': f'{len(special_chars)} special chars'}
            warnings.append('Excessive special characters in domain')
        else:
            checks['special_chars'] = {'status': 'OK', 'value': f'{len(special_chars)} special char(s)'}

        risk_score = min(100, risk_score)

        return {
            'is_phishing': risk_score >= 40,
            'risk_score': risk_score,
            'url': url,
            'domain': domain,
            'scan_details': '; '.join(warnings) if warnings else 'URL appears safe',
            'checks': checks,
            'timestamp': datetime.now().isoformat()
        }
