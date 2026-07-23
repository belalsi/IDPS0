"""
وحدة تحليل الملفات - File Analyzer Module
Detects malicious files by extension, MIME type, and signatures
"""

from datetime import datetime


class FileAnalyzer:
    """Analyzes files for potential malware indicators"""

    def __init__(self):
        self.dangerous_extensions = {
            '.exe', '.bat', '.cmd', '.com', '.vbs', '.vbe', '.js', '.jse',
            '.wsf', '.wsh', '.ps1', '.psc1', '.scr', '.pif', '.msi',
            '.hta', '.cpl', '.inf', '.reg', '.rgs', '.sct', '.shb',
            '.sys', '.dll', '.ocx', '.crt', '.ins', '.isp',
        }

        self.suspicious_extensions = {
            '.php', '.asp', '.aspx', '.jsp', '.py', '.rb', '.pl',
            '.cgi', '.sh', '.bash', '.jar', '.war', '.apk',
            '.macro', '.xlsm', '.docm', '.pptm',
        }

        self.dangerous_mime_types = {
            'application/x-executable',
            'application/x-msdownload',
            'application/x-msdos-program',
            'application/x-shellscript',
            'application/x-httpd-php',
            'application/javascript',
            'text/x-shellscript',
        }

        # Known malware signatures (hex patterns at file start)
        self.malware_signatures = {
            'MZ': 'Windows Executable (PE)',
            '7f454c46': 'Linux Executable (ELF)',
            '504b0304': 'ZIP Archive (possible payload)',
            'd0cf11e0': 'MS Office Document (possible macro)',
            '25504446': 'PDF (possible embedded script)',
        }

    def analyze(self, filename, file_size=0, mime_type='', file_header=''):
        """
        Analyze a file for malicious indicators
        """
        if not filename:
            return {
                'is_malicious': False,
                'risk_score': 0,
                'scan_details': 'No file to analyze',
                'checks': {}
            }

        risk_score = 0
        checks = {}
        warnings = []

        # Check extension
        ext = self._get_extension(filename)
        if ext in self.dangerous_extensions:
            risk_score += 40
            checks['extension'] = {'status': 'DANGEROUS', 'value': ext}
            warnings.append(f'Dangerous file extension: {ext}')
        elif ext in self.suspicious_extensions:
            risk_score += 20
            checks['extension'] = {'status': 'SUSPICIOUS', 'value': ext}
            warnings.append(f'Suspicious file extension: {ext}')
        else:
            checks['extension'] = {'status': 'OK', 'value': ext}

        # Check double extension (e.g., file.pdf.exe)
        if self._has_double_extension(filename):
            risk_score += 30
            checks['double_extension'] = {'status': 'DANGEROUS', 'value': filename}
            warnings.append('Double extension detected - common evasion technique')
        else:
            checks['double_extension'] = {'status': 'OK', 'value': 'No double extension'}

        # Check MIME type
        if mime_type in self.dangerous_mime_types:
            risk_score += 25
            checks['mime_type'] = {'status': 'DANGEROUS', 'value': mime_type}
            warnings.append(f'Dangerous MIME type: {mime_type}')
        else:
            checks['mime_type'] = {'status': 'OK', 'value': mime_type or 'N/A'}

        # Check file size anomalies
        if file_size > 0:
            if file_size > 100 * 1024 * 1024:  # > 100MB
                risk_score += 10
                checks['file_size'] = {'status': 'WARNING', 'value': f'{file_size / (1024*1024):.1f} MB'}
                warnings.append('Unusually large file')
            elif file_size < 100 and ext in self.dangerous_extensions:
                risk_score += 15
                checks['file_size'] = {'status': 'WARNING', 'value': f'{file_size} bytes'}
                warnings.append('Very small executable - possible dropper')
            else:
                checks['file_size'] = {'status': 'OK', 'value': f'{file_size / 1024:.1f} KB'}

        # Check file header signatures
        if file_header:
            sig_result = self._check_signatures(file_header)
            if sig_result:
                risk_score += 15
                checks['signature'] = {'status': 'WARNING', 'value': sig_result}
                warnings.append(f'File signature: {sig_result}')

        risk_score = min(100, risk_score)

        return {
            'is_malicious': risk_score >= 40,
            'risk_score': risk_score,
            'filename': filename,
            'file_extension': ext,
            'scan_details': '; '.join(warnings) if warnings else 'File appears clean',
            'checks': checks,
            'timestamp': datetime.now().isoformat()
        }

    def _get_extension(self, filename):
        """Get file extension in lowercase"""
        if '.' in filename:
            return '.' + filename.rsplit('.', 1)[-1].lower()
        return ''

    def _has_double_extension(self, filename):
        """Check for double extensions (e.g., file.pdf.exe)"""
        parts = filename.rsplit('.', 2)
        if len(parts) >= 3:
            ext1 = '.' + parts[-2].lower()
            ext2 = '.' + parts[-1].lower()
            if ext2 in self.dangerous_extensions:
                return True
        return False

    def _check_signatures(self, header):
        """Check file header against known signatures"""
        header_hex = header.encode().hex() if isinstance(header, str) else header.hex()
        for sig, desc in self.malware_signatures.items():
            if header_hex.lower().startswith(sig.lower()):
                return desc
        return None
