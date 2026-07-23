"""
وحدة تحليل الحمولات - Payload Analyzer Module
Detects SQL Injection, XSS, and Command Injection attacks
"""

import re
from datetime import datetime


class PayloadAnalyzer:
    """Analyzes text payloads for injection attacks"""

    def __init__(self):
        # ============================================================
        # SQL Injection patterns (35+ signatures)
        # ============================================================
        self.sql_patterns = [
            # --- Basic SQL keywords ---
            r"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE|EXEC|EXECUTE)\b)",
            r"('(\s)*(OR|AND)(\s)*')",
            r"(--(\\s)*$)",
            r"(;(\s)*(DROP|DELETE|INSERT|UPDATE))",
            r"(\b(OR|AND)\b\s+\d+\s*=\s*\d+)",
            r"(UNION(\s)+SELECT)",
            r"(INTO(\s)+OUTFILE)",
            r"(LOAD_FILE)",
            r"(BENCHMARK\s*\()",
            r"(SLEEP\s*\()",
            r"(WAITFOR\s+DELAY)",
            r"('\s*;\s*--)",
            r"(1\s*=\s*1)",
            r"('\s*OR\s+'[^']*'\s*=\s*'[^']*')",
            r"(admin'\s*--)",
            # --- Bypass & Obfuscation techniques ---
            r"(?i)(CHAR\s*\(\s*\d+(\s*,\s*\d+)*\s*\))",         # CHAR() encoding
            r"(?i)(CONCAT\s*\()",                                  # CONCAT() string building
            r"(?i)(CONCAT_WS\s*\()",                               # CONCAT_WS
            r"(?i)(GROUP_CONCAT\s*\()",                            # GROUP_CONCAT
            r"(?i)(0x[0-9a-f]{4,})",                               # Hex encoded strings
            r"(?i)(CONVERT\s*\()",                                  # CONVERT() type casting
            r"(?i)(CAST\s*\()",                                     # CAST()
            r"(?i)(/\*[\s\S]*?\*/)",                               # Inline SQL comments /* */
            r"(?i)(/\*!.*?\*/)",                                    # MySQL conditional comments /*!*/
            r"(?i)(INFORMATION_SCHEMA)",                            # Schema enumeration
            r"(?i)(EXTRACTVALUE\s*\()",                             # XML error-based SQLi
            r"(?i)(UPDATEXML\s*\()",                                # XML-based SQLi
            r"(?i)(@@(version|datadir|hostname|basedir))",          # System variables
            r"(?i)(pg_sleep\s*\()",                                 # PostgreSQL time-based
            r"(?i)(dbms_pipe\.receive_message)",                    # Oracle time-based
            r"(?i)(UTL_INADDR\.get_host_address)",                  # Oracle DNS lookup
            r"(?i)(xp_cmdshell)",                                   # MSSQL command exec
            r"(?i)(sp_executesql)",                                 # MSSQL dynamic SQL
            r"(?i)(HAVING\s+\d+\s*=\s*\d+)",                       # HAVING clause injection
            r"(?i)(ORDER\s+BY\s+\d{2,})",                          # ORDER BY enumeration
        ]

        # ============================================================
        # XSS patterns (30+ signatures)
        # ============================================================
        self.xss_patterns = [
            # --- Classic XSS ---
            r"(<script[^>]*>)",
            r"(javascript\s*:)",
            r"(on(load|error|click|mouseover|submit|focus|blur)\s*=)",
            r"(<\s*img[^>]+src\s*=\s*['\"]?javascript)",
            r"(<\s*iframe)",
            r"(<\s*object)",
            r"(<\s*embed)",
            r"(<\s*applet)",
            r"(document\.(cookie|location|write|domain))",
            r"(window\.(location|open|name))",
            r"(alert\s*\()",
            r"(eval\s*\()",
            r"(String\.fromCharCode)",
            r"(atob\s*\()",
            # --- SVG/HTML5 XSS Vectors ---
            r"(?i)(<\s*svg[^>]*\bon\w+\s*=)",                     # <svg onload=>
            r"(?i)(<\s*svg[^>]*>)",                                 # SVG tags
            r"(?i)(<\s*math[^>]*>)",                                # MathML XSS
            r"(?i)(<\s*marquee[^>]*\bon\w+\s*=)",                  # marquee events
            r"(?i)(<\s*details[^>]*\bon\w+\s*=)",                  # details/summary
            r"(?i)(<\s*video[^>]*\bon\w+\s*=)",                    # video events
            r"(?i)(<\s*audio[^>]*\bon\w+\s*=)",                    # audio events
            r"(?i)(<\s*body[^>]*\bon\w+\s*=)",                     # body events
            r"(?i)(<\s*input[^>]*\bon\w+\s*=)",                    # input events
            # --- DOM-based XSS ---
            r"(?i)(\.innerHTML\s*=)",                               # innerHTML assignment
            r"(?i)(\.outerHTML\s*=)",                                # outerHTML assignment
            r"(?i)(\.insertAdjacentHTML\s*\()",                     # insertAdjacentHTML
            r"(?i)(\.write\s*\()",                                  # document.write
            r"(?i)(\.writeln\s*\()",                                # document.writeln
            # --- Template Injection ---
            r"(\{\{.*?\}\})",                                       # Template {{}} expressions
            r"(\$\{.*?\})",                                         # Template ${} expressions
            # --- Advanced Event Handlers ---
            r"(?i)(on(animationend|animationstart|transitionend|pointerover|dragstart|drag|contextmenu|wheel|input|change|reset|select|copy|cut|paste)\s*=)",
            # --- Encoding & Bypass ---
            r"(?i)(&#x?[0-9a-f]+;)",                               # HTML entity encoding
            r"(?i)(data\s*:\s*text/html)",                          # data: URI XSS
        ]

        # ============================================================
        # Command Injection patterns (22+ signatures)
        # ============================================================
        self.cmd_patterns = [
            # --- Linux/Unix ---
            r"(;\s*(ls|cat|rm|wget|curl|nc|bash|sh|python|perl|ruby|php|id|whoami|uname|ifconfig|ip\s))",
            r"(\|\s*(ls|cat|rm|wget|curl|nc|bash|sh|id|whoami|uname))",
            r"(\$\(.*\))",                                          # $(command)
            r"(`[^`]+`)",                                           # `command`
            r"(&&\s*(ls|cat|rm|wget|curl|nc|bash|sh|id|whoami))",
            r"(\|\|\s*(ls|cat|rm|wget|curl|nc|bash|sh|id|whoami))",
            r"(/etc/passwd)",
            r"(/etc/shadow)",
            r"(\.\.\/)",
            r"(%0[aAdD])",                                          # CRLF injection
            r"(;(\s)*shutdown)",
            r"(\bnc\s+-[a-z]*\s+)",                                # netcat
            r"(\bchmod\s+[0-7]{3,4}\s)",                           # chmod
            r"(\bchown\s+)",                                        # chown
            r"(\bmkfifo\s+)",                                       # mkfifo (named pipe for reverse shell)
            r"(?i)(\b(ncat|socat|telnet)\s+)",                     # network tools
            # --- Windows-specific ---
            r"(?i)(cmd\s*/\s*[cCkK]\s+)",                          # cmd /c
            r"(?i)(powershell\s+(-\w+\s+)*)",                      # powershell commands
            r"(?i)(Invoke-(Expression|WebRequest|RestMethod)\b)",   # PowerShell cmdlets
            r"(?i)(\bIEX\s*\()",                                    # IEX shorthand
            r"(?i)(-[Ee]ncoded[Cc]ommand\s+)",                     # Encoded PowerShell
            r"(?i)(certutil\s+-urlcache)",                          # certutil download trick
        ]
        
        # ============================================================
        # Web Scanner & Path Traversal patterns (17+ signatures)
        # ============================================================
        self.scanner_patterns = [
            # --- Scanner User-Agents & Fingerprints ---
            r"(?i)(nikto|nmap|sqlmap|dirbuster|gobuster|fuzz|masscan|zmap)",
            r"(?i)(wpscan|wfuzz|hydra|medusa|nessus|openvas|acunetix|burpsuite)",
            r"(?i)(/nmaplowercheck)",
            r"(?i)(HNAP1)",
            # --- Path Traversal (basic) ---
            r"((?:\.\./){2,}|(?:\.\.\\){2,})",                     # ../../ or ..\..\
            r"(?i)(/etc/passwd|/etc/shadow|/windows/win\.ini|/windows/system32)",
            # --- Path Traversal (encoded) ---
            r"(?i)(%2e%2e[%/\\])",                                  # URL encoded ../
            r"(?i)(%252e%252e)",                                     # Double URL encoded
            r"(?i)(\.\.%c0%af|\.\.%c1%9c)",                         # Unicode / overlong UTF-8
            r"(?i)(\.\.%ef%bc%8f)",                                  # Fullwidth solidus
            r"(?i)(%00)",                                            # Null byte injection
            # --- Sensitive file probing ---
            r"(?i)(\.git/(HEAD|config|index))",                      # Git repo exposure
            r"(?i)(\.(env|htaccess|htpasswd|DS_Store)\b)",           # Config file probing
            r"(?i)(wp-config\.php|web\.config|\.aws/credentials)",   # Known sensitive files
            r"(?i)(/\.well-known/)",                                 # Well-known probing
            r"(?i)((\.(jsp|php|asp|aspx|cgi|pl))(\?|%3f))",         # Script probing with params
            r"(?i)(/admin|/manager|/console|/phpmyadmin|/wp-admin)", # Admin panel probing
        ]
        
    def _check_sql_ast(self, text):
        """
        Use sqlparse Abstract Syntax Tree to detect SQL injection intent
        bypassing simple regex filters by understanding statement structures.
        """
        try:
            import sqlparse
            
            # If the parser finds multiple distinct statements in what should be a single text field
            statements = sqlparse.parse(text)
            if len(statements) > 1:
                return {'score': 2, 'matches': ["[AST] Multiple SQL statements detected (Batch execution attack)"]}
                
            for stmt in statements:
                # Check for comment tokens which are huge indicators of injection (`--`, `#`, `/*`)
                for token in stmt.tokens:
                    if isinstance(token, sqlparse.sql.Comment):
                        return {'score': 2, 'matches': ["[AST] SQL Comment token detected inside payload input"]}
                        
                # Check for DML operations that shouldn't typically be sent from client inputs
                if stmt.get_type() in ('DELETE', 'DROP', 'UPDATE', 'INSERT', 'ALTER'):
                    return {'score': 3, 'matches': [f"[AST] Dangerous DML statement type detected: {stmt.get_type()}"]}
                    
            return {'score': 0, 'matches': []}
        except ImportError:
            # Fallback to 0 if sqlparse isn't available
            return {'score': 0, 'matches': []}
        except Exception as e:
            # Safely fail if parsing crashes
            return {'score': 0, 'matches': []}

    def analyze(self, payload):
        """
        Analyze a payload for malicious content
        Returns dict with type, risk_score, details
        """
        if not payload or not isinstance(payload, str):
            return {
                'is_malicious': False,
                'payload_type': 'clean',
                'risk_score': 0,
                'details': 'No payload to analyze',
                'matches': []
            }

        # Basic Regex Analysis
        results = {
            'sql_injection': self._check_patterns(payload, self.sql_patterns),
            'xss': self._check_patterns(payload, self.xss_patterns),
            'command_injection': self._check_patterns(payload, self.cmd_patterns),
            'web_scanner': self._check_patterns(payload, self.scanner_patterns),
        }
        
        # Advanced Enterprise AST Analysis for SQLi
        ast_results = self._check_sql_ast(payload)
        if ast_results['score'] > 0:
            results['sql_injection']['score'] += ast_results['score']
            results['sql_injection']['matches'].extend(ast_results['matches'])

        # Determine the most likely attack type
        # Priority fix: Command Injection patterns are very specific (;cat, |whoami, etc.)
        # When they match, they should take priority over SQL Injection which has
        # broader patterns (semicolons, /etc/passwd) that also match OS commands.
        cmd_score = results['command_injection']['score']
        sql_score = results['sql_injection']['score']
        
        if cmd_score > 0 and sql_score > 0:
            # Check if cmd-specific patterns matched (not just generic overlaps)
            cmd_matches_str = ' '.join(results['command_injection']['matches'])
            has_os_cmd = any(kw in cmd_matches_str.lower() for kw in [
                'cat', 'ls', 'rm', 'wget', 'curl', 'bash', 'sh', 'id', 'whoami',
                'uname', 'ifconfig', 'chmod', 'chown', 'nc', 'python', 'perl',
                'powershell', 'cmd', 'invoke-', 'iex', 'certutil', 'shutdown',
            ])
            if has_os_cmd:
                # Boost command injection score to ensure correct classification
                results['command_injection']['score'] += 3

        max_type = max(results, key=lambda k: results[k]['score'])
        max_result = results[max_type]

        if max_result['score'] > 0:
            # Calculate risk score (0-100)
            risk_score = min(100, max_result['score'] * 25)
            
            type_names = {
                'sql_injection': 'SQL Injection - حقن SQL',
                'xss': 'XSS - البرمجة عبر المواقع',
                'command_injection': 'Command Injection - حقن الأوامر',
                'web_scanner': 'Web Vulnerability Scan - فحص ثغرات آلي'
            }

            return {
                'is_malicious': True,
                'payload_type': max_type,
                'payload_type_name': type_names[max_type],
                'risk_score': risk_score,
                'details': f'Detected {len(max_result["matches"])} suspicious pattern(s)',
                'matches': max_result['matches'],
                'all_results': {k: {'score': v['score'], 'matches': v['matches']} for k, v in results.items()},
                'timestamp': datetime.now().isoformat()
            }

        return {
            'is_malicious': False,
            'payload_type': 'clean',
            'risk_score': 0,
            'details': 'No malicious patterns detected',
            'matches': [],
            'timestamp': datetime.now().isoformat()
        }

    def _check_patterns(self, text, patterns):
        """Check text against a list of regex patterns"""
        matches = []
        for pattern in patterns:
            found = re.findall(pattern, text, re.IGNORECASE)
            if found:
                matches.extend([str(m) if isinstance(m, str) else str(m[0]) for m in found])
        return {'score': len(matches), 'matches': matches[:10]}  # Cap at 10 matches
