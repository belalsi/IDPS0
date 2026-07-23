"""
مركز عمليات الأمن - SOC Manager Module
Security Operations Center simulation with SOAR automation
"""

from datetime import datetime, timedelta
import random


class SOCManager:
    """Virtual Security Operations Center Manager"""

    def __init__(self):
        # SOC Team Structure
        self.team = {
            'manager': {
                'name': 'SOC Manager',
                'name_en': 'SOC Manager',
                'role': 'manager',
                'status': 'active',
                'icon': 'fa-user-shield',
                'color': '#ff3366',
                'responsibilities': [
                    'Manage team and operations',
                    'Make critical decisions',
                    'Review final reports',
                    'Coordinate with upper management'
                ]
            },
            'advanced_analyst': {
                'name': 'Advanced Security Analyst',
                'name_en': 'Advanced Security Analyst',
                'role': 'advanced_analyst',
                'status': 'active',
                'icon': 'fa-user-secret',
                'color': '#00d4ff',
                'responsibilities': [
                    'Analyze advanced threats',
                    'Analyze malware',
                    'Digital forensics',
                    'Develop detection rules'
                ]
            },
            'operations_monitor': {
                'name': 'Operations Monitor',
                'name_en': 'Operations Monitor',
                'role': 'operations_monitor',
                'status': 'active',
                'icon': 'fa-desktop',
                'color': '#00ff88',
                'responsibilities': [
                    'Monitor dashboard',
                    'Triage initial alerts',
                    'Escalate suspicious incidents',
                    'Document events'
                ]
            }
        }

        # SOAR Automation Rules
        self.soar_rules = [
            {
                'id': 1,
                'name': 'Auto-Block Critical Threats',
                'name_ar': 'Auto-Block Critical Threats',
                'condition': 'severity == critical AND confidence > 90%',
                'action': 'block_ip',
                'status': 'active',
                'triggered_count': 0
            },
            {
                'id': 2,
                'name': 'Escalate High Severity',
                'name_ar': 'Escalate High Severity',
                'condition': 'severity == high AND type in [SQL_Injection, XSS]',
                'action': 'escalate_to_analyst',
                'status': 'active',
                'triggered_count': 0
            },
            {
                'id': 3,
                'name': 'Alert on Brute Force',
                'name_ar': 'Alert on Brute Force',
                'condition': 'type == brute_force AND attempts > 10',
                'action': 'alert_and_block',
                'status': 'active',
                'triggered_count': 0
            },
            {
                'id': 4,
                'name': 'Monitor Port Scans',
                'name_ar': 'Monitor Port Scans',
                'condition': 'type == port_scan',
                'action': 'log_and_watch',
                'status': 'active',
                'triggered_count': 0
            },
            {
                'id': 5,
                'name': 'Quarantine Malware',
                'name_ar': 'Quarantine Malware',
                'condition': 'type == malware AND confidence > 80%',
                'action': 'quarantine_and_alert',
                'status': 'active',
                'triggered_count': 0
            }
        ]

        # Incident response workflow
        self.workflow_stages = [
            {'id': 1, 'name': 'Monitor', 'name_en': 'Monitor', 'icon': 'fa-eye', 'color': '#00d4ff'},
            {'id': 2, 'name': 'Detect', 'name_en': 'Detect', 'icon': 'fa-search', 'color': '#ffaa00'},
            {'id': 3, 'name': 'Analyze', 'name_en': 'Analyze', 'icon': 'fa-microscope', 'color': '#ff6600'},
            {'id': 4, 'name': 'Respond', 'name_en': 'Respond', 'icon': 'fa-shield-alt', 'color': '#ff3366'},
            {'id': 5, 'name': 'Document', 'name_en': 'Document', 'icon': 'fa-file-alt', 'color': '#00ff88'},
        ]

    def process_threat(self, threat_data):
        """
        Process a detected threat through SOC workflow
        Returns response action and assigned role
        """
        severity = threat_data.get('severity', 'medium')
        confidence = threat_data.get('confidence', 0)
        attack_type = threat_data.get('attack_type', 'unknown')

        # Determine response based on severity and confidence
        if severity == 'critical' and confidence > 90:
            return {
                'action': 'auto_block',
                'assigned_to': self.team['manager'],
                'priority': 'P1',
                'soar_rule': 'Auto-Block Critical Threats',
                'workflow_stage': self.workflow_stages[3],  # Respond
                'description': f'Auto-blocked {threat_data.get("source_ip", "N/A")} - Critical Threat',
                'timestamp': datetime.now().isoformat()
            }
        elif severity in ['critical', 'high']:
            return {
                'action': 'escalate',
                'assigned_to': self.team['advanced_analyst'],
                'priority': 'P2',
                'soar_rule': 'Escalate High Severity',
                'workflow_stage': self.workflow_stages[2],  # Analyze
                'description': f'Escalated to Advanced Analyst - {attack_type}',
                'timestamp': datetime.now().isoformat()
            }
        elif severity == 'medium':
            return {
                'action': 'investigate',
                'assigned_to': self.team['operations_monitor'],
                'priority': 'P3',
                'soar_rule': 'Monitor and Log',
                'workflow_stage': self.workflow_stages[1],  # Detect
                'description': f'Monitoring suspicious activity - {attack_type}',
                'timestamp': datetime.now().isoformat()
            }
        else:
            return {
                'action': 'log',
                'assigned_to': self.team['operations_monitor'],
                'priority': 'P4',
                'soar_rule': 'Log Only',
                'workflow_stage': self.workflow_stages[0],  # Monitor
                'description': f'Logged activity for review - {attack_type}',
                'timestamp': datetime.now().isoformat()
            }

    def get_team_status(self):
        """Get current SOC team status"""
        return self.team

    def get_soar_rules(self):
        """Get SOAR automation rules"""
        return self.soar_rules

    def get_workflow(self):
        """Get incident response workflow stages"""
        return self.workflow_stages

    def get_dashboard_data(self, db_callback=None):
        """Get SOC dashboard summary data using real DB data when available."""
        stats = {
            'active_incidents': 0,
            'resolved_today': 0,
            'avg_response_time': 'N/A',
            'team_status': 'operational',
            'soar_automations': sum(r['triggered_count'] for r in self.soar_rules),
        }

        if db_callback:
            try:
                active = db_callback("SELECT COUNT(*) as count FROM soc_incidents WHERE status IN ('open', 'investigating', 'contained')", one=True)
                if active:
                    stats['active_incidents'] = active.get('count', 0)

                resolved = db_callback("SELECT COUNT(*) as count FROM soc_incidents WHERE status IN ('resolved', 'closed') AND DATE(updated_at) = CURDATE()", one=True)
                if resolved:
                    stats['resolved_today'] = resolved.get('count', 0)

                avg_resp = db_callback("""
                    SELECT AVG(TIMESTAMPDIFF(MINUTE, created_at, updated_at)) as avg_mins
                    FROM soc_incidents WHERE status IN ('resolved', 'closed')
                """, one=True)
                if avg_resp and avg_resp.get('avg_mins') is not None:
                    stats['avg_response_time'] = f"{int(avg_resp['avg_mins'])} min"
                else:
                    stats['avg_response_time'] = 'N/A'
            except Exception:
                pass  # Fallback to default 0 values

        return {
            'team': self.team,
            'soar_rules': self.soar_rules,
            'workflow': self.workflow_stages,
            'stats': stats
        }

