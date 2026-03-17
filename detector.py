#!/usr/bin/env python3

import re
import base64
import urllib.parse
import hashlib
from typing import Tuple, List, Dict
from config import (
    MALICIOUS_PATTERNS, SUSPICIOUS_URL_PATTERNS, LEGITIMATE_PATTERNS,
    MALICIOUS_SIGNATURES, MALICIOUS_URLS
)


class ThreatDetector:

#init function
    def __init__(self):
        self.command_history = []
        self.url_history = []
        self.max_history = 100


        self._compile_patterns()
#compiles regex patterns
    def _compile_patterns(self):
        self.compiled_malicious_patterns = {}
        self.compiled_suspicious_patterns = {}
        self.compiled_legitimate_patterns = []

        for category, patterns in MALICIOUS_PATTERNS.items():
            self.compiled_malicious_patterns[category] = [
                re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                for pattern in patterns
            ]

        for category, patterns in SUSPICIOUS_URL_PATTERNS.items():
            self.compiled_suspicious_patterns[category] = [
                re.compile(pattern, re.IGNORECASE)
                for pattern in patterns
            ]

        self.compiled_legitimate_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in LEGITIMATE_PATTERNS
        ]

#main analysis function with threat level evaluation
    def analyze(self, event_type: str, data: str) -> Tuple[str, str, str]:

        if not isinstance(data, str) or len(data.strip()) == 0:
            return 'LEGITIMATE', 'Empty or invalid input', 'input_validation'

        if len(data) > 10000:
            data = data[:10000]

        data = self._sanitize_input(data)

        if event_type == 'command':
            return self._analyze_command(data)
        elif event_type == 'url':
            return self._analyze_url(data)
        else:
            return 'LEGITIMATE', 'Unknown event type', 'unknown'

#input sanitization
    def _sanitize_input(self, data: str) -> str:
        sanitized = ''.join(char for char in data if ord(char) >= 32 or char in '\n\t')
        return sanitized.strip()

#command analyzer for malicious patterns and behavior
    def _analyze_command(self, command: str) -> Tuple[str, str, str]:

        self.command_history.append(command)
        if len(self.command_history) > self.max_history:
            self.command_history.pop(0)

        signature_result = self._signature_detection_command(command)
        if signature_result[0] == 'MALICIOUS':
            return signature_result

        rule_result = self._rule_based_detection_command(command)
        if rule_result[0] in ['MALICIOUS', 'SUSPICIOUS']:
            return rule_result

        behavior_result = self._behavior_detection_command(command)
        if behavior_result[0] in ['MALICIOUS', 'SUSPICIOUS']:
            return behavior_result

        if self._is_legitimate_command(command):
            return 'LEGITIMATE', 'Matches legitimate pattern', 'whitelist'

        return 'LEGITIMATE', 'No threats detected', 'clean'

#analyzing url for malicious behavior
    def _analyze_url(self, url: str) -> Tuple[str, str, str]:

        self.url_history.append(url)
        if len(self.url_history) > self.max_history:
            self.url_history.pop(0)

        signature_result = self._signature_detection_url(url)
        if signature_result[0] == 'MALICIOUS':
            return signature_result

        rule_result = self._rule_based_detection_url(url)
        if rule_result[0] in ['MALICIOUS', 'SUSPICIOUS']:
            return rule_result

        behavior_result = self._behavior_detection_url(url)
        if behavior_result[0] in ['MALICIOUS', 'SUSPICIOUS']:
            return behavior_result

        return 'LEGITIMATE', 'No threats detected', 'clean'

#signature based detection for commands with exact matching
    def _signature_detection_command(self, command: str) -> Tuple[str, str, str]:

        command_lower = command.lower().strip()

        for signature in MALICIOUS_SIGNATURES:
            if signature.lower() in command_lower:
                return 'MALICIOUS', f'Matches known malicious signature', 'signature_match'

        return 'LEGITIMATE', 'No signature match', 'signature_clean'

#singnature based detection for urls with exact matching
    def _signature_detection_url(self, url: str) -> Tuple[str, str, str]:

        url_lower = url.lower().strip()

        if url_lower in [u.lower() for u in MALICIOUS_URLS]:
            return 'MALICIOUS', 'Matches known malicious URL', 'url_signature'

        return 'LEGITIMATE', 'No URL signature match', 'url_clean'

#rule based detection for commands using pattern matching
    def _rule_based_detection_command(self, command: str) -> Tuple[str, str, str]:

        malicious_matches = []

        for category, patterns in self.compiled_malicious_patterns.items():
            for pattern in patterns:
                if pattern.search(command):
                    malicious_matches.append(f"{category}: {pattern.pattern}")

        if malicious_matches:
            return 'MALICIOUS', f'Rule violations: {"; ".join(malicious_matches[:2])}', 'rule_based'

        return 'LEGITIMATE', 'No rule violations', 'rule_clean'

#rule based detection for urls using pattern matching
    def _rule_based_detection_url(self, url: str) -> Tuple[str, str, str]:
        suspicious_matches = []

        for category, patterns in self.compiled_suspicious_patterns.items():
            for pattern in patterns:
                if pattern.search(url):
                    suspicious_matches.append(f"{category}: {pattern.pattern}")

        if suspicious_matches:
            return 'SUSPICIOUS', f'Suspicious patterns: {"; ".join(suspicious_matches[:2])}', 'url_rule'

        return 'LEGITIMATE', 'No suspicious URL patterns', 'url_rule_clean'

#behavior detection for commands
    def _behavior_detection_command(self, command: str) -> Tuple[str, str, str]:
        suspicious_behaviors = []

        if self._has_encoded_content(command):
            suspicious_behaviors.append('Contains encoded content')

        if self._has_suspicious_chaining(command):
            suspicious_behaviors.append('Suspicious command chaining')

        if self._has_obfuscation(command):
            suspicious_behaviors.append('Command obfuscation detected')

        if self._has_rapid_command_variation():
            suspicious_behaviors.append('Rapid command variation pattern')

        if self._has_privilege_escalation(command):
            suspicious_behaviors.append('Potential privilege escalation')

        if len(suspicious_behaviors) >= 2:
            return 'MALICIOUS', f'Multiple suspicious behaviors: {"; ".join(suspicious_behaviors[:2])}', 'behavior'
        elif len(suspicious_behaviors) == 1:
            return 'SUSPICIOUS', f'Suspicious behavior: {suspicious_behaviors[0]}', 'behavior'

        return 'LEGITIMATE', 'No suspicious behaviors', 'behavior_clean'

#behavior detection for urls
    def _behavior_detection_url(self, url: str) -> Tuple[str, str, str]:
        suspicious_behaviors = []

        if self._is_url_shortener(url):
            suspicious_behaviors.append('URL shortener detected')

        if self._has_suspicious_file_extension(url):
            suspicious_behaviors.append('Suspicious file extension')

        if self._has_domain_flooding(url):
            suspicious_behaviors.append('Domain flooding pattern')

        if self._has_non_standard_port(url):
            suspicious_behaviors.append('Non-standard port')

        if len(suspicious_behaviors) >= 2:
            return 'SUSPICIOUS', f'Multiple URL behaviors: {"; ".join(suspicious_behaviors[:2])}', 'url_behavior'
        elif len(suspicious_behaviors) == 1:
            return 'SUSPICIOUS', f'Suspicious URL behavior: {suspicious_behaviors[0]}', 'url_behavior'

        return 'LEGITIMATE', 'No suspicious URL behaviors', 'url_behavior_clean'

#function for detection of encoded content in executed commands
    def _has_encoded_content(self, command: str) -> bool:

        base64_pattern = re.compile(r'[A-Za-z0-9+/]{16,}={0,2}')
        if base64_pattern.search(command):
            return True

        if 'base64' in command.lower():
            return True

        hex_pattern = re.compile(r'\\x[0-9a-fA-F]{2}')
        if len(hex_pattern.findall(command)) > 3:
            return True

        return False

#suspicious command chaining pattern checker
    def _has_suspicious_chaining(self, command: str) -> bool:
        dangerous_chains = ['&&', '||', ';', '|']
        chain_count = sum(command.count(chain) for chain in dangerous_chains)

        if chain_count > 1:  # Lowered threshold
            return True

        download_execute = re.compile(r'(curl|wget|powershell).*(\||&&).*(sh|bash|cmd|powershell|exec)', re.IGNORECASE)
        if download_execute.search(command):
            return True

        base64_execute = re.compile(r'base64\s*.*(\||&&)', re.IGNORECASE)
        if base64_execute.search(command):
            return True

        return False

#checker for command obfuscation
    def _has_obfuscation(self, command: str) -> bool:
        special_chars = ['"', "'", '`', '\\']
        special_count = sum(command.count(char) for char in special_chars)

        if special_count > len(command) * 0.1:  # More than 10% special characters
            return True

        mixed_case_pattern = re.compile(r'\b[a-z]+[A-Z]+[a-z]*\b')
        if len(mixed_case_pattern.findall(command)) > 2:
            return True

        return False

#checking for rapid variation of command types
    def _has_rapid_command_variation(self) -> bool:
        if len(self.command_history) < 5:
            return False

        recent_commands = self.command_history[-5:]
        command_types = set()

        for cmd in recent_commands:
            first_word = cmd.split()[0] if cmd.split() else ''
            command_types.add(first_word.lower())

        return len(command_types) >= 4

#priviledge escalation attempts
    def _has_privilege_escalation(self, command: str) -> bool:
        escalation_keywords = ['sudo', 'su', 'runas', 'elevate', 'admin', 'root']
        command_lower = command.lower()

        return any(keyword in command_lower for keyword in escalation_keywords)

#checks whether url is artificially shortened by service
    def _is_url_shortener(self, url: str) -> bool:
        shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'short.link', 'cutt.ly']
        return any(shortener in url.lower() for shortener in shorteners)

#checks for suppicious file extansion in url
    def _has_suspicious_file_extension(self, url: str) -> bool:
        suspicious_extensions = ['.exe', '.scr', '.bat', '.cmd', '.pif', '.com', '.jar']
        return any(ext in url.lower() for ext in suspicious_extensions)

#checks for domain flood on domain
    def _has_domain_flooding(self, url: str) -> bool:
        try:
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()
            domain_count = sum(1 for historical_url in self.url_history[-10:]
                               if domain in historical_url.lower())

            return domain_count > 5
        except:
            return False

#checks for uncommon port in url
    def _has_non_standard_port(self, url: str) -> bool:
        try:
            parsed = urllib.parse.urlparse(url)
            if parsed.port:
                standard_ports = [80, 443, 21, 22, 25, 53, 110, 143, 993, 995]
                return parsed.port not in standard_ports
            return False
        except:
            return False

#checks if command matches legitimate patterns
    def _is_legitimate_command(self, command: str) -> bool:
        for pattern in self.compiled_legitimate_patterns:
            if pattern.match(command.strip()):
                return True
        return False