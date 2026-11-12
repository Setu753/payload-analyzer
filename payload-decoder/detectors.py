import re
import base64
import json


def find_all(pattern, text):
    return bool(re.search(pattern, text, re.IGNORECASE))


def detect_sqli(text):
    findings = []

    patterns = [
        (
            "UNION SELECT",
            r"\bunion\s+(all\s+)?select\b",
            "high",
        ),
        (
            "Boolean condition",
            r"(?:\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
            "high",
        ),
        (
            "SQL comment",
            r"(--|#|/\*)",
            "medium",
        ),
        (
            "Time-based SQL expression",
            r"\b(sleep|pg_sleep|benchmark)\s*\(",
            "high",
        ),
        (
            "WAITFOR DELAY",
            r"\bwaitfor\s+delay\b",
            "high",
        ),
        (
            "SQL SELECT",
            r"\bselect\b.+\bfrom\b",
            "medium",
        ),
        (
            "SQL INSERT",
            r"\binsert\s+into\b",
            "medium",
        ),
        (
            "SQL UPDATE",
            r"\bupdate\s+\w+\s+set\b",
            "medium",
        ),
        (
            "SQL DELETE",
            r"\bdelete\s+from\b",
            "medium",
        ),
        (
            "SQL DROP",
            r"\bdrop\s+(table|database|view)\b",
            "high",
        ),
    ]

    for name, pattern, severity in patterns:
        if find_all(pattern, text):
            findings.append({
                "type": "SQLi",
                "name": name,
                "severity": severity,
            })

    return findings


def detect_xss(text):
    findings = []

    patterns = [
        (
            "HTML script tag",
            r"<\s*script\b",
            "high",
        ),
        (
            "JavaScript URI",
            r"javascript\s*:",
            "high",
        ),
        (
            "Event handler",
            r"\bon(?:error|load|click|mouseover|focus)\s*=",
            "high",
        ),
        (
            "Iframe",
            r"<\s*iframe\b",
            "medium",
        ),
        (
            "SVG",
            r"<\s*svg\b",
            "medium",
        ),
    ]

    for name, pattern, severity in patterns:
        if find_all(pattern, text):
            findings.append({
                "type": "XSS",
                "name": name,
                "severity": severity,
            })

    return findings


def detect_path_traversal(text):
    findings = []

    if re.search(r"(\.\./|\.\.\\)", text):
        findings.append({
            "type": "Path Traversal",
            "name": "Parent directory traversal",
            "severity": "high",
        })

    if re.search(r"/etc/(passwd|shadow)\b", text, re.IGNORECASE):
        findings.append({
            "type": "Path Traversal",
            "name": "Unix sensitive file reference",
            "severity": "high",
        })

    if re.search(r"[A-Za-z]:\\Windows\\", text, re.IGNORECASE):
        findings.append({
            "type": "Path Traversal",
            "name": "Windows system path",
            "severity": "medium",
        })

    return findings


def detect_command_injection(text):
    findings = []

    patterns = [
        (
            "Shell separator",
            r"(;|\|\||&&)\s*(cat|curl|wget|id|whoami|uname|ls)\b",
            "high",
        ),
        (
            "Command substitution",
            r"\$\([^)]{1,100}\)",
            "high",
        ),
        (
            "Backtick command substitution",
            r"`[^`]{1,100}`",
            "high",
        ),
    ]

    for name, pattern, severity in patterns:
        if find_all(pattern, text):
            findings.append({
                "type": "Command Injection",
                "name": name,
                "severity": severity,
            })

    return findings


def detect_ssrf(text):
    findings = []

    patterns = [
        (
            "Localhost",
            r"\bhttps?://(?:localhost|127\.0\.0\.1)(?::\d+)?",
            "high",
        ),
        (
            "Private IPv4",
            r"\bhttps?://(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)",
            "high",
        ),
        (
            "Cloud metadata endpoint",
            r"\b169\.254\.169\.254\b",
            "high",
        ),
    ]

    for name, pattern, severity in patterns:
        if find_all(pattern, text):
            findings.append({
                "type": "SSRF",
                "name": name,
                "severity": severity,
            })

    return findings


def detect_template_injection(text):
    findings = []

    patterns = [
        (
            "Template expression",
            r"\{\{.*?\}\}",
            "medium",
        ),
        (
            "Template expression",
            r"\{%.*?%\}",
            "medium",
        ),
        (
            "Expression language",
            r"\$\{.*?\}",
            "medium",
        ),
    ]

    for name, pattern, severity in patterns:
        if find_all(pattern, text):
            findings.append({
                "type": "Template Injection",
                "name": name,
                "severity": severity,
            })

    return findings


def detect_jwt(text):
    findings = []

    if re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        text.strip(),
    ):
        findings.append({
            "type": "JWT",
            "name": "JWT-like token",
            "severity": "info",
        })

    return findings


def analyze(text):
    findings = []

    detectors = [
        detect_sqli,
        detect_xss,
        detect_path_traversal,
        detect_command_injection,
        detect_ssrf,
        detect_template_injection,
        detect_jwt,
    ]

    for detector in detectors:
        findings.extend(detector(text))

    return findings
