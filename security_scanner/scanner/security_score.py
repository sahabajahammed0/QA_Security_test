import logging

logger = logging.getLogger(__name__)

SEVERITY_WEIGHTS = {
    'Critical': 25,
    'High': 15,
    'Medium': 8,
    'Low': 3,
    'Informational': 0
}

def calculate_score(findings: list) -> dict:
    """
    Calculates overall security score out of 100.
    Starts at 100 and subtracts penalty points based on findings severity.
    """
    counts = {
        'Critical': 0,
        'High': 0,
        'Medium': 0,
        'Low': 0,
        'Informational': 0
    }

    total_penalty = 0
    for f in findings:
        sev = f.get('severity', 'Low')
        if sev in counts:
            counts[sev] += 1
            total_penalty += SEVERITY_WEIGHTS.get(sev, 0)

    score = max(0, 100 - total_penalty)

    # Determine grade
    if score >= 90:
        grade = 'A'
    elif score >= 80:
        grade = 'B'
    elif score >= 70:
        grade = 'C'
    elif score >= 60:
        grade = 'D'
    else:
        grade = 'F'

    return {
        'score': score,
        'grade': grade,
        'counts': counts,
        'total_findings': len(findings)
    }
