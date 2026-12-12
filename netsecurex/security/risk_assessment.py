from security.vulnerability_rules import VulnerabilityRules

class RiskAssessment:
    """
    Computes overall risk profile and categorizes risk distribution
    based on rule findings.
    """

    WEIGHTS = {
        "HIGH": 10,
        "MEDIUM": 5,
        "LOW": 2,
        "INFORMATIONAL": 1
    }

    @classmethod
    def evaluate_scan(cls, ports: list) -> dict:
        findings = VulnerabilityRules.evaluate(ports)
        
        counts = {
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFORMATIONAL": 0
        }

        total_weight = 0
        for f in findings:
            lvl = f.get("risk_level", "INFORMATIONAL")
            if lvl in counts:
                counts[lvl] += 1
            total_weight += cls.WEIGHTS.get(lvl, 1)

        # Determine overall system risk classification
        if counts["HIGH"] > 0 or total_weight >= 15:
            overall_posture = "ELEVATED RISK"
            posture_badge = "danger"
        elif counts["MEDIUM"] > 0 or total_weight >= 8:
            overall_posture = "MODERATE RISK"
            posture_badge = "warning"
        elif counts["LOW"] > 0:
            overall_posture = "LOW RISK"
            posture_badge = "info"
        else:
            overall_posture = "SATISFACTORY / SECURE"
            posture_badge = "success"

        return {
            "findings": findings,
            "counts": counts,
            "total_findings": len(findings),
            "overall_posture": overall_posture,
            "posture_badge": posture_badge,
            "risk_score_index": min(100, total_weight * 5),
            "disclaimer": VulnerabilityRules.DISCLAIMER
        }
