class SecurityRecommendations:
    """
    Synthesizes actionable, defensible hardening recommendations
    from finding datasets and open port profiles.
    """

    CORE_SECURITY_PRINCIPLES = [
        {
            "principle": "Principle of Least Privilege",
            "guideline": "Restrict listening network daemons to only the minimum ports and protocols necessary for operation."
        },
        {
            "principle": "Defense in Depth",
            "guideline": "Layer host-based firewalls (iptables/ufw), network segmentation, and application-layer access controls."
        },
        {
            "principle": "Cryptographic Transport",
            "guideline": "Deprecate legacy plaintext transmission protocols (Telnet, HTTP, FTP) in favor of SSHv2, HTTPS, and SFTP."
        },
        {
            "principle": "Continuous Patch Management",
            "guideline": "Maintain a regular patch cadence for all identified service versions and daemon dependencies."
        }
    ]

    @classmethod
    def get_summary_recommendations(cls, findings: list) -> list:
        recs = []
        seen = set()

        for f in findings:
            rec = f.get('recommendation')
            if rec and rec not in seen:
                seen.add(rec)
                recs.append({
                    "finding_id": f.get('finding_id'),
                    "title": f.get('title'),
                    "risk_level": f.get('risk_level'),
                    "action": rec,
                    "target_asset": f.get('asset')
                })

        if not recs:
            recs.append({
                "finding_id": "NSX-GEN",
                "title": "Standard Baseline Compliance",
                "risk_level": "INFORMATIONAL",
                "action": "Maintain routine baseline port audits and ensure automatic security updates remain enabled.",
                "target_asset": "Host Baseline"
            })

        return recs
