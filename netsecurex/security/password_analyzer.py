import re
import math

class PasswordAnalyzer:
    """
    Analyzes password strength without storing or logging input.
    Operates strictly in memory during analysis.
    """
    
    COMMON_PATTERNS = [
        r'1234', r'abcd', r'qwerty', r'password', r'admin', r'welcome',
        r'letmein', r'iloveyou', r'secret', r'default'
    ]

    @classmethod
    def analyze(cls, password: str) -> dict:
        if not password:
            return {
                "score": 0,
                "category": "VERY WEAK",
                "length": 0,
                "entropy_bits": 0,
                "has_uppercase": False,
                "has_lowercase": False,
                "has_numbers": False,
                "has_special": False,
                "suggestions": [
                    "Password cannot be empty.",
                    "Use at least 12 characters.",
                    "Add uppercase letters.",
                    "Add lowercase letters.",
                    "Add numbers.",
                    "Add special characters."
                ],
                "char_diversity": {
                    "uppercase_count": 0,
                    "lowercase_count": 0,
                    "number_count": 0,
                    "special_count": 0
                }
            }

        length = len(password)
        has_upper = bool(re.search(r'[A-Z]', password))
        has_lower = bool(re.search(r'[a-z]', password))
        has_digits = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^A-Za-z0-9]', password))

        upper_count = len(re.findall(r'[A-Z]', password))
        lower_count = len(re.findall(r'[a-z]', password))
        digit_count = len(re.findall(r'\d', password))
        special_count = len(re.findall(r'[^A-Za-z0-9]', password))

        # Check repeated characters (e.g., 'aaaa' or '111')
        has_repeated = bool(re.search(r'(.)\1{2,}', password))

        # Check sequential patterns
        has_sequential = False
        lower_pw = password.lower()
        for i in range(len(lower_pw) - 2):
            c1, c2, c3 = ord(lower_pw[i]), ord(lower_pw[i+1]), ord(lower_pw[i+2])
            if (c2 == c1 + 1 and c3 == c2 + 1) or (c2 == c1 - 1 and c3 == c2 - 1):
                has_sequential = True
                break

        # Check common weak words/patterns
        has_common_pattern = False
        for pattern in cls.COMMON_PATTERNS:
            if pattern in lower_pw:
                has_common_pattern = True
                break

        # Calculate character pool size for Shannon entropy approximation
        pool_size = 0
        if has_upper: pool_size += 26
        if has_lower: pool_size += 26
        if has_digits: pool_size += 10
        if has_special: pool_size += 33

        entropy = round(length * math.log2(pool_size), 1) if pool_size > 0 else 0

        # Score calculation (0 to 100)
        score = 0
        
        # Length scoring (up to 40 pts)
        if length >= 16:
            score += 40
        elif length >= 12:
            score += 30
        elif length >= 8:
            score += 18
        elif length >= 5:
            score += 8
        else:
            score += 2

        # Character diversity (up to 40 pts, 10 each)
        if has_upper: score += 10
        if has_lower: score += 10
        if has_digits: score += 10
        if has_special: score += 10

        # Bonus for high variety
        type_count = sum([has_upper, has_lower, has_digits, has_special])
        if type_count >= 4 and length >= 12:
            score += 20
        elif type_count >= 3 and length >= 10:
            score += 10

        # Penalties
        if has_repeated:
            score = max(0, score - 15)
        if has_sequential:
            score = max(0, score - 15)
        if has_common_pattern:
            score = max(0, score - 20)
        if length < 8:
            score = min(score, 35)

        # Cap score
        score = max(0, min(100, score))

        # Categorization
        if score < 25:
            category = "VERY WEAK"
        elif score < 50:
            category = "WEAK"
        elif score < 70:
            category = "MEDIUM"
        elif score < 88:
            category = "STRONG"
        else:
            category = "VERY STRONG"

        # Actionable recommendations
        suggestions = []
        if length < 12:
            suggestions.append("Use at least 12 characters (16+ recommended for critical systems).")
        if not has_upper:
            suggestions.append("Add uppercase letters.")
        if not has_lower:
            suggestions.append("Add lowercase letters.")
        if not has_digits:
            suggestions.append("Add numbers.")
        if not has_special:
            suggestions.append("Add special characters (e.g. !@#$%^&*).")
        if has_repeated:
            suggestions.append("Avoid repeated consecutive characters (e.g. 'aaa').")
        if has_sequential:
            suggestions.append("Avoid predictable character or number sequences (e.g. 'abc' or '123').")
        if has_common_pattern:
            suggestions.append("Avoid common dictionary words, keyboard walks, or default terms.")

        if not suggestions:
            suggestions.append("Excellent password composition! Meets industry complexity standards.")

        return {
            "score": score,
            "category": category,
            "length": length,
            "entropy_bits": entropy,
            "has_uppercase": has_upper,
            "has_lowercase": has_lower,
            "has_numbers": has_digits,
            "has_special": has_special,
            "has_repeated": has_repeated,
            "has_sequential": has_sequential,
            "has_common_pattern": has_common_pattern,
            "suggestions": suggestions,
            "char_diversity": {
                "uppercase_count": upper_count,
                "lowercase_count": lower_count,
                "number_count": digit_count,
                "special_count": special_count
            }
        }
