import math
import re
import string
from pathlib import Path


COMMON_SEQUENCES = (
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "azertyuiop",
    "qsdfghjklm",
    "wxcvbn",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def calculate_entropy(password: str) -> float:
    """Calcule l'entropie théorique du mot de passe en bits (E = L * log2(N))."""
    if not password:
        return 0.0

    pool_size = 0
    if any(c in string.ascii_lowercase for c in password):
        pool_size += len(string.ascii_lowercase)  # +26
    if any(c in string.ascii_uppercase for c in password):
        pool_size += len(string.ascii_uppercase)  # +26
    if any(c in string.digits for c in password):
        pool_size += len(string.digits)  # +10
    if any(c in string.punctuation for c in password):
        pool_size += len(string.punctuation)  # +32
    if any(c.isspace() for c in password):
        pool_size += 1

    # Estimation prudente pour les caractères hors ASCII (accents, emojis, etc.)
    standard_chars = (
        string.ascii_lowercase
        + string.ascii_uppercase
        + string.digits
        + string.punctuation
    )
    if any(c not in standard_chars and not c.isspace() for c in password):
        pool_size += 64

    if pool_size == 0:
        return 0.0

    return round(len(password) * math.log2(pool_size), 2)


def analyze_password_strength(password: str) -> str:
    """Estime le temps moyen de cassage par force brute (10 milliards d'essais/s)."""
    entropy = calculate_entropy(password)

    if entropy > 1000:
        return "Very Strong (virtually uncrackable, > 10^280 years)"

    attack_speed = 10_000_000_000
    total_combinations = 2 ** entropy
    crack_time_seconds = (total_combinations / 2) / attack_speed

    if crack_time_seconds < 60:
        return f"Very Weak ({crack_time_seconds:.1f} seconds)"
    elif crack_time_seconds < 3_600:
        return f"Weak ({crack_time_seconds / 60:.1f} minutes)"
    elif crack_time_seconds < 86_400:
        return f"Moderate ({crack_time_seconds / 3_600:.1f} hours)"
    elif crack_time_seconds < 31_536_000:
        return f"Moderate-Strong ({crack_time_seconds / 86_400:.1f} days)"
    else:
        years = crack_time_seconds / 31_536_000
        if years < 100:
            return f"Strong ({years:.1f} years)"
        return f"Very Strong ({years:.2e} years)"


def load_common_passwords(filepath: str = "common_passwords.txt") -> set[str]:
    """
    Charge la liste locale des mots de passe courants dans un set (recherche O(1)).
    Retourne un set vide si le fichier n'existe pas encore.
    """
    path = Path(filepath)
    if not path.is_file():
        return set()

    with path.open(encoding="utf-8", errors="ignore") as f:
        return {line.strip().lower() for line in f if line.strip()}


def has_sequence(password: str, min_length: int = 4) -> bool:
    """Détecte les suites numériques, alphabétiques ou clavier (ex: 1234, azerty)."""
    lowered = password.lower()
    for seq in COMMON_SEQUENCES:
        reversed_seq = seq[::-1]
        for i in range(len(lowered) - min_length + 1):
            chunk = lowered[i : i + min_length]
            if chunk in seq or chunk in reversed_seq:
                return True
    return False


def has_repeated_chars(password: str, min_repeat: int = 3) -> bool:
    """Détecte au moins `min_repeat` caractères identiques consécutifs (ex: aaa, 111)."""
    pattern = rf"(.)\1{{{min_repeat - 1},}}"
    return bool(re.search(pattern, password))


def evaluate_password(
    password: str,
    common_passwords_path: str = "common_passwords.txt",
) -> dict:
    """
    Évalue globalement un mot de passe en combinant entropie et pénalités.

    Returns:
        dict: score (0-100), level (Faible/Moyen/Fort), entropy,
              crack_time, issues et advice (2 à 3 conseils max).
    """
    if not password:
        return {
            "score": 0,
            "level": "Faible",
            "entropy": 0.0,
            "crack_time": "Very Weak (0.0 seconds)",
            "issues": ["Le mot de passe est vide."],
            "advice": [
                "Utilise au moins 12 à 16 caractères.",
                "Mélange minuscules, majuscules, chiffres et symboles.",
            ],
        }

    entropy = calculate_entropy(password)
    crack_time = analyze_password_strength(password)
    common_passwords = load_common_passwords(common_passwords_path)

    # Score de base : 80 bits d'entropie = 100 points
    score = min((entropy / 80) * 100, 100.0)
    issues = []
    advice = []

    # 1. Vérification dans la liste locale de mots de passe courants
    if password.lower() in common_passwords:
        score = min(score, 10.0)
        issues.append("Présent dans la liste des mots de passe courants.")
        advice.append("Remplace ce mot de passe connu par une phrase unique et aléatoire.")

    # 2. Longueur insuffisante
    if len(password) < 8:
        score -= 40
        issues.append("Mot de passe trop court (< 8 caractères).")
        advice.append("Allonge-le à au moins 12 caractères (16 idéalement).")
    elif len(password) < 12:
        score -= 15
        issues.append("Longueur un peu juste (< 12 caractères).")
        advice.append("Passe à 12-16 caractères pour mieux résister à la force brute.")

    # 3. Suites prévisibles (ex: 1234, abcd, azerty, 4321)
    if has_sequence(password):
        score -= 25
        issues.append("Contient une suite logique ou clavier (ex: 1234, azerty).")
        advice.append("Évite les suites de touches ou de chiffres prévisibles.")

    # 4. Caractères répétés (ex: aaa, 1111)
    if has_repeated_chars(password):
        score -= 20
        issues.append("Contient des caractères répétés consécutifs.")
        advice.append("Évite les répétitions comme 'aaa' ou '111'.")

    # 5. Diversité des caractères (conseils si le mot de passe reste perfectible)
    if not any(c in string.punctuation for c in password):
        advice.append("Ajoute des symboles (ex: !, ?, #, %) pour agrandir l'alphabet.")
    if not (
        any(c in string.ascii_uppercase for c in password)
        and any(c in string.ascii_lowercase for c in password)
    ):
        advice.append("Mélange majuscules et minuscules pour augmenter l'entropie.")

    # Borner le score entre 0 et 100
    final_score = max(0, min(100, round(score)))

    # Déterminer le niveau global
    if final_score < 40:
        level = "Faible"
    elif final_score < 70:
        level = "Moyen"
    else:
        level = "Fort"

    # Garantir 2 à 3 conseils pertinents
    if not advice:
        advice = [
            "Stocke ce mot de passe dans un gestionnaire de mots de passe.",
            "Active l'authentification à deux facteurs (2FA) sur tes comptes sensibles.",
        ]

    return {
        "score": final_score,
        "level": level,
        "entropy": entropy,
        "crack_time": crack_time,
        "issues": issues,
        "advice": advice[:3],
    }
