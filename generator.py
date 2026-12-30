import secrets
import string


def generate_password(length: int = 16) -> str:
    """
    Génère un mot de passe cryptographiquement sécurisé.

    Garantit au moins 1 minuscule, 1 majuscule, 1 chiffre et 1 symbole.

    Args:
        length (int): Longueur souhaitée (minimum 4, défaut 16).

    Returns:
        str: Le mot de passe généré aléatoirement.

    Raises:
        ValueError: Si la longueur demandée est inférieure à 4.
    """
    if length < 4:
        raise ValueError("La longueur minimale est de 4 caractères.")

    # Alphabets autorisés pour chaque catégorie
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    symbols = string.punctuation

    # Garantir au moins un caractère de chaque type
    password_chars = [
        secrets.choice(lowercase),
        secrets.choice(uppercase),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]

    # Compléter le reste de la longueur depuis l'alphabet combiné
    full_pool = lowercase + uppercase + digits + symbols
    remaining_length = length - len(password_chars)
    password_chars.extend(secrets.choice(full_pool) for _ in range(remaining_length))

    # Mélanger de façon sécurisée (évite que les 4 premiers caractères soient prévisibles)
    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)


if __name__ == "__main__":
    print(generate_password())
