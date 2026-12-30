import getpass
from pathlib import Path

from analyzer import evaluate_password
from generator import generate_password

COMMON_PASSWORDS_FILE = Path(__file__).parent / "common_passwords.txt"


def display_menu() -> None:
    """Display the main CLI menu."""
    print("\n=== Password Guard ===")
    print("1. Analyze a password")
    print("2. Generate a secure password")
    print("3. Quit")


def handle_analyze() -> None:
    """Prompt for a masked password and display its security report."""
    password = getpass.getpass("Enter the password to analyze (hidden): ")
    result = evaluate_password(password, common_passwords_path=str(COMMON_PASSWORDS_FILE))

    print("\n--- Analysis Report ---")
    print(f"Score       : {result['score']}/100 ({result['level']})")
    print(f"Entropy     : {result['entropy']} bits")
    print(f"Crack time  : {result['crack_time']}")

    if result["issues"]:
        print("\nDetected issues:")
        for issue in result["issues"]:
            print(f"  - {issue}")

    if result["advice"]:
        print("\nRecommendations:")
        for tip in result["advice"]:
            print(f"  - {tip}")


def handle_generate() -> None:
    """Prompt for desired length and generate a secure password."""
    raw_length = input("Password length (default 16, min 4): ").strip()
    if not raw_length:
        length = 16
    else:
        try:
            length = int(raw_length)
        except ValueError:
            print("Invalid input. Please enter a whole number.")
            return

    try:
        password = generate_password(length)
    except ValueError as err:
        print(f"Error: {err}")
        return

    result = evaluate_password(password, common_passwords_path=str(COMMON_PASSWORDS_FILE))
    print("\n--- Generated Password ---")
    print(f"Password    : {password}")
    print(f"Score       : {result['score']}/100 ({result['level']})")
    print(f"Entropy     : {result['entropy']} bits")
    print(f"Crack time  : {result['crack_time']}")


def main() -> None:
    """Run the interactive CLI loop."""
    while True:
        display_menu()
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            handle_analyze()
        elif choice == "2":
            handle_generate()
        elif choice == "3":
            print("Goodbye!")
            break
        else:
            print("Invalid option. Please choose 1, 2, or 3.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting Password Guard.")
