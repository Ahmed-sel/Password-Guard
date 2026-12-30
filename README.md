# Password Guard

A lightweight Python CLI tool to analyze password strength and generate cryptographically secure passwords. Built using only the Python standard library.

## Features

- **Entropy & Brute-Force Estimation**: Calculates theoretical password entropy in bits ($E = L \times \log_2(N)$) and estimates average offline brute-force crack time (assuming 10 billion guesses/second on a modern GPU).
- **Weak Pattern Detection**: Flags short passwords, predictable sequences (`1234`, `abcd`, `azerty`, `qwerty`), repeated characters (`aaa`, `111`), and matches against a local `common_passwords.txt` wordlist using $O(1)$ set lookup.
- **Scoring & Recommendations**: Combines entropy with security penalties to output a `0–100` score, a strength rating (`Faible` / `Moyen` / `Fort`), and actionable improvement tips.
- **Secure Password Generator**: Creates random passwords of configurable length using Python's `secrets` module (CSPRNG), guaranteeing at least one lowercase letter, uppercase letter, digit, and symbol.
- **Masked CLI Input**: Uses `getpass` so passwords are never echoed on screen when analyzed.

## Project Structure

```text
Password Guard/
├── main.py                # Interactive CLI entry point
├── analyzer.py            # Entropy calculation, pattern checks, and scoring
├── generator.py           # CSPRNG password generator (secrets)
├── common_passwords.txt   # Local wordlist of common passwords
├── .gitignore
└── README.md