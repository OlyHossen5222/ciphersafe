# CipherSafe 🔐

**CipherSafe** is a robust, local-first password manager and vault that keeps you in complete control of your secrets. Powered by AES-256-GCM encryption and PBKDF2 key derivation, it integrates directly with the HaveIBeenPwned (HIBP) k-Anonymity API to monitor your credentials for breaches—without ever exposing your full passwords.

## Features ✨

*   **Bank-Grade Local Encryption:** AES-256-GCM for all secrets, ensuring authenticated and secure storage. Keys derived via PBKDF2 (SHA-256, 600,000 iterations).
*   **HIBP Integration:** Check if your passwords have been leaked in known data breaches securely (k-anonymity model).
*   **Password Generator:** Create cryptographically strong passwords on the fly.
*   **Password Health Scoring:** Evaluate the strength and uniqueness of your passwords.
*   **Sleek Local Web Vault:** A dark-mode, responsive web UI for managing your secrets effortlessly.

## Project Structure 📂

```
ciphersafe/
├── main.py                   # CLI/Web entry point
├── requirements.txt          # Python dependencies
├── README.md
├── LICENSE
├── config/
│   └── settings.py           # Configuration management
├── core/
│   └── hibp.py               # HIBP password health checks
├── database/
│   ├── manager.py            # SQLite CRUD layer
├── web/
│   ├── app.py                # Flask application & routes
│   └── templates/            # Web UI templates
└── utils/
    └── crypto.py             # AES-256-GCM and PBKDF2 logic
```

## Installation 🛠️

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/OlyHossen5222/ciphersafe.git
    cd ciphersafe
    ```

2.  **Create a virtual environment (optional but recommended):**
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## Usage 🚀

Run CipherSafe using the `main.py` entry point:

```bash
python main.py run
```

*   The local web vault will start at `http://127.0.0.1:5050`.
*   Upon first launch, you will be prompted to create a Master Password. **Do not forget this password, as it is the only way to decrypt your vault.**
*   Log in to start adding, generating, and securing your passwords!

## License 📜

This project is licensed under the MIT License.
