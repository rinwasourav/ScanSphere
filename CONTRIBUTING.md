# Contributing to WebScanner

Thank you for considering contributing to **WebScanner**! We welcome bug reports, feature proposals, documentation improvements, and code contributions.

Please review the guidelines below to ensure a smooth contribution process.

---

## 📜 Code of Conduct

All contributors and maintainers are expected to adhere to respectful, professional, and welcoming behavior at all times.

---

## 🚀 Getting Started

### 1. Fork & Clone
1. Fork the repository on GitHub.
2. Clone your fork locally:
   ```bash
   git clone https://github.com/YOUR-USERNAME/webscanner.git
   cd webscanner
   ```

### 2. Set Up Virtual Environment
Create and activate a virtual environment:
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Development Dependencies
Install the package in editable mode along with development dependencies:
```bash
pip install -e ".[dev]"
```

Optionally install Playwright for JavaScript rendering test coverage:
```bash
pip install -e ".[js]"
playwright install chromium
```

---

## 🧪 Running Tests & Linting

Before submitting a pull request, ensure all unit tests pass and code style is clean.

### Run Tests
```bash
pytest -v
```

### Run Coverage Report
```bash
pytest --cov=webscanner --cov-report=term-missing
```

### Code Formatting & Linting
We use **Ruff** for linting:
```bash
ruff check .
```

---

## 🔀 Submitting a Pull Request

1. Create a feature branch off `main`:
   ```bash
   git checkout -b feature/my-new-feature
   ```
2. Write clean, self-documenting code with tests covering your changes.
3. Verify that all tests pass: `pytest -v`.
4. Commit your changes following standard conventional commit messages (e.g. `feat: add SSTI vulnerability check` or `fix: handle edge case in URL normalization`).
5. Push to your fork and open a Pull Request against the `main` branch.

---

## ⚖️ License
By contributing to WebScanner, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
