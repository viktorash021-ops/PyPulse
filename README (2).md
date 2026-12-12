# PyPulse

**PyPulse** is a lightweight, desktop Python code editor focused on live static analysis, a calm seasonal UI, and a built-in terminal that can run your scripts and help install missing packages.

It is designed to feel fast and unobtrusive: you type, diagnostics appear automatically, and a small seasonal mascot quietly patrols the editor while you work.

---

## Features

- **Code editor** with syntax highlighting for Python, line numbers, current-line highlight, and soft underlines for findings
- **Live static analysis** (always on, with configurable delay)
  - Built-in AST checks (syntax errors, risky `eval`/`exec`, pickle loads, boolean comparisons, …)
  - Optional **Ruff** integration when installed on the system
  - Optional **Bandit** security scans when installed on the system
- **Problems panel** with severity filters (Errors / Warnings / Info / Security) and detailed explanations
- **Run support** (F5) for the current Python file via an embedded terminal
- **Missing-package helper**: if a script fails with `No module named …`, PyPulse offers to `pip install` the package and re-run
- **Seasonal themes & mascot** (Winter / Spring / Summer / Autumn) that change with the calendar
- **Lightweight local completion** (keywords, builtins, common packages, and identifiers from the open file)
- **Settings**: spider/mascot on/off, speed, analysis delay, font size, Ruff/Bandit toggles
- **File operations**: New / Open / Save / Save As, Go to Line, Undo / Redo

---

## Requirements

- **Python 3.9+** (3.10 or newer recommended)
- **PySide6** (Qt for Python)
- Optional (for richer analysis):
  - [Ruff](https://docs.astral.sh/ruff/) — `pip install ruff`
  - [Bandit](https://bandit.readthedocs.io/) — `pip install bandit`

On Windows, the included batch scripts use the **Python Launcher** (`py`).

---

## Quick start (Windows)

1. Install [Python](https://www.python.org/downloads/) and ensure the **py launcher** is available.
2. Open a terminal in the `PyPulse` folder (or double-click the scripts).
3. Install dependencies:

   ```bat
   install_windows.bat
   ```

4. Launch the application:

   ```bat
   run_windows.bat
   ```

Alternatively from any shell:

```bat
py -3 -m pip install -r requirements.txt
py -3 pypulse.py
```

---

## Quick start (macOS / Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python pypulse.py
```

Optional analyzers:

```bash
pip install ruff bandit
```

---

## Usage

| Action              | Shortcut / control      |
|---------------------|-------------------------|
| New file            | `Ctrl+N`                |
| Open file           | `Ctrl+O`                |
| Save                | `Ctrl+S`                |
| Save As             | `Ctrl+Shift+S`          |
| Run current file    | `F5`                    |
| Analyze now         | `Ctrl+Shift+A`          |
| Go to line          | `Ctrl+G`                |
| Undo / Redo         | `Ctrl+Z` / `Ctrl+Y`     |
| Toggle mascot       | Toolbar “Season mascot” |
| Settings            | Toolbar / Tools menu    |

- Findings appear in the **PROBLEMS** panel on the right. Click a finding to jump to its location.
- The **TERMINAL** at the bottom shows run output. When a package is missing, type `y` + Enter to install it (or `n` to cancel).
- Live analysis runs automatically after you stop typing (default delay 700 ms; configurable in Settings).

---

## Project layout

```
PyPulse/
├── pypulse.py           # Main application
├── requirements.txt     # Runtime dependencies
├── install_windows.bat  # One-click dependency install (Windows)
├── run_windows.bat      # One-click launcher (Windows)
├── README.md
├── LICENSE              # MIT
└── .gitignore
```

---

## Settings (stored with QSettings)

- Enable / disable seasonal mascot
- Mascot movement speed
- Analysis delay (ms)
- Editor font size
- Use Ruff when available
- Use Bandit when available

Live analysis is always enabled by design.

---

## License

This project is released under the **MIT License**. See [LICENSE](LICENSE) for the full text.

---

## Notes

- Ruff and Bandit are **optional**. Without them, PyPulse still provides built-in AST diagnostics.
- Only Python files receive advanced diagnostics and Run support; other languages can be opened for editing.
- The seasonal mascot is decorative and can be turned off at any time.
