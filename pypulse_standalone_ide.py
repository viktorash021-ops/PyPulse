from __future__ import annotations

import ast
import builtins
import keyword
import math
import json
import os
import re
import shutil
import subprocess
import sys
import tokenize
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Optional

from PySide6.QtCore import (
    Qt, QRect, QRectF, QSize, QTimer, QObject, Signal, QRunnable,
    QThreadPool, QSettings, QPointF, QStringListModel, QProcess
)
from PySide6.QtGui import (
    QAction, QColor, QFont, QPainter, QPen, QPolygonF, QTextFormat,
    QTextCharFormat, QTextBlockFormat, QSyntaxHighlighter, QTextCursor, QKeySequence
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QPlainTextEdit, QTextEdit,
    QVBoxLayout, QHBoxLayout, QSplitter, QListWidget, QListWidgetItem,
    QLabel, QPushButton, QFileDialog, QMessageBox, QToolBar, QComboBox,
    QSpinBox, QCheckBox, QDialog, QFormLayout, QSlider, QFrame,
    QStatusBar, QAbstractItemView, QCompleter, QLineEdit
)


APP_NAME = "PyPulse"
APP_VERSION = "1.0"

BG = "#17191d"
PANEL = "#1e2127"
PANEL_ALT = "#242830"
BORDER = "#343943"
TEXT = "#d8dce5"
MUTED = "#858d9b"
ACCENT = "#67a5e8"
RED = "#e06c75"
ORANGE = "#e5ad62"
BLUE = "#75b9d6"
GREEN = "#91c7a1"


def get_project_dir() -> Path:
    """Return the directory containing this standalone script."""
    return Path(__file__).resolve().parent


def resolve_runner_executable() -> str:
    """Prefer pythonw.exe on Windows when running detached so no extra console opens."""
    exe_path = Path(sys.executable)
    if os.name == "nt" and exe_path.name.lower() == "python.exe":
        pythonw = exe_path.with_name("pythonw.exe")
        if pythonw.is_file():
            return str(pythonw)
    return sys.executable


def seasonal_profile(today=None):
    """Return a calm editor palette and mascot for the current season."""
    today = today or date.today()
    month = today.month
    if month in (12, 1, 2):
        return {"name": "Winter", "mascot": "🎅", "background": "#17212b", "gutter": "#192631", "current": "#243442", "accent": "#9bc7e8"}
    if month in (3, 4, 5):
        return {"name": "Spring", "mascot": "🦋", "background": "#1b2422", "gutter": "#1c2925", "current": "#293b34", "accent": "#9ac9a7"}
    if month in (6, 7, 8):
        return {"name": "Summer", "mascot": "☀️", "background": "#24221b", "gutter": "#2a261c", "current": "#3a3323", "accent": "#e3c27d"}
    return {"name": "Autumn", "mascot": "🕷️", "background": "#241d1b", "gutter": "#2b211e", "current": "#3b2c26", "accent": "#d99b70"}


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    line: int
    column: int = 1
    source: str = "AST"
    explanation: str = ""
    suggestion: str = ""

    @property
    def category(self) -> str:
        if self.source == "Bandit":
            return "Security"
        return self.severity


def executable(name: str) -> Optional[str]:
    """Find an optional command-line analyzer."""
    return shutil.which(name) or shutil.which(name + ".exe")


def run_tool(command: list[str], source: str, timeout: float = 7.0):
    """Run an analyzer without a shell and pass source through stdin."""
    try:
        result = subprocess.run(
            command,
            input=source,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            creationflags=(
                subprocess.CREATE_NO_WINDOW
                if os.name == "nt" else 0
            )
        )
        return result.stdout, result.stderr, result.returncode
    except (OSError, subprocess.TimeoutExpired):
        return "", "", -1


class Analyzer:
    """Local static analysis. Ruff and Bandit are optional."""

    BUILTINS = set(dir(__builtins__))

    @staticmethod
    def analyze(source: str, use_ruff: bool, use_bandit: bool):
        findings: list[Finding] = []

        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            findings.append(Finding(
                "Error",
                "PY-SYNTAX",
                exc.msg or "Invalid Python syntax",
                max(1, exc.lineno or 1),
                max(1, exc.offset or 1),
                "AST",
                "Python could not parse this file.",
                "Review the syntax around this location."
            ))
            return findings

        # Structural checks that do not require external tools.
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr

                if name in {"eval", "exec"}:
                    findings.append(Finding(
                        "Warning", "PY-DYNAMIC",
                        f"Dynamic execution through {name}()",
                        node.lineno, node.col_offset + 1, "AST",
                        "Dynamic execution can run code that is difficult "
                        "to validate and may introduce security problems.",
                        "Avoid dynamic execution where possible. If input "
                        "must be interpreted, validate it with a safer design."
                    ))

                if name == "pickle" or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "loads"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "pickle"
                ):
                    findings.append(Finding(
                        "Warning", "PY-PICKLE",
                        "Potentially unsafe pickle deserialization",
                        node.lineno, node.col_offset + 1, "AST",
                        "Loading untrusted pickle data can execute "
                        "unexpected code.",
                        "Only load trusted data. Consider JSON for simple "
                        "data structures."
                    ))

            if isinstance(node, ast.Compare):
                if any(isinstance(op, ast.Eq) for op in node.ops):
                    if any(
                        isinstance(value, ast.Constant)
                        and value.value is True
                        for value in node.comparators
                    ):
                        findings.append(Finding(
                            "Info", "PY-BOOL-COMPARE",
                            "Comparison with True may be unnecessary",
                            node.lineno, node.col_offset + 1, "AST",
                            "Boolean expressions can usually be tested directly.",
                            "Consider using the expression itself."
                        ))

        # Ruff provides substantially more accurate name and lint checks.
        if use_ruff and executable("ruff"):
            output, _, _ = run_tool(
                ["ruff", "check", "--output-format", "json", "--stdin-filename", "source.py", "-"],
                source
            )
            try:
                for item in json.loads(output or "[]"):
                    location = item.get("location") or {}
                    code = item.get("code") or "RUFF"
                    message = item.get("message") or "Lint finding"
                    line = location.get("row") or 1
                    column = location.get("column") or 1

                    severity = "Warning"
                    if code.startswith(("E4", "E7", "E9", "F")):
                        severity = "Error"

                    findings.append(Finding(
                        severity,
                        code,
                        message,
                        line,
                        column,
                        "Ruff",
                        "Ruff detected a Python linting or correctness issue.",
                        item.get("message") or "Review the reported location."
                    ))
            except (ValueError, TypeError):
                pass

        # Bandit accepts a filename, so use a temporary source file.
        if use_bandit and executable("bandit"):
            import tempfile

            temp_name = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".py",
                    encoding="utf-8",
                    delete=False
                ) as temp:
                    temp.write(source)
                    temp_name = temp.name

                output, _, _ = run_tool(
                    ["bandit", "-f", "json", temp_name],
                    ""
                )

                try:
                    report = json.loads(output or "{}")
                    for item in report.get("results", []):
                        line = item.get("line_number") or 1
                        test_id = item.get("test_id") or "BANDIT"
                        message = item.get("issue_text") or "Security finding"
                        severity = item.get("issue_severity", "LOW").title()

                        findings.append(Finding(
                            "Warning",
                            test_id,
                            message,
                            line,
                            1,
                            "Bandit",
                            item.get("issue_text", ""),
                            item.get("issue_text", "Review this security finding.")
                        ))
                except (ValueError, TypeError):
                    pass
            finally:
                if temp_name:
                    try:
                        os.unlink(temp_name)
                    except OSError:
                        pass

        # Remove duplicate findings while preserving order.
        unique = {}
        for finding in findings:
            key = (
                finding.source, finding.code, finding.line,
                finding.column, finding.message
            )
            unique[key] = finding

        return sorted(
            unique.values(),
            key=lambda f: (
                f.line,
                {"Error": 0, "Warning": 1, "Info": 2}.get(f.severity, 3)
            )
        )


class WorkerSignals(QObject):
    finished = Signal(int, object)


class AnalysisWorker(QRunnable):
    def __init__(
        self,
        revision: int,
        source: str,
        use_ruff: bool,
        use_bandit: bool
    ):
        super().__init__()
        self.revision = revision
        self.source = source
        self.use_ruff = use_ruff
        self.use_bandit = use_bandit
        self.signals = WorkerSignals()

    def run(self):
        try:
            result = Analyzer.analyze(
                self.source,
                self.use_ruff,
                self.use_bandit
            )
        except Exception as exc:
            result = [Finding(
                "Warning",
                "ANALYZER-ERROR",
                f"Analysis failed: {exc}",
                1,
                1,
                "PyPulse",
                "The analyzer encountered an unexpected problem.",
                "Try analyzing again or inspect the source file."
            )]

        self.signals.finished.emit(self.revision, result)


class PythonHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)

        self.rules = []

        def rule(pattern, color, bold=False, italic=False):
            fmt = QTextCharFormat()
            fmt.setForeground(QColor(color))
            if bold:
                fmt.setFontWeight(QFont.Weight.Bold)
            if italic:
                fmt.setFontItalic(True)
            self.rules.append((re.compile(pattern), fmt))

        keywords = (
            "and|as|assert|async|await|break|class|continue|def|del|"
            "elif|else|except|False|finally|for|from|global|if|import|"
            "in|is|lambda|nonlocal|not|or|pass|raise|return|True|try|"
            "while|with|yield|None"
        )

        rule(r"\b(?:" + keywords + r")\b", "#c792ea", True)
        rule(r"\b(?:self|cls)\b", "#e5c07b")
        rule(r"\bdef\s+([A-Za-z_]\w*)", "#61afef", True)
        rule(r"\bclass\s+([A-Za-z_]\w*)", "#e5c07b", True)
        rule(r"\b\d+(?:\.\d+)?\b", "#d19a66")
        rule(r"#[^\n]*", "#737d8c", italic=True)
        rule(r"@[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", "#56b6c2")
        rule(r"\b(?:print|len|range|open|str|int|float|list|dict|set|"
             r"tuple|sum|min|max|enumerate|zip|super|type|isinstance)\b",
             "#e5c07b")

        self.string_format = QTextCharFormat()
        self.string_format.setForeground(QColor("#98c379"))

    def highlightBlock(self, text):
        for pattern, fmt in self.rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), match.end() - match.start(), fmt)

        # Basic quoted-string highlighting.
        for pattern in (
            r"'''[\s\S]*?'''",
            r'"""[\s\S]*?"""',
            r"'(?:\\.|[^'\\])*'",
            r'"(?:\\.|[^"\\])*"'
        ):
            for match in re.finditer(pattern, text):
                self.setFormat(
                    match.start(),
                    match.end() - match.start(),
                    self.string_format
                )


class LineNumberArea(QWidget):
    def __init__(self, editor):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self):
        return QSize(self.editor.line_number_width(), 0)

    def paintEvent(self, event):
        self.editor.paint_line_numbers(event)


class CodeEditor(QPlainTextEdit):
    def __init__(self):
        super().__init__()

        self.setObjectName("codeEditor")
        self.setFont(QFont("Cascadia Code", 10))
        self.setTabStopDistance(
            self.fontMetrics().horizontalAdvance(" ") * 4
        )
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFrameStyle(QFrame.Shape.NoFrame)
        self.setCursorWidth(2)
        self.setLineSpacing(1.28)

        self.season_profile = seasonal_profile()
        self.line_area = LineNumberArea(self)
        self.highlighter = PythonHighlighter(self.document())

        # Lightweight local completion: Python keywords, built-ins, common
        # packages, and identifiers already present in the current file.
        self.completion_model = QStringListModel(self)
        self.completer = QCompleter(self.completion_model, self)
        self.completer.setWidget(self)
        self.completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self.completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self.completer.activated.connect(self.insert_completion)
        self._base_completions = sorted(set(
            keyword.kwlist + dir(builtins) + [
                "numpy", "np", "pygame", "math", "random", "pathlib",
                "pandas", "pd", "matplotlib", "requests", "self",
                "__init__", "print", "main", "range", "enumerate"
            ]
        ))
        self._completion_prefix = ""

        self.blockCountChanged.connect(self.update_line_area_width)
        self.updateRequest.connect(self.update_line_area)
        self.cursorPositionChanged.connect(self.highlight_current_line)

        self.update_line_area_width()
        self.highlight_current_line()

    def setLineSpacing(self, factor: float):
        """Apply readable proportional spacing to all editor paragraphs."""
        cursor = QTextCursor(self.document())
        cursor.beginEditBlock()
        cursor.select(QTextCursor.SelectionType.Document)
        block_format = cursor.blockFormat()
        block_format.setLineHeight(
            max(100.0, min(160.0, factor * 100.0)),
            QTextBlockFormat.LineHeightTypes.ProportionalHeight.value
        )
        cursor.setBlockFormat(block_format)
        cursor.endEditBlock()

    def line_number_width(self):
        digits = max(2, len(str(max(1, self.blockCount()))))
        return 16 + self.fontMetrics().horizontalAdvance("9") * digits

    def update_line_area_width(self, *_):
        self.setViewportMargins(self.line_number_width(), 0, 0, 0)

    def update_line_area(self, rect, dy):
        if dy:
            self.line_area.scroll(0, dy)
        else:
            self.line_area.update(
                0, rect.y(),
                self.line_area.width(), rect.height()
            )

        if rect.contains(self.viewport().rect()):
            self.update_line_area_width()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        rect = self.contentsRect()
        self.line_area.setGeometry(
            QRect(rect.left(), rect.top(), self.line_number_width(), rect.height())
        )

    def paint_line_numbers(self, event):
        painter = QPainter(self.line_area)
        painter.fillRect(event.rect(), QColor(self.season_profile["gutter"]))

        block = self.firstVisibleBlock()
        number = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(
            self.contentOffset()
        ).top())
        bottom = top + round(self.blockBoundingRect(block).height())

        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                color = QColor("#e1e5ed") if (
                    block == self.textCursor().block()
                ) else QColor("#68717f")

                painter.setPen(color)
                painter.drawText(
                    0, top,
                    self.line_area.width() - 8,
                    max(1, bottom - top),
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    str(number + 1)
                )

            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height())
            number += 1

    def highlight_current_line(self):
        selections = []

        if not self.isReadOnly():
            selection = QTextEdit.ExtraSelection()
            selection.format.setBackground(QColor(self.season_profile["current"]))
            selection.format.setProperty(
                QTextFormat.Property.FullWidthSelection, True
            )
            selection.cursor = self.textCursor()
            selection.cursor.clearSelection()
            selections.append(selection)

        self.setExtraSelections(selections)
        self.line_area.update()

    def set_finding_highlights(self, findings):
        selections = []

        for finding in findings:
            if finding.line < 1 or finding.line > self.blockCount():
                continue

            block = self.document().findBlockByNumber(finding.line - 1)
            if not block.isValid():
                continue

            cursor = QTextCursor(block)
            cursor.movePosition(QTextCursor.MoveOperation.StartOfBlock)

            if finding.column > 1:
                cursor.movePosition(
                    QTextCursor.MoveOperation.Right,
                    QTextCursor.MoveMode.MoveAnchor,
                    finding.column - 1
                )

            cursor.movePosition(
                QTextCursor.MoveOperation.Right,
                QTextCursor.MoveMode.KeepAnchor,
                1
            )

            selection = QTextEdit.ExtraSelection()
            selection.cursor = cursor

            color = RED if finding.severity == "Error" else (
                ORANGE if finding.severity == "Warning" else BLUE
            )

            selection.format.setUnderlineColor(QColor(color))
            selection.format.setUnderlineStyle(
                QTextCharFormat.UnderlineStyle.WaveUnderline
            )
            selections.append(selection)

        # Preserve the current-line highlight.
        current = self.textCursor()
        current_selection = QTextEdit.ExtraSelection()
        current_selection.format.setBackground(QColor(self.season_profile["current"]))
        current_selection.format.setProperty(
            QTextFormat.Property.FullWidthSelection, True
        )
        current_selection.cursor = current
        current_selection.cursor.clearSelection()
        selections.append(current_selection)

        self.setExtraSelections(selections)

    def insert_completion(self, completion):
        if not completion:
            return
        cursor = self.textCursor()
        prefix = self._completion_prefix
        if prefix:
            cursor.movePosition(QTextCursor.MoveOperation.Left,
                                QTextCursor.MoveMode.KeepAnchor, len(prefix))
        cursor.insertText(completion)
        self.setTextCursor(cursor)

    def update_completions(self):
        if not self.hasFocus():
            return
        cursor = self.textCursor()
        block_text = cursor.block().text()[:cursor.positionInBlock()]
        match = re.search(r"[A-Za-z_][A-Za-z0-9_]*$", block_text)
        if not match:
            self.completer.popup().hide()
            return
        prefix = match.group(0)
        if len(prefix) < 2:
            self.completer.popup().hide()
            return
        self._completion_prefix = prefix
        identifiers = set(re.findall(r"\b[A-Za-z_]\w*\b", self.toPlainText()))
        words = sorted(set(self._base_completions) | identifiers)
        self.completion_model.setStringList(words)
        self.completer.setCompletionPrefix(prefix)
        if not self.completer.completionCount():
            self.completer.popup().hide()
            return
        rect = self.cursorRect()
        # Anchor the popup just below the current text row so it never opens
        # over the line being edited.
        rect.moveTop(rect.bottom() + 2)
        rect.setHeight(2)
        rect.setWidth(max(240, self.completer.popup().sizeHintForColumn(0) + 32))
        self.completer.popup().setMaximumHeight(230)
        self.completer.complete(rect)

    def keyPressEvent(self, event):
        popup = self.completer.popup()
        if event.key() == Qt.Key.Key_Tab and not event.modifiers():
            if popup.isVisible() and self.completer.currentCompletion():
                self.insert_completion(self.completer.currentCompletion())
                popup.hide()
            else:
                self.insertPlainText("    ")
            return

        if event.key() in (Qt.Key.Key_Enter, Qt.Key.Key_Return) and popup.isVisible():
            completion = self.completer.currentCompletion()
            if completion:
                self.insert_completion(completion)
                popup.hide()
                return

        if event.key() == Qt.Key.Key_Escape and popup.isVisible():
            popup.hide()
            return

        if event.key() == Qt.Key.Key_Backtab:
            cursor = self.textCursor()
            cursor.beginEditBlock()
            cursor.movePosition(QTextCursor.MoveOperation.StartOfBlock)
            cursor.movePosition(QTextCursor.MoveOperation.Right,
                                QTextCursor.MoveMode.KeepAnchor, 4)
            if cursor.selectedText().strip() == "":
                cursor.removeSelectedText()
            cursor.endEditBlock()
            return

        super().keyPressEvent(event)
        if event.text() and (event.text().isalnum() or event.text() == "_"):
            QTimer.singleShot(0, self.update_completions)
        elif event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Period):
            popup.hide()


class SpiderOverlay(QWidget):
    """Lightweight spider animation drawn over the editor viewport."""

    def __init__(self, parent):
        super().__init__(parent)

        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        self.enabled = True
        self.speed = 1.0
        self.phase = 0.0
        self.x = 40.0
        self.y = 40.0
        self.direction = 1
        self.vertical_direction = 1
        self.profile = seasonal_profile()

        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.TimerType.PreciseTimer)
        self.timer.timeout.connect(self.advance)
        self.timer.start(55)

    def set_enabled(self, enabled: bool):
        self.enabled = enabled
        self.setVisible(enabled)

    def set_speed(self, speed: float):
        self.speed = max(0.3, min(2.5, speed))

    def advance(self):
        if not self.enabled or self.width() < 40 or self.height() < 40:
            return

        self.phase += 0.12 * self.speed

        margin = 38
        max_x = max(margin, self.width() - margin)
        max_y = max(margin, self.height() - margin)

        self.x += self.direction * 1.9 * self.speed
        if self.x >= max_x or self.x <= margin:
            self.direction *= -1
            self.x = max(margin, min(max_x, self.x))

        # Gradually patrol from the top to the bottom of the visible editor.
        self.y += self.vertical_direction * 0.48 * self.speed
        if self.y >= max_y or self.y <= margin:
            self.vertical_direction *= -1
            self.y = max(margin, min(max_y, self.y))

        # A subtle wave makes the path less mechanical.
        self.x += 0.45 * self.speed * math.sin(self.phase)
        self.update()

    def paintEvent(self, event):
        if not self.enabled:
            return

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx = self.x
        cy = self.y + 1.5 * math.sin(self.phase * 2)
        name = self.profile["name"]

        if name == "Winter":
            self._draw_santa(painter, cx, cy)
        elif name == "Spring":
            self._draw_butterfly(painter, cx, cy)
        elif name == "Summer":
            self._draw_sun(painter, cx, cy)
        else:
            self._draw_spider(painter, cx, cy)

    @staticmethod
    def _draw_santa(p, x, y):
        # Complete, compact Santa: hat, head, beard, coat, arms and boots.
        p.setPen(QPen(QColor("#7f2028"), 1.2))
        p.setBrush(QColor("#c83d49"))
        p.drawRoundedRect(QRect(int(x-11), int(y-3), 22, 25), 7, 7)
        p.setBrush(QColor("#f1d7bd"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QRect(int(x-8), int(y-17), 16, 17))
        p.setBrush(QColor("#fff4e8"))
        p.drawPie(QRect(int(x-9), int(y-11), 18, 17), 0, -180*16)
        p.setBrush(QColor("#d6424c"))
        p.drawPolygon(QPolygonF([QPointF(x-10,y-15), QPointF(x+7,y-15), QPointF(x+2,y-29), QPointF(x-4,y-25)]))
        p.setBrush(QColor("#fff5ec"))
        p.drawRoundedRect(QRect(int(x-11), int(y-17), 21, 5), 2, 2)
        p.drawEllipse(QRect(int(x-5), int(y-30), 7, 7))
        p.setBrush(QColor("#f0d4b8"))
        p.drawEllipse(QRect(int(x-6), int(y-10), 3, 3))
        p.drawEllipse(QRect(int(x+3), int(y-10), 3, 3))
        p.setPen(QPen(QColor("#fff1e7"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(x-9,y+3), QPointF(x-15,y+11))
        p.drawLine(QPointF(x+9,y+3), QPointF(x+15,y+11))
        p.setPen(QPen(QColor("#292d35"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(x-6,y+22), QPointF(x-8,y+27))
        p.drawLine(QPointF(x+6,y+22), QPointF(x+8,y+27))
        p.setPen(QPen(QColor("#f2d9a0"), 2))
        p.drawPoint(QPointF(x,y+5))
        p.drawPoint(QPointF(x,y+12))

    @staticmethod
    def _draw_butterfly(p, x, y):
        flap = 2.5 * math.sin(p.deviceTransform().m11() * 0 + y * 0.01)
        p.setPen(QPen(QColor("#b8a5e8"), 1.2))
        p.setBrush(QColor("#a78bdf"))
        p.drawEllipse(QRectF(x-18, y-15-flap, 15, 17))
        p.setBrush(QColor("#d4a6e8"))
        p.drawEllipse(QRectF(x+3, y-15+flap, 15, 17))
        p.setBrush(QColor("#8fc9b0"))
        p.drawEllipse(QRectF(x-15, y+1, 12, 12))
        p.drawEllipse(QRectF(x+3, y+1, 12, 12))
        p.setPen(QPen(QColor("#f2d9a8"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(x,y-10), QPointF(x,y+14))
        p.setPen(QPen(QColor("#d8dce5"), 1.3))
        p.drawLine(QPointF(x,y-10), QPointF(x-5,y-17))
        p.drawLine(QPointF(x,y-10), QPointF(x+5,y-17))

    @staticmethod
    def _draw_sun(p, x, y):
        p.setPen(QPen(QColor("#f1c76d"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        for angle in range(0, 360, 45):
            rad = math.radians(angle)
            p.drawLine(QPointF(x+math.cos(rad)*14, y+math.sin(rad)*14),
                       QPointF(x+math.cos(rad)*21, y+math.sin(rad)*21))
        p.setPen(QPen(QColor("#e2a94d"), 1.4))
        p.setBrush(QColor("#f5c85f"))
        p.drawEllipse(QRectF(x-12, y-12, 24, 24))
        p.setPen(QPen(QColor("#805b32"), 1.5))
        p.drawPoint(QPointF(x-4,y-2))
        p.drawPoint(QPointF(x+4,y-2))
        p.drawArc(QRectF(x-5,y-1,10,8), 200*16, 140*16)

    @staticmethod
    def _draw_spider(p, x, y):
        leg_pen = QPen(QColor("#a9b6c7"), 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(leg_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        for side in (-1, 1):
            for index in range(4):
                spread = 6 + index * 2
                vertical = (index - 1.5) * 4
                swing = math.sin(index * 0.9 + y * 0.02) * 2
                start = QPointF(x + side*4, y + vertical)
                joint = QPointF(x + side*(spread+4), y + vertical + swing)
                end = QPointF(x + side*(spread+10), y + vertical + (8 if index % 2 else -8) + swing)
                p.drawLine(start, joint)
                p.drawLine(joint, end)
        p.setPen(QPen(QColor("#d4dce7"), 1.2))
        p.setBrush(QColor("#8fa4bc"))
        p.drawEllipse(QRectF(x-5, y-5, 10, 10))
        p.setBrush(QColor("#c6d2e0"))
        p.drawEllipse(QRectF(x-3.5, y-13, 7, 8))
        p.setPen(QPen(QColor("#26313e"), 1.2))
        p.drawPoint(QPointF(x-1.5, y-10))
        p.drawPoint(QPointF(x+1.5, y-10))


class FindingsPanel(QWidget):
    finding_selected = Signal(object)

    def __init__(self):
        super().__init__()

        self.findings: list[Finding] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(7)

        header = QHBoxLayout()
        title = QLabel("PROBLEMS")
        title.setObjectName("sectionTitle")

        self.count_label = QLabel("0")
        self.count_label.setObjectName("muted")

        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.count_label)
        layout.addLayout(header)

        self.filter = QComboBox()
        self.filter.addItems([
            "All", "Errors", "Warnings", "Information", "Security"
        ])
        self.filter.currentIndexChanged.connect(self.refresh)
        layout.addWidget(self.filter)

        self.list = QListWidget()
        self.list.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.list.currentRowChanged.connect(self.select_row)
        layout.addWidget(self.list, 1)

        self.details = QLabel("Select a finding to see its details.")
        self.details.setWordWrap(True)
        self.details.setObjectName("details")
        self.details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self.details)

    def set_findings(self, findings: list[Finding]):
        self.findings = findings
        self.refresh()

    def filtered(self):
        choice = self.filter.currentText()

        if choice == "Errors":
            return [f for f in self.findings if f.severity == "Error"]
        if choice == "Warnings":
            return [f for f in self.findings if f.severity == "Warning"]
        if choice == "Information":
            return [f for f in self.findings if f.severity == "Info"]
        if choice == "Security":
            return [f for f in self.findings if f.source == "Bandit"]

        return self.findings

    def refresh(self):
        self.list.blockSignals(True)
        self.list.clear()

        visible = self.filtered()

        for finding in visible:
            marker = {
                "Error": "●",
                "Warning": "▲",
                "Info": "○"
            }.get(finding.severity, "●")

            item = QListWidgetItem(
                f"{marker}  {finding.code}   ·   Line {finding.line}\n"
                f"    {finding.message}"
            )

            color = RED if finding.severity == "Error" else (
                ORANGE if finding.severity == "Warning" else BLUE
            )
            item.setForeground(QColor(color))
            item.setData(Qt.ItemDataRole.UserRole, finding)
            self.list.addItem(item)

        self.list.blockSignals(False)
        self.count_label.setText(str(len(self.findings)))

        # Do not auto-select a finding here. Auto-selection emitted
        # finding_selected and moved the editor cursor during live analysis.
        self.list.setCurrentRow(-1)
        if not visible:
            self.details.setText("No findings in this filter.")
        else:
            self.details.setText("Select a finding to jump to its location.")

    def select_row(self, row: int):
        if row < 0 or row >= self.list.count():
            return

        finding = self.list.item(row).data(Qt.ItemDataRole.UserRole)
        if not finding:
            return

        self.details.setText(
            f"<b>{finding.code}</b> · {finding.source}<br><br>"
            f"{finding.message}<br><br>"
            f"<span style='color:#858d9b'>Why it matters</span><br>"
            f"{finding.explanation or 'No additional explanation.'}<br><br>"
            f"<span style='color:#858d9b'>Suggested action</span><br>"
            f"{finding.suggestion or 'Review this location.'}<br><br>"
            f"<span style='color:#858d9b'>Location</span><br>"
            f"Line {finding.line}, column {finding.column}"
        )
        self.finding_selected.emit(finding)


class SettingsDialog(QDialog):
    def __init__(self, settings: QSettings, parent=None):
        super().__init__(parent)

        self.settings = settings
        self.setWindowTitle("PyPulse Settings")
        self.setMinimumWidth(360)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.spider = QCheckBox("Enable spider")
        self.spider.setChecked(settings.value("spider", True, type=bool))

        self.live = QCheckBox("Live analysis (always enabled)")
        self.live.setChecked(True)
        self.live.setEnabled(False)

        self.ruff = QCheckBox("Use Ruff when installed")
        self.ruff.setChecked(settings.value("ruff", True, type=bool))

        self.bandit = QCheckBox("Use Bandit when installed")
        self.bandit.setChecked(settings.value("bandit", True, type=bool))

        self.speed = QSlider(Qt.Orientation.Horizontal)
        self.speed.setRange(3, 25)
        self.speed.setValue(
            int(float(settings.value("speed", 1.0)) * 10)
        )

        self.delay = QSpinBox()
        self.delay.setRange(250, 3000)
        self.delay.setSingleStep(100)
        self.delay.setValue(
            int(settings.value("delay", 700))
        )

        self.font_size = QSpinBox()
        self.font_size.setRange(8, 24)
        self.font_size.setValue(
            int(settings.value("font_size", 10))
        )

        form.addRow(self.spider)
        form.addRow(self.live)
        form.addRow(self.ruff)
        form.addRow(self.bandit)
        form.addRow("Spider speed", self.speed)
        form.addRow("Analysis delay (ms)", self.delay)
        form.addRow("Editor font size", self.font_size)

        layout.addLayout(form)

        buttons = QHBoxLayout()
        buttons.addStretch()

        cancel = QPushButton("Cancel")
        save = QPushButton("Save")
        save.setObjectName("primaryButton")

        cancel.clicked.connect(self.reject)
        save.clicked.connect(self.save_settings)

        buttons.addWidget(cancel)
        buttons.addWidget(save)
        layout.addLayout(buttons)

    def save_settings(self):
        self.settings.setValue("spider", self.spider.isChecked())
        self.settings.setValue("live", True)
        self.settings.setValue("ruff", self.ruff.isChecked())
        self.settings.setValue("bandit", self.bandit.isChecked())
        self.settings.setValue("speed", self.speed.value() / 10)
        self.settings.setValue("delay", self.delay.value())
        self.settings.setValue("font_size", self.font_size.value())
        self.accept()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("PyPulse")
        self.resize(1250, 790)
        self.setMinimumSize(850, 550)

        self.settings = QSettings("PyPulse", "PyPulse")
        self.current_file: Optional[str] = None
        self.dirty = False
        self.revision = 0
        self.latest_findings: list[Finding] = []
        self.pool = QThreadPool.globalInstance()
        self.pool.setMaxThreadCount(1)
        self.active_workers = set()
        self.process = QProcess(self)
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.process.readyReadStandardOutput.connect(self.read_process_output)
        self.process.finished.connect(self.process_finished)
        self.process_mode = None
        self.process_output = ""
        self.pending_package = None
        self.last_run_file = None
        self.temp_run_file = None

        self._build_ui()
        self._build_actions()
        self._apply_settings()
        self._connect_events()

        self.analysis_timer = QTimer(self)
        self.analysis_timer.setSingleShot(True)
        self.analysis_timer.timeout.connect(self.start_analysis)

        self.statusBar().showMessage("Ready")
        self.schedule_analysis()

    def _build_ui(self):
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        toolbar = QToolBar()
        toolbar.setMovable(False)
        toolbar.setObjectName("mainToolbar")
        self.addToolBar(toolbar)

        self.editor = CodeEditor()
        self.spider = SpiderOverlay(self.editor.viewport())
        self.spider.raise_()

        self.findings = FindingsPanel()

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.editor)
        splitter.addWidget(self.findings)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([900, 320])

        root.addWidget(splitter, 1)

        terminal_wrap = QWidget()
        terminal_layout = QVBoxLayout(terminal_wrap)
        terminal_layout.setContentsMargins(8, 5, 8, 7)
        terminal_layout.setSpacing(4)
        terminal_header = QHBoxLayout()
        terminal_title = QLabel("TERMINAL")
        terminal_title.setObjectName("sectionTitle")
        self.terminal_status = QLabel("Ready")
        self.terminal_status.setObjectName("muted")
        terminal_header.addWidget(terminal_title)
        terminal_header.addStretch()
        terminal_header.addWidget(self.terminal_status)
        terminal_layout.addLayout(terminal_header)
        self.terminal_output = QPlainTextEdit()
        self.terminal_output.setReadOnly(True)
        self.terminal_output.setMaximumBlockCount(1500)
        self.terminal_output.setFixedHeight(125)
        self.terminal_output.setFont(QFont("Cascadia Code", 9))
        self.terminal_input = QLineEdit()
        self.terminal_input.setPlaceholderText("Type y to install a missing package, or n to cancel…")
        self.terminal_input.returnPressed.connect(self.handle_terminal_input)
        self.terminal_input.setEnabled(False)
        terminal_layout.addWidget(self.terminal_output)
        terminal_layout.addWidget(self.terminal_input)
        root.addWidget(terminal_wrap)
        self.setCentralWidget(central)

        self.file_label = QLabel("Untitled")
        self.file_label.setObjectName("fileLabel")
        self.statusBar().addPermanentWidget(self.file_label)

        self.language_label = QLabel("Python analysis")
        self.statusBar().addPermanentWidget(self.language_label)

        self._toolbar = toolbar

    def _build_actions(self):
        toolbar = self._toolbar

        def action(text, shortcut, callback):
            item = QAction(text, self)
            if shortcut:
                item.setShortcut(QKeySequence(shortcut))
            item.triggered.connect(callback)
            toolbar.addAction(item)
            return item

        action("New", "Ctrl+N", self.new_file)
        action("Open", "Ctrl+O", self.open_file)
        action("Save", "Ctrl+S", self.save_file)
        action("Save As", "Ctrl+Shift+S", self.save_as)
        toolbar.addSeparator()
        action("Run", "F5", self.run_current_file)
        action("Analyze", "Ctrl+Shift+A", self.start_analysis)
        action("Settings", None, self.open_settings)

        self.spider_action = QAction("Season mascot", self)
        self.spider_action.setCheckable(True)
        self.spider_action.setChecked(True)
        self.spider_action.toggled.connect(self.spider.set_enabled)
        toolbar.addAction(self.spider_action)

        self.live_action = QAction("Live: ON", self)
        self.live_action.setEnabled(False)
        toolbar.addAction(self.live_action)

        self.editor.undoAvailable.connect(
            lambda enabled: self._set_action_enabled("Undo", enabled)
        )

        edit_menu = self.menuBar().addMenu("Edit")
        undo = QAction("Undo", self)
        undo.setShortcut("Ctrl+Z")
        undo.triggered.connect(self.editor.undo)
        edit_menu.addAction(undo)

        redo = QAction("Redo", self)
        redo.setShortcut("Ctrl+Y")
        redo.triggered.connect(self.editor.redo)
        edit_menu.addAction(redo)

        edit_menu.addSeparator()

        select_all = QAction("Select All", self)
        select_all.setShortcut("Ctrl+A")
        select_all.triggered.connect(self.editor.selectAll)
        edit_menu.addAction(select_all)

        navigate = QAction("Go to Line", self)
        navigate.setShortcut("Ctrl+G")
        navigate.triggered.connect(self.go_to_line)
        edit_menu.addAction(navigate)

        file_menu = self.menuBar().addMenu("File")
        for item in toolbar.actions()[:4]:
            file_menu.addAction(item)

        tools_menu = self.menuBar().addMenu("Tools")
        tools_menu.addAction("Run", self.run_current_file)
        tools_menu.addAction("Analyze", self.start_analysis)
        tools_menu.addAction("Settings", self.open_settings)

    def _set_action_enabled(self, name, enabled):
        # Reserved for future toolbar state synchronization.
        pass

    def _connect_events(self):
        self.editor.textChanged.connect(self.on_text_changed)
        self.findings.finding_selected.connect(self.jump_to_finding)

    def _apply_settings(self):
        self.spider.set_enabled(
            self.settings.value("spider", True, type=bool)
        )
        self.spider_action.setChecked(
            self.settings.value("spider", True, type=bool)
        )
        self.spider.set_speed(
            float(self.settings.value("speed", 1.0))
        )
        profile = seasonal_profile()
        self.spider.profile = profile
        self.editor.season_profile = profile
        self.editor.line_area.update()
        self.editor.setStyleSheet(
            "QPlainTextEdit { background: %s; color: %s; selection-background-color: #40566d; }"
            % (profile["background"], TEXT)
        )
        self.language_label.setText(f"Python · {profile['name']}")

        self.settings.setValue("live", True)

        font = self.editor.font()
        font.setPointSize(int(self.settings.value("font_size", 10)))
        self.editor.setFont(font)
        self.editor.setTabStopDistance(
            self.editor.fontMetrics().horizontalAdvance(" ") * 4
        )
        self.editor.setLineSpacing(1.28)

    def terminal_write(self, message: str):
        self.terminal_output.appendPlainText(message.rstrip("\n"))

    def run_current_file(self):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.terminal_write("[PyPulse] A process is already running.")
            return
        if self.current_language() != "Python":
            self.terminal_write("[PyPulse] Run currently supports Python files only.")
            return

        if self.current_file:
            if self.dirty and not self.save_file():
                return
            script = self.current_file
        else:
            import tempfile
            handle = tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", encoding="utf-8", delete=False
            )
            handle.write(self.editor.toPlainText())
            handle.close()
            self.temp_run_file = handle.name
            script = handle.name

        self.last_run_file = script
        self.process_output = ""
        self.process_mode = "run"
        self.pending_package = None
        self.terminal_output.clear()
        self.terminal_write(f"> {Path(sys.executable).name} {script}")
        self.terminal_status.setText("Running…")
        self.terminal_input.setEnabled(False)
        self.process.setProgram(sys.executable)
        self.process.setWorkingDirectory(str(Path(script).resolve().parent))
        self.process.setArguments(["-u", script])
        self.process.start()
        if not self.process.waitForStarted(3000):
            self.terminal_write("[PyPulse] Could not start Python: " + self.process.errorString())
            self.terminal_status.setText("Start failed")

    def read_process_output(self):
        data = bytes(self.process.readAllStandardOutput()).decode("utf-8", errors="replace")
        if data:
            self.process_output += data
            self.terminal_output.moveCursor(QTextCursor.MoveOperation.End)
            self.terminal_output.insertPlainText(data)
            self.terminal_output.ensureCursorVisible()

    def process_finished(self, exit_code, exit_status):
        self.read_process_output()
        if self.process_mode == "run":
            missing = re.search(
                r"No module named ['\"]([A-Za-z_][A-Za-z0-9_.]*)['\"]",
                self.process_output
            )
            if missing:
                module = missing.group(1).split('.')[0]
                package_map = {
                    "PIL": "Pillow", "cv2": "opencv-python",
                    "sklearn": "scikit-learn", "yaml": "PyYAML",
                    "bs4": "beautifulsoup4", "dateutil": "python-dateutil",
                    "serial": "pyserial", "dotenv": "python-dotenv",
                    "Crypto": "pycryptodome", "lxml": "lxml"
                }
                package = package_map.get(module, module)
                if re.fullmatch(r"[A-Za-z0-9_.-]+", package):
                    self.pending_package = package
                    self.terminal_write("")
                    self.terminal_write(f"[PyPulse] Missing package: {package} (import: {module})")
                    self.terminal_write("Install it now? Type y + Enter to install, or n + Enter to cancel.")
                    self.terminal_input.setPlaceholderText(f"Install {package}? y / n")
                    self.terminal_input.setEnabled(True)
                    self.terminal_input.setFocus()
                    self.terminal_status.setText("Package required")
                    return
            self.terminal_status.setText(f"Finished · exit code {exit_code}")
            if exit_code == 0:
                self.terminal_write("\n[PyPulse] Program finished successfully.")
            else:
                self.terminal_write(f"\n[PyPulse] Program exited with code {exit_code}.")
            if self.temp_run_file:
                try:
                    os.unlink(self.temp_run_file)
                except OSError:
                    pass
                self.temp_run_file = None
        elif self.process_mode == "install":
            if exit_code == 0:
                self.terminal_write("\n[PyPulse] Package installed. Running your script again…")
                self.terminal_status.setText("Installed · rerunning")
                self.run_saved_script_again()
                return
            else:
                self.terminal_write("\n[PyPulse] Installation failed. Check the pip output above.")
                self.terminal_status.setText("Install failed")
                self.terminal_input.setEnabled(False)
        self.process_mode = None

    def handle_terminal_input(self):
        answer = self.terminal_input.text().strip().lower()
        self.terminal_input.clear()
        if not self.pending_package:
            self.terminal_write("[PyPulse] No package installation is waiting.")
            return
        if answer in {"y", "yes"}:
            package = self.pending_package
            self.pending_package = None
            self.terminal_input.setEnabled(False)
            self.terminal_input.setPlaceholderText("Installation running…")
            self.terminal_write(f"> {Path(sys.executable).name} -m pip install {package}")
            self.process_mode = "install"
            self.process_output = ""
            self.terminal_status.setText(f"Installing {package}…")
            self.process.setProgram(sys.executable)
            self.process.setArguments(["-m", "pip", "install", package])
            self.process.start()
        elif answer in {"n", "no"}:
            self.pending_package = None
            self.terminal_input.setEnabled(False)
            self.terminal_status.setText("Installation skipped")
            self.terminal_write("[PyPulse] Installation cancelled.")
            if self.temp_run_file:
                try:
                    os.unlink(self.temp_run_file)
                except OSError:
                    pass
                self.temp_run_file = None
        else:
            self.terminal_write("[PyPulse] Please type y or n.")

    def run_saved_script_again(self):
        if not self.last_run_file or not Path(self.last_run_file).exists():
            self.terminal_write("[PyPulse] Could not find the script to rerun.")
            return
        self.process_mode = "run"
        self.process_output = ""
        self.terminal_input.setEnabled(False)
        self.process.setProgram(sys.executable)
        self.process.setWorkingDirectory(str(Path(self.last_run_file).resolve().parent))
        self.process.setArguments(["-u", self.last_run_file])
        self.process.start()

    def current_language(self):
        if not self.current_file:
            return "Python"

        extension = Path(self.current_file).suffix.lower()
        languages = {
            ".py": "Python",
            ".pyw": "Python",
            ".js": "JavaScript",
            ".ts": "TypeScript",
            ".jsx": "JavaScript",
            ".tsx": "TypeScript",
            ".html": "HTML",
            ".css": "CSS",
            ".cpp": "C++",
            ".c": "C",
            ".h": "C/C++",
            ".hpp": "C++",
            ".java": "Java",
            ".cs": "C#",
            ".rs": "Rust",
            ".go": "Go",
            ".php": "PHP",
            ".rb": "Ruby",
            ".json": "JSON",
            ".md": "Markdown",
            ".txt": "Text"
        }
        return languages.get(extension, "Text")

    def update_file_label(self):
        name = Path(self.current_file).name if self.current_file else "Untitled"
        self.file_label.setText(name + ("  •" if self.dirty else ""))

        language = self.current_language()
        if language == "Python":
            self.language_label.setText("Python analysis")
        else:
            self.language_label.setText(
                f"{language} · Advanced diagnostics unavailable"
            )

    def on_text_changed(self):
        self.dirty = True
        self.update_file_label()
        self.schedule_analysis()

    def schedule_analysis(self):
        # Live diagnostics are intentionally always enabled.
        delay = int(self.settings.value("delay", 700))
        self.analysis_timer.start(delay)

    def set_live_analysis(self, enabled=True):
        self.settings.setValue("live", True)
        self.schedule_analysis()

    def start_analysis(self):
        self.analysis_timer.stop()

        if self.current_language() != "Python":
            self.latest_findings = []
            self.findings.set_findings([])
            self.editor.set_finding_highlights([])
            self.statusBar().showMessage(
                f"{self.current_language()}: advanced diagnostics unavailable"
            )
            return

        source = self.editor.toPlainText()
        self.revision += 1
        revision = self.revision

        use_ruff = self.settings.value("ruff", True, type=bool)
        use_bandit = self.settings.value("bandit", True, type=bool)

        worker = AnalysisWorker(
            revision, source, use_ruff, use_bandit
        )
        worker.signals.finished.connect(self.on_analysis_finished)
        self.active_workers.add(worker)
        worker.signals.finished.connect(
            lambda *_args, w=worker: self.active_workers.discard(w)
        )

        self.statusBar().showMessage("Analyzing…")
        self.pool.start(worker)

    def on_analysis_finished(self, revision, findings):
        # Ignore results from an older document revision.
        if revision != self.revision:
            return

        self.latest_findings = findings
        self.findings.set_findings(findings)
        self.editor.set_finding_highlights(findings)

        errors = sum(f.severity == "Error" for f in findings)
        warnings = sum(f.severity == "Warning" for f in findings)

        self.statusBar().showMessage(
            f"Analysis complete · {errors} errors · {warnings} warnings",
            5000
        )

    def jump_to_finding(self, finding):
        block = self.editor.document().findBlockByNumber(
            max(0, finding.line - 1)
        )
        if not block.isValid():
            return

        cursor = QTextCursor(block)
        cursor.movePosition(
            QTextCursor.MoveOperation.Right,
            QTextCursor.MoveMode.MoveAnchor,
            max(0, finding.column - 1)
        )

        self.editor.setTextCursor(cursor)
        self.editor.centerCursor()
        self.editor.setFocus()

    def go_to_line(self):
        from PySide6.QtWidgets import QInputDialog

        line, accepted = QInputDialog.getInt(
            self,
            "Go to Line",
            "Line number:",
            1,
            1,
            max(1, self.editor.blockCount())
        )

        if accepted:
            block = self.editor.document().findBlockByNumber(line - 1)
            cursor = QTextCursor(block)
            self.editor.setTextCursor(cursor)
            self.editor.centerCursor()
            self.editor.setFocus()

    def confirm_discard(self):
        if not self.dirty:
            return True

        answer = QMessageBox.question(
            self,
            "Unsaved changes",
            "Save changes before continuing?",
            QMessageBox.StandardButton.Save
            | QMessageBox.StandardButton.Discard
            | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Save
        )

        if answer == QMessageBox.StandardButton.Cancel:
            return False

        if answer == QMessageBox.StandardButton.Save:
            return self.save_file()

        return True

    def new_file(self):
        if not self.confirm_discard():
            return

        self.current_file = None
        self.editor.clear()
        self.dirty = False
        self.update_file_label()
        self.schedule_analysis()

    def open_file(self):
        if not self.confirm_discard():
            return

        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Open source file",
            "",
            "Source files (*.py *.pyw *.js *.ts *.cpp *.c *.h *.java "
            "*.cs *.rs *.go *.php *.rb *.html *.css *.json *.md *.txt);;"
            "All files (*.*)"
        )

        if not filename:
            return

        try:
            with tokenize.open(filename) as file:
                content = file.read()
        except (OSError, UnicodeError, SyntaxError):
            try:
                with open(filename, "r", encoding="utf-8-sig", errors="replace") as file:
                    content = file.read()
            except OSError as exc:
                QMessageBox.critical(
                    self, "Open failed", str(exc)
                )
                return

        self.current_file = filename
        self.editor.setPlainText(content)
        self.editor.document().setModified(False)
        self.dirty = False
        self.update_file_label()
        self.schedule_analysis()

    def save_file(self):
        if not self.current_file:
            return self.save_as()

        try:
            with open(self.current_file, "w", encoding="utf-8", newline="") as file:
                file.write(self.editor.toPlainText())
        except OSError as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return False

        self.dirty = False
        self.editor.document().setModified(False)
        self.update_file_label()
        self.statusBar().showMessage("File saved", 3000)
        return True

    def save_as(self):
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save source file",
            self.current_file or "untitled.py",
            "Python files (*.py);;All files (*.*)"
        )

        if not filename:
            return False

        self.current_file = filename
        return self.save_file()

    def open_settings(self):
        dialog = SettingsDialog(self.settings, self)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._apply_settings()
            self.spider.set_speed(
                float(self.settings.value("speed", 1.0))
            )
            self.schedule_analysis()

    def closeEvent(self, event):
        if not self.confirm_discard():
            event.ignore()
            return

        self.analysis_timer.stop()
        self.spider.timer.stop()
        self.pool.clear()
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.kill()
            self.process.waitForFinished(1000)
        if self.temp_run_file:
            try:
                os.unlink(self.temp_run_file)
            except OSError:
                pass
        super().closeEvent(event)


STYLESHEET = """
QMainWindow, QWidget {
    background: #17191d;
    color: #d8dce5;
    font-family: "Segoe UI";
    font-size: 9pt;
}

QMenuBar {
    background: #1b1e23;
    border-bottom: 1px solid #343943;
    padding: 3px;
}

QMenuBar::item {
    padding: 5px 9px;
    background: transparent;
}

QMenuBar::item:selected {
    background: #303640;
}

QMenu {
    background: #22262d;
    border: 1px solid #3b424d;
}

QMenu::item {
    padding: 6px 25px;
}

QMenu::item:selected {
    background: #303b4a;
}

QToolBar {
    background: #1b1e23;
    border: none;
    border-bottom: 1px solid #343943;
    spacing: 5px;
    padding: 5px 8px;
}

QToolButton {
    color: #cbd2dc;
    background: transparent;
    border: 1px solid transparent;
    padding: 5px 9px;
}

QToolButton:hover {
    background: #2a3039;
    border-color: #414955;
}

QToolButton:checked {
    color: #9bc7f2;
    background: #263647;
    border-color: #3c5b78;
}

QPlainTextEdit {
    background: #17191d;
    color: #d8dce5;
    selection-background-color: #354d68;
    border: none;
    padding: 8px 5px;
}

QSplitter::handle {
    background: #343943;
    width: 1px;
}

QLabel#sectionTitle {
    color: #aeb8c6;
    font-size: 9pt;
    font-weight: 700;
    letter-spacing: 1px;
}

QLabel#muted {
    color: #858d9b;
}

QLabel#fileLabel {
    color: #aeb8c6;
    padding: 0 8px;
}

QLabel#details {
    color: #b8c0cc;
    background: #20242a;
    border: 1px solid #343943;
    padding: 9px;
    min-height: 125px;
}

QListWidget {
    background: #1b1e23;
    border: 1px solid #343943;
    outline: none;
}

QListWidget::item {
    padding: 9px 6px;
    border-bottom: 1px solid #2b3038;
}

QListWidget::item:selected {
    background: #2a3441;
}

QComboBox, QSpinBox {
    background: #242830;
    border: 1px solid #3b424d;
    padding: 5px 7px;
    min-height: 20px;
}

QComboBox QAbstractItemView {
    background: #242830;
    selection-background-color: #354d68;
}

QPushButton {
    background: #2a3039;
    border: 1px solid #414955;
    padding: 6px 13px;
}

QPushButton:hover {
    background: #343d49;
}

QPushButton#primaryButton {
    background: #315d83;
    border-color: #4779a5;
    color: white;
}

QStatusBar {
    background: #1b1e23;
    border-top: 1px solid #343943;
    color: #929baa;
}

QCheckBox {
    spacing: 8px;
}

QSlider::groove:horizontal {
    background: #343943;
    height: 4px;
}

QSlider::handle:horizontal {
    background: #77a9d7;
    width: 12px;
    margin: -5px 0;
    border-radius: 6px;
}
"""


def main():
    os.chdir(get_project_dir())
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)

    window = MainWindow()
    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())