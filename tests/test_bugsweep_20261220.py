"""Regressionstests — Bugsweep CleanMarkdown 2026-12-20 (Iteration #4).

Deckt fünf kohärente Fehlerklassen im Prüfbereich #4 ab:
- BS-01: Service-Worker `activate` löschte fremde Same-Origin-Caches (`web_companion/sw.js`).
- BS-02: Web-Companion `renderMarkdown` erlaubte gefährliche URL-Schemata (`javascript:`,
  `data:`, `vbscript:`, `//...`) in `<a href>`/`<img src>` und verschluckte ungeschlossene
  Fenced-Code-Blöcke am Dateiende (`web_companion/app.js`).
- BS-03: Session-v1-Austauschvertrag (`workspace: read|write`, Dateinamen mit Punkten,
  Fallback auf `data.workspace`, Array-/Unbekannt-Guards) sowie Währungs-`$`-Schutz über
  Wort- und Absatzgrenzen in Web-Companion und Desktop (`web_companion/app.js`, `main.py`).
- BS-04: Veraltetes `_session_asset_dir` nach `save_file`/`save_file_as` (kaputte Bildvorschau
  und Umgehung der Dokumentordner-Grenze bei relativen Links) sowie CLI-/Startpfad-Behandlung
  für `.json`-Sessions und Ordnerargumente (`main.py`).
- BS-05: Schreibzugriff in `TranslationSystem.t()` auf schreibgeschützte Installationsordner
  (MSIX / Program Files) sowie ungefangene `ValueError`/`OSError` beim Lesen der `finished`-
  IPC-Datei im Supervisor (`translator.py`, `launcher.py`).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

from PySide6.QtCore import QUrl
from PySide6.QtGui import QColor, QImage

import launcher
from translator import TranslationSystem

PROJECT_ROOT = Path(__file__).resolve().parents[1]
NODE_EXE = shutil.which("node") or "node"


def _run_node_json(script: str) -> dict:
    result = subprocess.run(
        [NODE_EXE, "-e", script],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, f"Node evaluation failed:\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}"
    return json.loads(result.stdout.strip())


def test_bs01_service_worker_activate_preserves_foreign_origin_caches():
    """BS-01: Service Worker darf beim Aktivieren nur eigene `cleanmarkdown-pwa-*`-Caches
    bereinigen und keine Caches anderer lokaler Apps auf derselben Origin löschen."""
    script = r"""
const fs = require('node:fs');
const vm = require('node:vm');

const code = fs.readFileSync('web_companion/sw.js', 'utf8');
const nameMatch = code.match(/const\s+CACHE_NAME\s*=\s*['"]([^'"]+)['"]/);
const activeCache = nameMatch ? nameMatch[1] : 'cleanmarkdown-pwa-current';

const deleted = [];
const existing = [
  'cleanmarkdown-pwa-v1.0.0',
  'cleanmarkdown-pwa-v1.0.1',
  activeCache,
  'other-brick-pwa-v2.1.0',
  'workbox-precache-v2-localhost',
];

const listeners = {};
let claimed = false;
const ctx = {
  self: {
    addEventListener(type, fn) { listeners[type] = fn; },
    skipWaiting() { return Promise.resolve(); },
    clients: { claim() { claimed = true; return Promise.resolve(); } },
  },
  caches: {
    keys() { return Promise.resolve(existing.slice()); },
    delete(name) { deleted.push(name); return Promise.resolve(true); },
    open() { return Promise.resolve({ addAll: () => Promise.resolve(), put: () => Promise.resolve() }); },
    match() { return Promise.resolve(null); },
  },
  fetch: () => Promise.resolve(null),
  Promise,
};
vm.createContext(ctx);
vm.runInContext(code, ctx);

let pending;
listeners.activate({ waitUntil(p) { pending = p; } });
Promise.resolve(pending).then(() => {
  console.log(JSON.stringify({ activeCache, deleted, claimed }));
});
"""
    out = _run_node_json(script)
    assert out["claimed"] is True
    assert "cleanmarkdown-pwa-v1.0.0" in out["deleted"]
    assert "cleanmarkdown-pwa-v1.0.1" in out["deleted"]
    assert out["activeCache"] not in out["deleted"]
    assert "other-brick-pwa-v2.1.0" not in out["deleted"]
    assert "workbox-precache-v2-localhost" not in out["deleted"]


def test_bs02_web_companion_render_markdown_blocks_xss_urls_and_flushes_unclosed_fence():
    """BS-02: Gefährliche URL-Schemata in Links/Bildern dürfen nicht als ausführbare
    Attribute gerendert werden; ungeschlossene Code-Blöcke am Dateiende bleiben sichtbar."""
    script = r"""
const fs = require('node:fs');
const vm = require('node:vm');

function makeEl() {
  return {
    value: '',
    textContent: '',
    innerHTML: '',
    selectionStart: 0,
    selectionEnd: 0,
    classList: { add() {}, remove() {} },
    setAttribute() {},
    getAttribute() { return ''; },
    addEventListener() {},
    focus() {},
    click() {},
    select() {},
  };
}

const code = fs.readFileSync('web_companion/app.js', 'utf8');
const store = {};
const win = { addEventListener() {} };
const doc = {
  documentElement: makeEl(),
  body: { appendChild() {}, removeChild() {} },
  getElementById() { return makeEl(); },
  querySelectorAll() { return []; },
  createElement() { return makeEl(); },
  addEventListener() {},
};
const ctx = {
  window: win,
  document: doc,
  localStorage: {
    getItem(k) { return store[k] || null; },
    setItem(k, v) { store[k] = String(v); },
  },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  Blob: class {},
  URL: { createObjectURL: () => 'blob:mock', revokeObjectURL() {} },
  FileReader: class {},
  alert() {},
  setTimeout() { return 1; },
};
vm.createContext(ctx);
vm.runInContext(code, ctx);
const api = win.CleanMarkdownWeb;

const xssHtml = api.renderMarkdown([
  '[Klick](javascript:alert(1))',
  '[Tab](JaVaScRiPt\t:alert(2))',
  '[Daten](data:text/html,<script>alert(3)</script>)',
  '[VB](vbscript:msgbox(4))',
  '[UNC](//evil.example/payload)',
  '![Böses Bild](javascript:alert(5))',
  '![SVG-Payload](data:image/svg+xml,<svg onload=alert(6)>)',
  '![Netzbild](\\\\server\\share\\track.png)',
  '[Sicher](https://example.org/docs)',
  '[Doku](https://example.org/user_guide)',
  '[NestedBreakout](https://example.org/![ tabindex=0 autofocus onfocus=location=this.dataset.x data-x=javascript:alert%281%29 ](y=))',
  '![Formel $x_1$](assets/bild_1.png)',
  'Inline `foo_bar_baz` und `$x + y$` sowie `[Roh](https://example.org/a_b)` neben $a_1 + a_2$.',
  '[Mail](mailto:test@example.org)',
  '[Anker](#kapitel-1)',
  '[Relativ](unterordner/notiz.md)',
  '![Diagramm](assets/diagram.png)',
].join('\n\n'));

const unclosedHtml = api.renderMarkdown('# Titel\n\n```python\nx = 1 < 2\nprint(x)');

console.log(JSON.stringify({ xssHtml, unclosedHtml }));
"""
    out = _run_node_json(script)
    xss_html = out["xssHtml"]
    unclosed_html = out["unclosedHtml"]

    for forbidden in (
        'href="javascript:',
        "href='javascript:",
        "JaVaScRiPt",
        'href="data:',
        'href="vbscript:',
        'href="//evil.example',
        'src="javascript:',
        'src="data:',
        "\\\\server\\share",
        "autofocus",
        "onfocus=",
        'target="<em>',
    ):
        assert forbidden not in xss_html, f"Gefährliches URL-Ziel ungefiltert im HTML: {forbidden}"

    # Sichtbarer Text, Unterstrich-URLs, Inline-Code und Mathe-Subskripte bleiben intakt
    assert "Klick" in xss_html
    assert "Böses Bild" in xss_html
    assert 'href="https://example.org/docs"' in xss_html
    assert '<a href="https://example.org/user_guide" target="_blank" rel="noopener noreferrer">Doku</a>' in xss_html
    assert '<img src="assets/bild_1.png" alt="Formel $x_1$">' in xss_html
    assert '<figcaption>Formel <code class="math">x_1</code></figcaption>' in xss_html
    assert "<code>foo_bar_baz</code>" in xss_html
    assert "<code>$x + y$</code>" in xss_html
    assert "<code>[Roh](https://example.org/a_b)</code>" in xss_html
    assert '<code class="math">a_1 + a_2</code>' in xss_html
    assert 'href="mailto:test@example.org"' in xss_html
    assert 'href="#kapitel-1"' in xss_html
    assert 'href="unterordner/notiz.md"' in xss_html
    assert 'src="assets/diagram.png"' in xss_html

    # Ungeschlossener Code-Block am EOF geht nicht verloren
    assert '<pre><code class="language-python">' in unclosed_html
    assert "x = 1 &lt; 2" in unclosed_html
    assert "print(x)" in unclosed_html


def test_bs03_web_companion_session_v1_contract_and_cleaner_currency_fences(main_module, tmp_path, monkeypatch):
    """BS-03: Session-v1-Export/-Import im Web-Companion folgt EXPORTFORMAT.md (`read`/`write`,
    Dateinamen mit Punkten, Fallbacks/Typguards), und Währungsbeträge behalten ihr `$`-Zeichen
    im Web-Companion wie auch in der Desktop-App."""
    script = r"""
const fs = require('node:fs');
const vm = require('node:vm');

const elements = {};
function makeEl(id) {
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    selectionStart: 0,
    selectionEnd: 0,
    attrs: {},
    classes: new Set(),
    classList: {
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      has(c) { return this._set.has(c); },
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] || ''; },
    addEventListener() {},
    focus() {},
    click() { if (this._onClick) this._onClick(); },
    select() {},
  };
}
function getEl(id) {
  if (!elements[id]) {
    const el = makeEl(id);
    el.classList._set = el.classes;
    elements[id] = el;
  }
  return elements[id];
}

const downloads = [];
const alerts = [];
const store = {};
const win = { addEventListener() {} };
const docElem = makeEl('html');
docElem.classList._set = docElem.classes;

const doc = {
  documentElement: docElem,
  body: {
    appendChild(el) {
      el._onClick = () => {
        downloads.push({ download: el.download, blobContent: el._blobContent });
      };
    },
    removeChild() {},
  },
  getElementById: getEl,
  querySelectorAll() { return []; },
  createElement(tag) {
    const el = makeEl(tag);
    el.classList._set = el.classes;
    return el;
  },
  addEventListener() {},
};

let lastBlobText = '';
class MockBlob {
  constructor(parts) {
    lastBlobText = parts.join('');
    this.text = lastBlobText;
  }
}

const ctx = {
  window: win,
  document: doc,
  localStorage: {
    getItem(k) { return store[k] || null; },
    setItem(k, v) { store[k] = String(v); },
  },
  navigator: { clipboard: { writeText: () => Promise.resolve() } },
  Blob: MockBlob,
  URL: {
    createObjectURL(blob) { return 'blob:' + (blob.text ? 'ok' : 'empty'); },
    revokeObjectURL() {},
  },
  FileReader: class {},
  alert(msg) { alerts.push(msg); },
  setTimeout(fn) { fn(); return 1; },
};

// Patch anchor href assignment to attach lastBlobText for inspection
const origCreate = doc.createElement;
doc.createElement = function(tag) {
  const el = origCreate(tag);
  if (tag === 'a') {
    Object.defineProperty(el, 'href', {
      set(v) { this._href = v; this._blobContent = lastBlobText; },
      get() { return this._href; },
    });
  }
  return el;
};

vm.createContext(ctx);
vm.runInContext(fs.readFileSync('web_companion/app.js', 'utf8'), ctx);
const api = win.CleanMarkdownWeb;

// 1. Export session from Reading Mode with dotted filename without .md extension
getEl('file-name-input').value = 'release-v1.0.5-notes';
getEl('markdown-editor').value = '# Release\n\nAlles bereit.';
api.setTheme('night');
api.setMode('view');
api.exportSession();

// 2. Import session where settings omits defaultMode, but workspace is 'read' and theme is 'dark'
api.setMode('editor');
api.setTheme('paper');
const importedFallback = api.importSessionData({
  version: 'cleanmarkdown-session-v1',
  fileName: 'bericht.md',
  markdown: '# Bericht',
  theme: 'dark',
  workspace: 'read',
  settings: { language: 'en' },
});
const stateAfterFallback = {
  importedFallback,
  themeAttr: docElem.attrs['data-theme'],
  viewActive: getEl('preview-pane').classes.has('active'),
};

// 3. Unknown theme & malformed array settings must not corrupt existing theme/mode or accept top-level array
const arrayRejected = api.importSessionData([]);
const importedUnknown = api.importSessionData({
  version: 'cleanmarkdown-session-v1',
  fileName: 'bleibt.md',
  markdown: '# Bleibt',
  theme: 'solarized',
  workspace: 'read',
  settings: [],
});
const stateAfterUnknown = {
  arrayRejected,
  importedUnknown,
  themeAttr: docElem.attrs['data-theme'],
  viewActive: getEl('preview-pane').classes.has('active'),
};

// 4. stripMarkdown & renderMarkdown currency + tilde/c++ fences
const currencySample = [
  'Preis: $100 und noch mal $200.',
  'Preis: $100 und Kosten ($x$).',
  'Preis: $100 und $$a + b$$.',
  'Budget: $10 heute.\nMorgen: $20 geplant.',
  'Formel: $a^2 + b^2 = c^2$ und $x$.',
].join('\n\n');
const strippedCurrency = api.stripMarkdown(currencySample);
const renderedCurrency = api.renderMarkdown('Preis: $100 und noch mal $200 sowie ($x$). Formel: $a^2 + b^2$.');
const strippedFences = api.stripMarkdown('~~~c++\nint a = 1;\n~~~\n\n```\n```');

console.log(JSON.stringify({
  exportedFile: downloads[0].download,
  exportedPayload: JSON.parse(downloads[0].blobContent),
  stateAfterFallback,
  stateAfterUnknown,
  strippedCurrency,
  renderedCurrency,
  strippedFences,
}));
"""
    out = _run_node_json(script)

    # 1. Export contract per EXPORTFORMAT.md
    assert out["exportedFile"] == "release-v1.0.5-notes.cleanmarkdown-session-v1.json"
    assert out["exportedPayload"]["workspace"] == "read"

    # Verify Desktop loads the Web-exported session directly into Reading Mode
    app = main_module.QApplication.instance() or main_module.QApplication([])
    window = main_module.MainWindow()
    session_file = tmp_path / out["exportedFile"]
    session_file.write_text(json.dumps(out["exportedPayload"], ensure_ascii=False), encoding="utf-8")
    errors = []
    monkeypatch.setattr(main_module.QMessageBox, "critical", lambda *a, **k: errors.append(a))
    try:
        window.load_session_file(session_file)
        assert errors == []
        assert window.tabs.currentIndex() == 0

        # 2. Web Companion import parity
        assert out["stateAfterFallback"] == {
            "importedFallback": True,
            "themeAttr": "night",
            "viewActive": True,
        }
        assert out["stateAfterUnknown"] == {
            "arrayRejected": False,
            "importedUnknown": True,
            "themeAttr": "night",
            "viewActive": True,
        }

        # 3. Currency preservation in Web Companion AND Desktop (inkl. $100 vor ($x$) und vor $$a + b$$)
        assert "$100 und noch mal $200." in out["strippedCurrency"]
        assert "Preis: $100 und Kosten (x)." in out["strippedCurrency"]
        assert "Preis: $100 und a + b." in out["strippedCurrency"]
        assert "Budget: $10 heute.\nMorgen: $20 geplant." in out["strippedCurrency"]
        assert "Formel: a^2 + b^2 = c^2 und x." in out["strippedCurrency"]
        assert '<code class="math">100' not in out["renderedCurrency"]
        assert '(<code class="math">x</code>)' in out["renderedCurrency"]
        assert '<code class="math">a^2 + b^2</code>' in out["renderedCurrency"]
        assert out["strippedFences"] == "int a = 1;"

        desktop_sample = (
            "Preis: $100 und noch mal $200.\n\n"
            "Preis: $100 und Kosten ($x$).\n\n"
            "Preis: $100 und $$a + b$$.\n\n"
            "Budget: $10 heute.\nMorgen: $20 geplant.\n\n"
            "Formel: $a^2 + b^2 = c^2$ und $x$."
        )
        desktop_stripped = window._strip_markdown_formatting(desktop_sample)
        assert "$100 und noch mal $200." in desktop_stripped
        assert "Preis: $100 und Kosten (x)." in desktop_stripped
        assert "Preis: $100 und a + b." in desktop_stripped
        assert "Budget: $10 heute.\nMorgen: $20 geplant." in desktop_stripped
        assert "Formel: a^2 + b^2 = c^2 und x." in desktop_stripped

        desktop_math_html = window._inject_math_markup(
            "Preis: $100 und noch mal $200 sowie ($x$). Formel: $a^2 + b^2$."
        )
        assert "$100 und noch mal $200 sowie (<span class=\"math-inline\">x</span>)." in desktop_math_html
        assert '<span class="math-inline">a^2 + b^2</span>' in desktop_math_html
    finally:
        window.is_modified = False
        window.close()
        app.processEvents()


def test_bs04_desktop_save_updates_session_asset_dir_and_cli_startup_dispatches_sessions_and_skips_dirs(
    main_module, tmp_path, monkeypatch
):
    """BS-04: Nach Speichern/Speichern-unter eines neuen oder verschobenen Dokuments muss
    `_session_asset_dir` auf den neuen Zielordner zeigen (Bildvorschau + Traversal-Schutz);
    außerdem muss `MainWindow(initial_path)` `.json`-Sessions laden und Ordner ignorieren."""
    app = main_module.QApplication.instance() or main_module.QApplication([])

    dir_a = tmp_path / "ordner_a"
    dir_b = tmp_path / "ordner_b"
    dir_a.mkdir()
    dir_b.mkdir()
    outside_pdf = tmp_path / "geheim.pdf"
    outside_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")

    image = QImage(4, 4, QImage.Format.Format_RGB32)
    image.fill(QColor("blue"))
    image.save(str(dir_a / "lokal_a.png"))
    image.save(str(dir_b / "lokal_b.png"))

    window = main_module.MainWindow()
    opened_urls: list[str] = []
    asked_prompts: list[tuple] = []
    preview_bases: list[Path | None] = []

    monkeypatch.setattr(main_module.QDesktopServices, "openUrl", lambda url: opened_urls.append(url.toString()) or True)
    monkeypatch.setattr(
        main_module.QMessageBox,
        "question",
        lambda *a, **k: asked_prompts.append(a) or main_module.QMessageBox.StandardButton.No,
    )
    monkeypatch.setattr(
        main_module,
        "ImagePreviewDialog",
        lambda url_str, translator, base_dir=None, parent=None: (
            preview_bases.append(base_dir) or SimpleNamespace(exec=lambda: 0)
        ),
    )

    session_win = None
    dir_win = None
    try:
        # Neues Dokument anlegen und erstmalig in dir_a speichern
        window.editor.setPlainText("![Bild](lokal_a.png)\n\n[Ausbruch](../geheim.pdf)")
        target_a = dir_a / "notiz.md"
        monkeypatch.setattr(main_module.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target_a), ""))
        assert window.save_file_as() is True
        assert window._session_asset_dir == dir_a

        # Bildvorschau nutzt dir_a, und Traversal ../geheim.pdf fragt zwingend nach!
        window._open_anchor(QUrl("lokal_a.png"))
        assert preview_bases == [dir_a]
        window._open_anchor(QUrl("../geheim.pdf"))
        assert opened_urls == []
        assert len(asked_prompts) == 1

        # Speichern unter in dir_b aktualisiert _session_asset_dir auf dir_b
        target_b = dir_b / "notiz_verschoben.md"
        monkeypatch.setattr(main_module.QFileDialog, "getSaveFileName", lambda *a, **k: (str(target_b), ""))
        assert window.save_file_as() is True
        assert window._session_asset_dir == dir_b
        window._open_anchor(QUrl("lokal_b.png"))
        assert preview_bases[-1] == dir_b

        # CLI-/Initialpfad mit .json-Session lädt Session statt Rohtext; Ordnerpfad wirft keinen Fehlerdialog
        critical_errors: list[tuple] = []
        monkeypatch.setattr(main_module.QMessageBox, "critical", lambda *a, **k: critical_errors.append(a))

        session_path = dir_a / "start.cleanmarkdown-session-v1.json"
        session_path.write_text(
            json.dumps(
                {
                    "version": "cleanmarkdown-session-v1",
                    "fileName": "aus-session.md",
                    "markdown": "# Aus Session geladen",
                    "theme": "paper",
                    "workspace": "read",
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        session_win = main_module.MainWindow(session_path)
        assert critical_errors == []
        assert session_win.current_file is None
        assert session_win.session_display_name == "aus-session.md"
        assert session_win.editor.toPlainText() == "# Aus Session geladen"
        assert session_win.tabs.currentIndex() == 0

        dir_win = main_module.MainWindow(dir_a)
        assert critical_errors == []
        assert dir_win.current_file is None

        # P3-01: Schlägt initial_path fehl, bleibt der konfigurierte default_mode ('editor' -> Tab 1) erhalten
        main_module.SettingsStore().save(main_module.AppSettings(default_mode="editor"))
        corrupt_session = dir_a / "kaputt.json"
        corrupt_session.write_text("{broken json", encoding="utf-8")
        corrupt_win = main_module.MainWindow(corrupt_session)
        try:
            assert len(critical_errors) == 1
            assert corrupt_win.tabs.currentIndex() == 1
        finally:
            corrupt_win.is_modified = False
            corrupt_win.close()
    finally:
        for w in (window, session_win, dir_win):
            if w is not None:
                w.is_modified = False
                w.close()
        app.processEvents()


def test_bs05_readonly_translations_lookup_and_launcher_finished_parse_resilience(tmp_path, monkeypatch):
    """BS-05: `TranslationSystem.t()` darf bei unbekannten Schlüsseln nicht in das
    Installationsverzeichnis schreiben (MSIX/Program-Files Read-Only), und `launcher.supervise()`
    darf bei leerer oder kurzzeitig gesperrter `finished`-Datei das Shutdown-Timeout nicht verlieren."""
    locales_dir = tmp_path / "locales"
    locales_dir.mkdir()
    catalog_path = locales_dir / "translations.json"
    initial_catalog = {"ok_btn": {"de": "OK", "en": "OK", "es": "OK", "zh": "确定", "ja": "OK", "ru": "ОК"}}
    catalog_path.write_text(json.dumps(initial_catalog, ensure_ascii=False), encoding="utf-8")
    before_bytes = catalog_path.read_bytes()

    translator = TranslationSystem("de", app_dir=tmp_path)

    def forbidden_save():
        raise PermissionError("Installationsordner unter Program Files / WindowsApps ist schreibgeschützt")

    monkeypatch.setattr(translator, "_save_translations", forbidden_save)
    assert translator.t("Übersicht exportieren") == "Übersicht exportieren"
    assert "Übersicht exportieren" not in translator.translations
    assert catalog_path.read_bytes() == before_bytes

    # Launcher: leere / ungültige `finished`-Datei darf nach `ready` nicht als ValueError eskalieren
    guard_dir = tmp_path / "guard"
    guard_dir.mkdir()
    (guard_dir / "ready").write_text("", encoding="utf-8")
    (guard_dir / "finished").write_text("", encoding="utf-8")

    now = [0.0]
    killed = [False]

    class HungAfterCloseChild:
        def poll(self):
            return -9 if killed[0] else None

        def kill(self):
            killed[0] = True

        def wait(self, timeout=None):
            return -9

    code, reason = launcher.supervise(
        HungAfterCloseChild(),
        guard_dir,
        startup_seconds=1.0,
        shutdown_seconds=0.5,
        clock=lambda: now[0],
        sleep=lambda step: now.__setitem__(0, now[0] + step),
    )
    assert killed[0] is True
    assert (code, reason) == (0, "shutdown_timeout")

    # Kurzzeitiger OSError beim ersten Leseversuch von `finished` darf ebenfalls nicht abbrechen
    guard_dir2 = tmp_path / "guard_transient"
    guard_dir2.mkdir()
    (guard_dir2 / "ready").write_text("", encoding="utf-8")
    finished_path = guard_dir2 / "finished"
    finished_path.write_text("7", encoding="utf-8")

    orig_read_text = Path.read_text
    attempts = [0]

    def flaky_read_text(self, *args, **kwargs):
        if self == finished_path:
            attempts[0] += 1
            if attempts[0] == 1:
                raise PermissionError("transient sharing violation")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", flaky_read_text)
    now2 = [0.0]
    killed2 = [False]

    class HungChild2:
        def poll(self):
            return -9 if killed2[0] else None

        def kill(self):
            killed2[0] = True

        def wait(self, timeout=None):
            return -9

    code2, reason2 = launcher.supervise(
        HungChild2(),
        guard_dir2,
        startup_seconds=1.0,
        shutdown_seconds=0.5,
        clock=lambda: now2[0],
        sleep=lambda step: now2.__setitem__(0, now2[0] + step),
    )
    assert attempts[0] >= 2
    assert killed2[0] is True
    assert (code2, reason2) == (7, "shutdown_timeout")

    # P2-02: Dauerhafter OSError sowie nicht-UTF-8-Bytes (UnicodeDecodeError) auf `finished`
    # dürfen das Shutdown-Timeout ebenfalls niemals aushebeln
    guard_dir3 = tmp_path / "guard_perm_oserror"
    guard_dir3.mkdir()
    (guard_dir3 / "ready").write_text("", encoding="utf-8")
    perm_finished = guard_dir3 / "finished"
    perm_finished.write_text("9", encoding="utf-8")

    def always_locked_read_text(self, *args, **kwargs):
        if self == perm_finished:
            raise PermissionError("permanent file lock")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", always_locked_read_text)
    now3 = [0.0]
    killed3 = [False]

    class HungChild3:
        def poll(self):
            return -9 if killed3[0] else None

        def kill(self):
            killed3[0] = True

        def wait(self, timeout=None):
            return -9

    code3, reason3 = launcher.supervise(
        HungChild3(),
        guard_dir3,
        startup_seconds=1.0,
        shutdown_seconds=0.5,
        clock=lambda: now3[0],
        sleep=lambda step: now3.__setitem__(0, now3[0] + step),
    )
    assert killed3[0] is True
    assert (code3, reason3) == (0, "shutdown_timeout")

    monkeypatch.setattr(Path, "read_text", orig_read_text)
    guard_dir4 = tmp_path / "guard_bad_utf8"
    guard_dir4.mkdir()
    (guard_dir4 / "ready").write_text("", encoding="utf-8")
    (guard_dir4 / "finished").write_bytes(b"\xff\xfe\x80")
    now4 = [0.0]
    killed4 = [False]

    class HungChild4:
        def poll(self):
            return -9 if killed4[0] else None

        def kill(self):
            killed4[0] = True

        def wait(self, timeout=None):
            return -9

    code4, reason4 = launcher.supervise(
        HungChild4(),
        guard_dir4,
        startup_seconds=1.0,
        shutdown_seconds=0.5,
        clock=lambda: now4[0],
        sleep=lambda step: now4.__setitem__(0, now4[0] + step),
    )
    assert killed4[0] is True
    assert (code4, reason4) == (0, "shutdown_timeout")


