# -*- mode: python ; coding: utf-8 -*-

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter', 'unittest', 'pydoc', 'ssl', 'email', 'http', 'urllib',
        'xml', 'sqlite3', 'multiprocessing',
        'PySide6.QtNetwork', 'PySide6.QtSvg', 'PySide6.QtOpenGL',
        'PySide6.QtOpenGLWidgets', 'PySide6.QtPdf', 'PySide6.QtQml',
        'PySide6.QtQuick', 'PySide6.QtSql', 'PySide6.QtPrintSupport',
        'PySide6.QtXml', 'PySide6.QtTest', 'PySide6.QtDBus',
    ],
    noarchive=False,
    optimize=1,
)

DROP_PATTERNS = (
    'opengl32sw.dll',
    'd3dcompiler',
    'qt6network',
    'qtnetwork',
    'qt6svg',
    'qt6pdf',
    'qt6opengl',
    'qdirect2d.dll',
    'qminimal.dll',
    'libcrypto-',
    'libssl-',
    'imageformats',
    'networkinformation',
    'tls\\',
    'tls/',
    'iconengines',
    'generic\\',
    'generic/',
    'translations\\',
    'translations/',
)

def keep_entry(entry):
    name = entry[0].lower()
    return not any(p in name for p in DROP_PATTERNS)

a.binaries = [b for b in a.binaries if keep_entry(b)]
a.datas = [d for d in a.datas if keep_entry(d)]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='addxor-desktop',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
