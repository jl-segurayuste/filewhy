from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from filewhy.plugin import Finding

# (nombre, firma de bytes, offset) -- de más específica a más genérica.
_SIGNATURES: list[tuple[str, bytes, int]] = [
    ("PDF", b"%PDF-", 0),
    ("ZIP", b"PK\x03\x04", 0),
    ("ZIP (vacío)", b"PK\x05\x06", 0),
    ("PE/EXE (Windows)", b"MZ", 0),
    ("ELF (Linux)", b"\x7fELF", 0),
    ("PNG", b"\x89PNG\r\n\x1a\n", 0),
    ("JPEG", b"\xff\xd8\xff", 0),
    ("GIF", b"GIF87a", 0),
    ("GIF", b"GIF89a", 0),
    ("GZIP", b"\x1f\x8b", 0),
    ("OLE (Office antiguo: .doc/.xls/.ppt/.msi)", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0),
    ("RAR", b"Rar!\x1a\x07", 0),
    ("7-Zip", b"7z\xbc\xaf\x27\x1c", 0),
]

_ZIP = {"ZIP", "ZIP (vacío)"}
_OLE = "OLE (Office antiguo: .doc/.xls/.ppt/.msi)"

# Extensión -> nombres de firma que serían normales para ella.
_EXPECTED: dict[str, set[str]] = {
    ".pdf": {"PDF"},
    ".zip": {"ZIP", "ZIP (vacío)"},
    ".jar": {"ZIP", "ZIP (vacío)"},
    ".apk": {"ZIP", "ZIP (vacío)"},
    ".docx": {"ZIP", "ZIP (vacío)"},
    ".xlsx": {"ZIP", "ZIP (vacío)"},
    ".pptx": {"ZIP", "ZIP (vacío)"},
    ".exe": {"PE/EXE (Windows)"},
    ".dll": {"PE/EXE (Windows)"},
    ".png": {"PNG"},
    ".jpg": {"JPEG"},
    ".jpeg": {"JPEG"},
    ".gif": {"GIF"},
    ".gz": {"GZIP"},
    ".tgz": {"GZIP"},
    ".docm": _ZIP,
    ".xlsm": _ZIP,
    ".pptm": _ZIP,
    ".odt": _ZIP,
    ".ods": _ZIP,
    ".odp": _ZIP,
    ".epub": _ZIP,
    ".doc": {_OLE},
    ".xls": {_OLE},
    ".ppt": {_OLE},
    ".msi": {_OLE},
    ".rar": {"RAR"},
    ".7z": {"7-Zip"},
}


_DOCUMENT_SUFFIXES = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".txt", ".csv", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".html",
}
_RUNNABLE_SUFFIXES = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".lnk", ".msi", ".cpl", ".reg", ".jar",
}
# Caracteres que cambian el orden en que se ve el texto: «factura<U+202E>fdp.exe» se lee «facturaexe.pdf»
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_VBA = "_VBA_PROJECT".encode("utf-16-le")
_MAX_OLE_BYTES = 256 * 1024 * 1024


def deceptive_name(name: str, what: str) -> list[Finding]:
    """Nombres hechos para que un programa parezca un documento."""
    if _BIDI.search(name):
        return [
            Finding(
                severity="high",
                title=f"{what} con el nombre disfrazado: {name}",
                detail="Lleva caracteres invisibles que cambian el orden del texto: la extensión real es otra.",
            )
        ]
    suffixes = [s.strip().lower() for s in PurePosixPath(name).suffixes[-2:]]
    if len(suffixes) == 2 and suffixes[0] in _DOCUMENT_SUFFIXES and suffixes[1] in _RUNNABLE_SUFFIXES:
        return [
            Finding(
                severity="high",
                title=f"{what} con doble extensión: {name}",
                detail="Es un programa que se hace pasar por un documento (Windows oculta la última extensión).",
            )
        ]
    return []


def _has_vba(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return _VBA in f.read(_MAX_OLE_BYTES)
    except OSError:
        return False


def detect_real_type(path: Path) -> str | None:
    try:
        with path.open("rb") as f:
            header = f.read(16)  # read_bytes() cargaba en memoria el fichero entero (una ISO de 4 GB)
    except OSError:
        return None
    for name, magic, offset in _SIGNATURES:
        if header[offset : offset + len(magic)] == magic:
            return name
    return None


class FileIdentityCheck:
    """Compara el tipo real del fichero (firma de bytes) contra lo que su extensión promete; también
    nombres engañosos y macros en documentos de Office antiguos."""

    name = "file_identity"

    def run(self, path: Path) -> list[Finding]:
        findings = deceptive_name(path.name, "Fichero")
        ext = path.suffix.lower()
        expected = _EXPECTED.get(ext)
        real_type = detect_real_type(path)
        if real_type == _OLE and _has_vba(path):
            findings.append(
                Finding(
                    severity="high",
                    title="El documento contiene macros VBA",
                    detail="Se ejecutan al habilitar el contenido -- no habilitarlas sin revisar.",
                )
            )
        if expected is None:
            return findings  # extensión no vigilada

        if real_type is None:
            return findings  # no reconocido -- podría ser texto plano legítimo, no forzar

        if real_type in expected:
            return findings

        return [
            *findings,
            Finding(
                severity="high",
                title=f"Extensión '{ext}' pero el contenido real es {real_type}",
                detail="El fichero no es lo que su extensión afirma -- revisar antes de abrirlo o ejecutarlo.",
            )
        ]
