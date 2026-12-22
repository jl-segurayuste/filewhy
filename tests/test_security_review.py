import os
import zipfile

from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, NumberObject, TextStringObject

from filewhy.cli import main
from filewhy.runner import analyze_file


def titles(path):
    return " | ".join(f.title for f in analyze_file(path).findings)


def test_nombre_que_borra_lineas_de_la_terminal(tmp_path, capsys):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("\x1b[2K\x1b[1Ax.exe", "x")
    main(["scan", str(tmp_path)])
    assert "\x1b" not in capsys.readouterr().out


def test_doble_extension_y_nombre_disfrazado(tmp_path):
    for name in ("factura.pdf.exe", "foto.jpg .scr", "factura\u202efdp.exe"):
        p = tmp_path / name
        p.write_bytes(b"MZ")
        assert "doble extensión" in titles(p) or "disfrazado" in titles(p), name
    for name in ("informe.v2.pdf", "datos.tar.gz", "app.min.js", "a.exe"):
        p = tmp_path / name
        p.write_bytes(b"x")
        assert titles(p) == "", name
    with zipfile.ZipFile(tmp_path / "b.zip", "w") as z:
        z.writestr("dir/factura.pdf.exe", "x")
    assert "Miembro con doble extensión" in titles(tmp_path / "b.zip")


def test_macros_en_office_antiguo(tmp_path):
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600
    (tmp_path / "a.doc").write_bytes(ole + "_VBA_PROJECT".encode("utf-16-le"))
    (tmp_path / "b.doc").write_bytes(ole)
    assert "macros" in titles(tmp_path / "a.doc")
    assert titles(tmp_path / "b.doc") == ""


def test_zip_con_el_indice_roto_no_sale_limpio(tmp_path, monkeypatch):
    p = tmp_path / "a.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("virus.exe", "x")
    p.write_bytes(p.read_bytes().replace(b"PK\x01\x02", b"PK\x01\x09"))
    assert "dañado" in titles(p)
    monkeypatch.setattr(zipfile, "is_zipfile", lambda _p: False)  # como en Python 3.14
    assert "dañado" in titles(p)


def test_pdf_con_una_pagina_rota_se_revisa_en_bytes(tmp_path):
    w = PdfWriter()
    page = w.add_blank_page(10, 10)
    page[NameObject("/Annots")] = NumberObject(5)  # no es una lista
    w._root_object[NameObject("/X")] = DictionaryObject(
        {NameObject("/S"): NameObject("/JavaScript"), NameObject("/JS"): TextStringObject("app.alert(1)")})
    w.write(tmp_path / "a.pdf")
    assert "JavaScript" in titles(tmp_path / "a.pdf")


def test_tuberia(tmp_path):
    os.mkfifo(tmp_path / "t")
    assert main(["scan", str(tmp_path / "t")]) == 2
