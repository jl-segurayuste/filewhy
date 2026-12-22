# filewhy

[![PyPI](https://img.shields.io/pypi/v/filewhy.svg)](https://pypi.org/project/filewhy/)
[![CI](https://github.com/jl-segurayuste/filewhy/actions/workflows/ci.yml/badge.svg)](https://github.com/jl-segurayuste/filewhy/actions/workflows/ci.yml)
[![Python 3.11–3.15](https://img.shields.io/badge/python-3.11%20%E2%80%93%203.15-blue.svg)](https://github.com/jl-segurayuste/filewhy/blob/main/pyproject.toml)
[![Licencia MIT](https://img.shields.io/badge/licencia-MIT-green.svg)](https://github.com/jl-segurayuste/filewhy/blob/main/LICENSE)

`file` con esteroides, pero como agregador: en vez de una herramienta por
formato, un solo informe con las señales de riesgo que de verdad importan —
sin ejecutar ni abrir nada peligroso.

```
$ filewhy scan ./descargas

── descargas/foto_vacaciones.jpg ──────────────────
  [HIGH  ] Extensión '.jpg' pero el contenido real es PE/EXE (Windows)
           El fichero no es lo que su extensión afirma -- revisar antes de abrirlo o ejecutarlo.

── descargas/factura.pdf ───────────────────────────
  [HIGH  ] El PDF contiene JavaScript embebido
           Revisar el JS antes de abrir el PDF en un lector que lo ejecute.

Total: 2 hallazgo(s) en 2 de 15 fichero(s).
```

## Así se ve

![Salida de filewhy sobre un proyecto de ejemplo](https://raw.githubusercontent.com/jl-segurayuste/filewhy/main/docs/img/demo.svg)

<sub>Ejecución real sobre una carpeta de descargas con un ejecutable disfrazado de PDF, un PDF con JavaScript y un ZIP con path traversal (todos los datos son ficticios).</sub>

## Por qué existe

Ya existen buenas herramientas por formato (analizadores de PDF, de APK, de
ZIP...), pero ninguna que las agregue en un único informe de riesgo —
exactamente el mismo hueco que llevó a construir
[checkforge](https://github.com/jl-segurayuste/checkforge) para repos de
código. `filewhy` hace lo mismo para ficheros sueltos: identidad real vs.
extensión, riesgos estructurales de archivos ZIP-based (ZIP/JAR/APK/DOCX/
XLSX), y riesgos de PDF.

## Instalación

Todavía no está en PyPI:

```bash
pipx install filewhy    # recomendado para herramientas de línea de comandos
# o bien
pip install filewhy
```

## Uso

```bash
filewhy scan fichero.pdf
filewhy scan ./carpeta                  # recursivo
filewhy scan ./carpeta --only file_identity
filewhy scan ./carpeta --json
filewhy scan ./carpeta --fail-on high   # código de salida 1 si hay algo "high"
                                        # código 2 si algún check no se pudo ejecutar (análisis incompleto)
filewhy list-checks
```

## Checks incluidos

| Check | Qué detecta |
|---|---|
| `file_identity` | La extensión promete un tipo, pero la firma de bytes real es otra (un `.jpg` que en realidad es un ejecutable, un `.pdf` que es un documento OLE de Office con posibles macros, un RAR o 7-Zip renombrado); nombres engañosos (`factura.pdf.exe`, caracteres invisibles que cambian el orden) y macros VBA en `.doc`/`.xls`/`.ppt` antiguos |
| `archive_risk` | En ZIP/JAR/APK/DOCX/XLSX: path traversal ("zip-slip"), enlaces simbólicos, miembros ejecutables (también `.lnk`, `.scr`… y scripts `.js`/`.vbs`/`.hta` en la raíz), miembros cifrados, macros VBA y objetos OLE en documentos de Office, ratio de compresión sospechoso (posible zip bomb, también repartida en varios miembros) |
| `pdf_risk` | JavaScript embebido, apertura automática (`/OpenAction`), acciones `/JavaScript`, `/Launch`, `/SubmitForm` e `/ImportData` en la apertura, en eventos del documento, de las páginas, de los campos y en los enlaces; ficheros embebidos, enlaces URI, si está cifrado (los que se abren sin contraseña se revisan igual). Reconoce el PDF por su firma aunque no tenga extensión. Si el PDF está malformado (los maliciosos suelen estarlo y los lectores los reparan), lo revisa a nivel de bytes en vez de darlo por limpio |

Ningún check extrae archivos a disco, ejecuta JavaScript, ni abre ficheros
embebidos — solo lee metadatos/estructura (vía `zipfile`/`pypdf`, ambas
bibliotecas maduras que no ejecutan contenido).

## Desarrollo

```bash
pip install -e ".[dev]"
ruff check .
pytest
```
