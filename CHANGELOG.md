# Cambios

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versiones según
[SemVer](https://semver.org/lang/es/). Cada versión publicada tiene su etiqueta `vX.Y.Z` y su
release en GitHub; desde la 0.2.6, también su paquete en PyPI. Las versiones anteriores a la
0.2.4 no tienen etiqueta: se publicaron solo en la rama principal.

## [Sin publicar]

### Seguridad
- Los nombres y textos de ficheros ajenos se escapan al mostrarlos: podían llevar secuencias que
  borran líneas de la terminal y esconder un hallazgo.
- Un ZIP con el índice roto y un PDF sin raíz o con una página rota a propósito salían como limpios.
  El ZIP se avisa y el PDF se revisa a nivel de bytes.

### Añadido
- Macros VBA en documentos de Office antiguos (`.doc`, `.xls`, `.ppt`).
- Nombres engañosos, sueltos o dentro de un ZIP: doble extensión (`factura.pdf.exe`) y caracteres
  invisibles que cambian el orden del texto.

### Corregido
- Una ruta que no es fichero ni carpeta (una tubería) sale con código 2 en vez de «0 hallazgos».

### Interno
- Descripción del paquete en PyPI igual que la del repositorio (más clara, sin «--»).
- CI: comprobación de tipos con mypy y cobertura mínima en todos los jobs de tests.

## [0.2.6] — 2026-12-02

### Añadido
- Publicado en PyPI: `pipx install filewhy` o `pip install filewhy`.
- Política de seguridad (`SECURITY.md`) con aviso privado de vulnerabilidades.

### Interno
- Licencia declarada en formato SPDX y CI con Python 3.15.
- El CI mide la cobertura de tests (ramas incluidas) y exige un mínimo; permisos mínimos del token.

## [0.2.5] — 2026-11-30

### Añadido
- Opción `--version`.

## [0.2.4] — 2026-11-30

### Corregido
- La revisión por bytes de PDF ya no confunde ficheros que solo mencionan `%PDF-`: exige la
  cabecera a principio de línea y un objeto `N 0 obj`.

## 0.2.3 — 2026-11-04

### Añadido
- Captura de la salida en el README.

### Corregido
- Un PDF malformado se revisa a nivel de bytes en vez de darse por limpio.

## 0.2.2 — 2026-11-04

### Cambiado
- Si un check no se puede ejecutar, la salida es 2 (análisis incompleto) en vez de pasar por verde.

## 0.2.1 — 2026-11-04

### Añadido
- `file_identity`: firmas OLE, RAR y 7z y extensiones de Office/ODF; solo lee la cabecera del
  fichero.

### Cambiado
- Una ruta o un check inexistentes salen con código 2.

## 0.2.0 — 2026-11-04

### Añadido
- `pdf_risk`: `/Launch`, `/JavaScript`, `/SubmitForm` e `/ImportData` en la apertura, en las
  acciones adicionales (`/AA`) del documento, páginas y campos y en los enlaces.
- Los PDF cifrados solo con contraseña de propietario (se abren sin pedir nada) se revisan; antes
  se daban por no inspeccionables.
- Un PDF se reconoce por la firma `%PDF-` aunque no tenga extensión.
- `archive_risk`: enlaces simbólicos, miembros cifrados, macros VBA (`vbaProject.bin`), objetos
  OLE, `.lnk`/`.scr`/`.pif`/`.cpl`/`.msi`/`.com`/`.reg` y scripts `.js`/`.vbs`/`.hta` en la raíz, y
  zip bombs repartidas en varios miembros.

### Corregido
- Zip-slip con separadores `\` (`..\..\evil.exe`) y rutas absolutas con unidad de Windows
  (`C:\...`) no se detectaba.

## 0.1.0 — 2026-07-28

### Añadido
- Primera versión: agrega señales de riesgo de distintos formatos de fichero: identidad real
  frente a extensión (firma de bytes), riesgos estructurales de formatos basados en ZIP
  (zip-slip, miembros ejecutables, posibles zip bombs) y riesgos de PDF (JavaScript embebido,
  apertura automática, ficheros embebidos y cifrado). Nunca ejecuta ni extrae nada.

[Sin publicar]: https://github.com/jl-segurayuste/filewhy/compare/v0.2.6...HEAD
[0.2.6]: https://github.com/jl-segurayuste/filewhy/releases/tag/v0.2.6
[0.2.5]: https://github.com/jl-segurayuste/filewhy/releases/tag/v0.2.5
[0.2.4]: https://github.com/jl-segurayuste/filewhy/releases/tag/v0.2.4
