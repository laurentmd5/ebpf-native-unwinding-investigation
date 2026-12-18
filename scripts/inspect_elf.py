#!/usr/bin/env python3
"""
Inspection ELF64 en Python pur (sans `readelf` / `binutils`).

Diagnostique de manière préliminaire les sections pertinentes pour l'unwinding
et la symbolication des bibliothèques natives (ONNX Runtime, CPython) :
  - .eh_frame           (tables d'unwinding sans frame pointers)
  - .symtab / .dynsym   (tables de symboles locaux / dynamiques)
  - .debug_info         (symboles DWARF)
  - .note.gnu.build-id  (identifiant binaire pour symbolication distante)

NOTE MÉTHODOLOGIQUE :
La présence ou l'absence de ces sections est un indice préliminaire uniquement.
Seule l'inspection des profils réellement exportés par le profiler permet de
conclure sur la résolution effective des frames Python et C++.
"""

from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

TARGET_SECTIONS = {
    ".eh_frame",
    ".eh_frame_hdr",
    ".symtab",
    ".dynsym",
    ".debug_info",
    ".debug_line",
    ".note.gnu.build-id",
}


def parse_gnu_build_id(note_bytes: bytes) -> str | None:
    """Extrait le Build ID hexadécimal d'une section .note.gnu.build-id."""
    offset = 0
    while offset + 12 <= len(note_bytes):
        namesz, descsz, ntype = struct.unpack_from("<III", note_bytes, offset)
        offset += 12
        name = note_bytes[offset : offset + namesz].rstrip(b"\x00")
        offset += (namesz + 3) & ~3
        desc = note_bytes[offset : offset + descsz]
        offset += (descsz + 3) & ~3
        if name == b"GNU" and ntype == 3:  # NT_GNU_BUILD_ID = 3
            return desc.hex()
    return None


def inspect_elf64(path: Path) -> dict:
    info: dict = {
        "path": str(path),
        "size_mb": round(path.stat().st_size / (1024 * 1024), 2),
        "is_elf64": False,
        "sections": {},
        "build_id": None,
        "stripped_symtab": None,
    }
    with path.open("rb") as f:
        header = f.read(64)
        if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2:
            return info

        info["is_elf64"] = True
        endian = "<" if header[5] == 1 else ">"
        e_shoff = struct.unpack_from(f"{endian}Q", header, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", header, 58)

        if e_shoff == 0 or e_shnum == 0:
            return info

        # Lecture de la table des en-têtes de sections
        f.seek(e_shoff)
        sh_table = f.read(e_shentsize * e_shnum)
        sections_raw = []
        for i in range(e_shnum):
            base = i * e_shentsize
            sh_name, sh_type, _flags, _addr, sh_offset, sh_size = struct.unpack_from(
                f"{endian}IIQQQQ", sh_table, base
            )
            sections_raw.append((sh_name, sh_type, sh_offset, sh_size))

        # Table des noms de sections (.shstrtab)
        _, _, str_off, str_size = sections_raw[e_shstrndx]
        f.seek(str_off)
        shstrtab = f.read(str_size)

        found_sections: dict[str, dict] = {}
        for sh_name, _sh_type, sh_offset, sh_size in sections_raw:
            end = shstrtab.find(b"\x00", sh_name)
            name = shstrtab[sh_name:end].decode("utf-8", errors="replace")
            if name in TARGET_SECTIONS:
                found_sections[name] = {"size_bytes": sh_size}
                if name == ".note.gnu.build-id" and sh_size <= 4096:
                    f.seek(sh_offset)
                    info["build_id"] = parse_gnu_build_id(f.read(sh_size))

        info["sections"] = found_sections
        info["stripped_symtab"] = ".symtab" not in found_sections
    return info


def discover_default_binaries() -> list[Path]:
    candidates: list[Path] = []
    # Python executable
    candidates.append(Path(sys.executable).resolve())
    # ONNX Runtime .so files if installed in the current Python env
    try:
        import onnxruntime  # type: ignore

        ort_dir = Path(onnxruntime.__file__).resolve().parent
        for so in sorted(ort_dir.rglob("*.so*")):
            if so.is_file() and not so.is_symlink() and "onnxruntime" in so.name:
                candidates.append(so)
    except Exception:
        pass
    return candidates


def main() -> int:
    paths = [Path(p) for p in sys.argv[1:]] if len(sys.argv) > 1 else discover_default_binaries()
    results = []
    for p in paths:
        if p.exists() and p.is_file():
            results.append(inspect_elf64(p))
        else:
            results.append({"path": str(p), "error": "file not found"})

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
