from dataclasses import dataclass
from typing import Tuple, Dict
from Crypto.Cipher import AES, DES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import binascii
import sys

# ---------------------------
# 1) Especificación de algoritmos
# ---------------------------

@dataclass(frozen=True)
class AlgSpec:
    nombre: str
    key_len: int
    iv_len: int
    block_size: int
    module: object  # Referencia al módulo de cifrado de PyCryptodome

ALGORITMOS: Dict[str, AlgSpec] = {
    "DES":     AlgSpec("DES",     8,  8,  8,  DES),
    "3DES":    AlgSpec("3DES",    24, 8,  8,  DES3),   # usamos 24 bytes
    "AES-256": AlgSpec("AES-256", 32, 16, 16, AES),
}

ALIASES = {
    "DES": "DES",
    "3DES": "3DES",
    "TRIPLE DES": "3DES",
    "AES": "AES-256",
    "AES256": "AES-256",
    "AES-256": "AES-256",
}

# ---------------------------
# 2) Utilidades
# ---------------------------

def hexify(b: bytes) -> str:
    return binascii.hexlify(b).decode("ascii")

def normaliza_bytes(etiqueta: str, s: str, n: int) -> bytes:
    """
    Convierte 's' a bytes UTF-8 y ajusta a longitud n.
    Si falta, rellena con aleatorio. Si sobra, trunca.
    Imprime antes y después en hex.
    """
    raw = s.encode("utf-8")
    print(f"\n[{etiqueta}] entrada (str): '{s}'")
    print(f"[{etiqueta}] bytes UTF-8 (hex): {hexify(raw)}")
    print(f"[{etiqueta}] longitud actual: {len(raw)}  | requerida: {n}")

    if len(raw) < n:
        faltan = n - len(raw)
        raw = raw + get_random_bytes(faltan)
        print(f"[{etiqueta}] completado con {faltan} byte(s) aleatorio(s).")
    elif len(raw) > n:
        raw = raw[:n]
        print(f"[{etiqueta}] truncado a {n} byte(s).")
    else:
        print(f"[{etiqueta}] longitud correcta.")

    print(f"[{etiqueta}] usado (hex): {hexify(raw)}")
    return raw

def cifra_cbc(spec: AlgSpec, key: bytes, iv: bytes, pt: bytes) -> bytes:
    cipher = spec.module.new(key, spec.module.MODE_CBC, iv)
    return cipher.encrypt(pad(pt, spec.block_size))

def descifra_cbc(spec: AlgSpec, key: bytes, iv: bytes, ct: bytes) -> Tuple[bool, bytes]:
    d = spec.module.new(key, spec.module.MODE_CBC, iv)
    try:
        pt = unpad(d.decrypt(ct), spec.block_size)
        return True, pt
    except ValueError:
        return False, b""

def elige_algoritmo() -> AlgSpec:
    print("\n=== Algoritmos disponibles ===")
    for idx, k in enumerate(ALGORITMOS.keys(), start=1):
        spec = ALGORITMOS[k]
        print(f"{idx}) {spec.nombre} | key {spec.key_len}B | IV {spec.iv_len}B | bloque {spec.block_size}B")

    while True:
        eleccion = input("Elige por nombre o número: ").strip()
        # número
        if eleccion.isdigit():
            n = int(eleccion)
            if 1 <= n <= len(ALGORITMOS):
                key = list(ALGORITMOS.keys())[n - 1]
                return ALGORITMOS[key]
        # nombre o alias
        alias = ALIASES.get(eleccion.upper())
        if alias and alias in ALGORITMOS:
            return ALGORITMOS[alias]
        print("Entrada no válida. Intenta de nuevo.")

# ---------------------------
# 3) Flujo principal
# ---------------------------

def main() -> None:
    print("=" * 48)
    print(" LAB 4 · Cifrado Simétrico (DES / 3DES / AES-256) ")
    print("=" * 48)

    spec = elige_algoritmo()
    print(f"\nSeleccionado: {spec.nombre}")
    print(f"Requisitos → key: {spec.key_len}B | IV: {spec.iv_len}B | bloque: {spec.block_size}B")

    key_str = input("Ingresa la clave (texto): ")
    iv_str = input("Ingresa el IV (texto): ")
    msg_str = input("Ingresa el texto a cifrar: ")

    key_b = normaliza_bytes("KEY", key_str, spec.key_len)
    iv_b  = normaliza_bytes("IV",  iv_str,  spec.iv_len)
    msg_b = msg_str.encode("utf-8")

    print("\n--- CIFRADO CBC ---")
    print(f"Texto plano (str): '{msg_str}'")
    print(f"Texto plano (hex): {hexify(msg_b)}")
    ct = cifra_cbc(spec, key_b, iv_b, msg_b)
    print(f"Texto cifrado (hex): {hexify(ct)}")

    print("\n--- DESCIFRADO CBC ---")
    ok, rec = descifra_cbc(spec, key_b, iv_b, ct)
    if not ok:
        print("Fallo al quitar padding. Revisa clave/IV o integridad de los datos.")
        sys.exit(1)

    print(f"Texto recuperado (str): '{rec.decode('utf-8')}'")
    print(f"Texto recuperado (hex): {hexify(rec)}")

    if rec == msg_b:
        print("\nEstado: OK. El texto recuperado coincide con el original.")
    else:
        print("\nEstado: ERROR. El texto recuperado no coincide.")

    print("\nFin.")

if __name__ == "__main__":
    main()