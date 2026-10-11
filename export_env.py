"""
Script para exportar las credenciales de sesión de TIDAL a formato de variable de entorno.

Lee 'tidal_session.json', lo comprime en una sola línea JSON compacta y lo
muestra listo para configurar en Render, Railway, Fly.io o Docker.
"""

import json
import os
import sys
from pathlib import Path

# Asegurar salida sin búfer y utf-8 para terminales Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")

SESSION_FILE = Path(__file__).resolve().parent / "tidal_session.json"


def export_session():
    if not SESSION_FILE.exists():
        print(f"[!] No se encontró el archivo de sesión: {SESSION_FILE}")
        print("    Ejecuta 'python auth.py' primero para iniciar sesión en TIDAL.")
        sys.exit(1)

    try:
        with open(SESSION_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[!] Error al leer el archivo de sesión: {e}")
        sys.exit(1)

    # Validar claves mínimas
    required = ["token_type", "access_token", "refresh_token"]
    missing = [k for k in required if not data.get(k)]
    if missing:
        print(f"[!] Advertencia: Faltan claves en el archivo de sesión: {missing}")

    # Compactar JSON a una sola línea sin espacios redundantes
    compact_json = json.dumps(data, separators=(",", ":"), ensure_ascii=False)

    print("=" * 75)
    print(" 🔑 VARIABLE DE ENTORNO PARA DESPLIEGUE EN LA NUBE (RENDER / DOCKER)")
    print("=" * 75)
    print("\nEn el panel de Render (Environment Variables):")
    print(" • Key:   TIDAL_SESSION_DATA")
    print(" • Value: (Copia el contenido exacto de abajo)\n")
    print("-" * 75)
    print(f"TIDAL_SESSION_DATA={compact_json}")
    print("-" * 75)
    print("\n[✓] Cadena generada correctamente. Lista para copiar y pegar.")
    print("=" * 75)

    # Opcional: copiar al portapapeles en Windows si está disponible
    try:
        import subprocess
        subprocess.run(["powershell", "-Command", f"Set-Clipboard -Value @'\n{compact_json}\n'@"], check=True)
        print("📋 ¡El valor del JSON fue copiado automáticamente a tu portapapeles!")
    except Exception:
        pass


if __name__ == "__main__":
    export_session()
