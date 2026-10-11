"""
Script de autenticación persistente para TIDAL.

Este script inicia sesión mediante el flujo OAuth de TIDAL (device authorization),
muestra la URL y el código en consola, intenta abrir el navegador web automáticamente,
y guarda las credenciales en 'tidal_session.json'.
Posteriormente verifica la sesión cargando el archivo y consultando los datos de usuario en TIDAL.
"""

import argparse
import datetime
import json
import os
import re
import sys
import webbrowser
from pathlib import Path

# Asegurar salida sin búfer y utf-8 para terminales Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")

import tidalapi

# Ruta al archivo local de sesión
SESSION_FILE = Path(__file__).resolve().parent / "tidal_session.json"


def save_session_tokens(session: tidalapi.Session, target_path: Path = SESSION_FILE) -> dict:
    """Extrae los tokens y credenciales de la sesión activa y los persiste en formato JSON."""
    expiry_str = session.expiry_time.isoformat() if getattr(session, "expiry_time", None) else None

    session_data = {
        "session_id": getattr(session, "session_id", None),
        "token_type": getattr(session, "token_type", None),
        "access_token": getattr(session, "access_token", None),
        "refresh_token": getattr(session, "refresh_token", None),
        "expiry_time": expiry_str,
        "is_pkce": getattr(session, "is_pkce", False),
        "user_id": getattr(session.user, "id", None) if getattr(session, "user", None) else None,
        "country_code": getattr(session, "country_code", None),
    }

    target_path.parent.mkdir(parents=True, exist_ok=True)
    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(session_data, f, indent=4, ensure_ascii=False)

    return session_data


def verify_session(session_path: Path = SESSION_FILE) -> bool:
    """
    Verifica que el archivo de sesión exista, sea un JSON válido y que la API de TIDAL
    responda correctamente con la información del usuario autenticado.
    """
    if not session_path.exists():
        print(f"[!] No se encontró el archivo de sesión en: {session_path}")
        return False

    try:
        with open(session_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[!] Error al leer el archivo JSON de sesión: {e}")
        return False

    required_keys = ["session_id", "token_type", "access_token", "refresh_token"]
    missing = [k for k in required_keys if not data.get(k)]
    if missing:
        print(f"[!] El archivo de sesión está incompleto. Faltan claves requeridas: {missing}")
        return False

    session = tidalapi.Session()
    expiry_dt = None
    if data.get("expiry_time"):
        try:
            expiry_dt = datetime.datetime.fromisoformat(data["expiry_time"])
        except Exception:
            pass

    try:
        success = session.load_oauth_session(
            token_type=data["token_type"],
            access_token=data["access_token"],
            refresh_token=data.get("refresh_token"),
            expiry_time=expiry_dt,
            is_pkce=data.get("is_pkce", False),
        )
    except Exception as e:
        print(f"[!] Error al cargar la sesión con load_oauth_session: {e}")
        return False

    if not success or not session.check_login():
        print("[!] La sesión no es válida o ha caducado en los servidores de TIDAL.")
        return False

    # Extraer nombre o datos identificativos del usuario
    username = None
    first_name = None
    last_name = None
    email = None

    if session.user:
        username = getattr(session.user, "username", None)
        first_name = getattr(session.user, "first_name", None)
        last_name = getattr(session.user, "last_name", None)
        email = getattr(session.user, "email", None)

    display_name = username or first_name or email or f"User ID {getattr(session.user, 'id', 'Desconocido')}"

    print("-" * 65)
    print(" [✓] SESIÓN DE TIDAL VERIFICADA EXITOSAMENTE")
    print("-" * 65)
    print(f"  Archivo de sesión:   {session_path}")
    print(f"  Usuario de TIDAL:    {display_name}")
    if first_name or last_name:
        full_name = f"{first_name or ''} {last_name or ''}".strip()
        print(f"  Nombre completo:     {full_name}")
    if email:
        print(f"  Email:               {email}")
    print(f"  ID de Usuario:       {getattr(session.user, 'id', 'N/A')}")
    print(f"  País de la cuenta:   {getattr(session, 'country_code', 'N/A')}")
    print(f"  Session ID:          {session.session_id}")
    print("-" * 65)
    return True


def login_with_oauth(session: tidalapi.Session) -> None:
    """Ejecuta el flujo OAuth mediante login_oauth_simple() y muestra URL y código."""
    def display_auth_prompt(msg: str) -> None:
        url_match = re.search(r"https://(\S+)", msg)
        sec_match = re.search(r"([\d\.]+)\s+seconds", msg)

        url = f"https://{url_match.group(1)}" if url_match else msg
        code = url.rstrip("/").split("/")[-1] if url_match else "N/A"

        expires = "300"
        if sec_match:
            try:
                expires = str(int(float(sec_match.group(1))))
            except Exception:
                expires = sec_match.group(1)

        print("\n" + "=" * 65)
        print("          AUTORIZACIÓN DE DISPOSITIVO TIDAL REQUERIDA")
        print("=" * 65)
        print(" Sigue estos pasos para autorizar la aplicación en TIDAL:")
        print(f"\n  1. Abre el siguiente enlace en tu navegador:")
        print(f"     --> {url}")
        print(f"\n  2. Confirma o ingresa el código:")
        print(f"     --> Código: {code}")
        print(f"\n  (El enlace y el código expirarán en {expires} segundos / ~5 minutos)")
        print("=" * 65)
        print(" Esperando autorización en el navegador...\n")
        sys.stdout.flush()

        try:
            webbrowser.open(url)
        except Exception:
            pass

    print("[*] Iniciando solicitud de inicio de sesión OAuth con TIDAL...")
    sys.stdout.flush()
    try:
        session.login_oauth_simple(fn_print=display_auth_prompt)
    except TimeoutError:
        print("\n[!] El tiempo de autorización expiró (Timeout). Por favor, ejecuta el script nuevamente.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Proceso cancelado por el usuario.")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Autenticación persistente para TIDAL")
    parser.add_argument("--force", action="store_true", help="Forzar nuevo inicio de sesión OAuth")
    parser.add_argument("--verify", action="store_true", help="Solo verificar la sesión existente")
    args = parser.parse_args()

    # Si se pide solo verificar o ya existe sesión válida y no es forzado
    if not args.force and SESSION_FILE.exists():
        print("[*] Verificando sesión existente...")
        if verify_session(SESSION_FILE):
            if args.verify:
                return
            print("\nYa cuentas con una sesión activa. Si requieres reautenticarte ejecuta:")
            print("  python auth.py --force\n")
            return

    # Iniciar sesión OAuth
    session = tidalapi.Session()
    login_with_oauth(session)

    # Guardar tokens en disco
    print("\n[*] Extrayendo y guardando tokens de sesión...")
    save_session_tokens(session, SESSION_FILE)
    print(f"[✓] Credenciales guardadas en: {SESSION_FILE}")

    # Verificar sesión guardada
    print("\n[*] Verificando validez del archivo guardado y conexión...")
    if verify_session(SESSION_FILE):
        print("\n[✓] Autenticación completada y verificada con éxito.")
    else:
        print("\n[!] Hubo un problema al verificar la sesión guardada.")
        sys.exit(1)


if __name__ == "__main__":
    main()
