"""
Lanzador de TIDAL MCP Server con transporte StreamableHTTP para Gemini Spark.

Inicia un túnel HTTPS transparente a APIs (usando pinggy o ngrok) que no bloquea
con captchas ni desafíos de bot, y expone el endpoint nativo StreamableHTTP en /mcp.
"""

import argparse
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

# Asegurar salida sin búfer y utf-8 para terminales Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")

BASE_DIR = Path(__file__).resolve().parent


def is_port_open(host: str, port: int) -> bool:
    """Comprueba si el puerto local ya está respondiendo a conexiones."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def run_mcp_server(host: str = "0.0.0.0", port: int = 8000, public_url: str = ""):
    """Ejecuta el servidor web MCP StreamableHTTP en un hilo dedicado."""
    import uvicorn
    import server

    app = server.create_app(public_url=public_url)
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="warning",  # El middleware RequestLoggingAndCorsMiddleware registra el tráfico
    )
    uv_server = uvicorn.Server(config)
    uv_server.run()


def start_pinggy_tunnel(port: int = 8000) -> tuple[Any, str]:
    """Inicia un túnel HTTP transparente usando la biblioteca nativa de Pinggy."""
    import pinggy

    print("[*] Conectando túnel público transparente con Pinggy (sin desafíos anti-bot)...")
    tunnel = pinggy.start_tunnel(forwardto=port)
    
    # Esperar hasta que se asigne la URL pública
    url = None
    start = time.time()
    while time.time() - start < 15:
        if tunnel.urls:
            # Preferir URL https
            for u in tunnel.urls:
                if u.startswith("https://"):
                    url = u
                    break
            if not url and tunnel.urls:
                url = tunnel.urls[0]
            if url:
                break
        time.sleep(0.2)

    if not url:
        tunnel.stop()
        raise RuntimeError("No fue posible obtener las URLs públicas de Pinggy.")

    return tunnel, url


def start_ngrok_tunnel(port: int = 8000) -> tuple[Any, str]:
    """Inicia un túnel usando pyngrok hacia el puerto local."""
    from pyngrok import ngrok
    print("[*] Conectando túnel con ngrok...")
    tunnel = ngrok.connect(port, "http")
    url = tunnel.public_url
    if url.startswith("http://"):
        url = url.replace("http://", "https://", 1)
    return tunnel, url


def main():
    parser = argparse.ArgumentParser(description="Lanzador de TIDAL MCP StreamableHTTP para Gemini Spark")
    parser.add_argument("--port", type=int, default=8000, help="Puerto local para el servidor (default: 8000)")
    parser.add_argument("--tunnel", choices=["pinggy", "ngrok"], default="pinggy", help="Proveedor de túnel (default: pinggy)")
    args = parser.parse_args()

    port = args.port

    print("=" * 72)
    print("      INICIANDO SERVIDOR MCP DE TIDAL (STREAMABLE-HTTP)")
    print("                 OPTIMIZADO PARA GEMINI SPARK")
    print("=" * 72)

    # 1. Comprobar sesión de TIDAL
    print("[*] Validando sesión activa de TIDAL...")
    try:
        import server
        session = server.get_tidal_session()
        user_name = getattr(session.user, "email", None) or getattr(session.user, "first_name", "Usuario TIDAL")
        print(f" [✓] Sesión conectada: {user_name} (ID: {getattr(session.user, 'id', 'N/A')})")
    except Exception as e:
        print(f"[!] Error al verificar la sesión de TIDAL: {e}")
        print("    Ejecuta 'python auth.py' primero si requieres renovar la sesión.")
        sys.exit(1)

    # 2. Iniciar el túnel público transparente
    tunnel_obj = None
    tunnel_url = None

    if args.tunnel == "ngrok" or os.environ.get("NGROK_AUTHTOKEN"):
        try:
            tunnel_obj, tunnel_url = start_ngrok_tunnel(port)
        except Exception as e:
            print(f"[!] ngrok falló ({e}). Usando Pinggy como alternativa transparente...")
            tunnel_obj, tunnel_url = start_pinggy_tunnel(port)
    else:
        try:
            tunnel_obj, tunnel_url = start_pinggy_tunnel(port)
        except Exception as e:
            print(f"[!] Error con Pinggy ({e}).")
            sys.exit(1)

    os.environ["PUBLIC_URL"] = tunnel_url
    print(f" [✓] Túnel HTTPS transparente activo: {tunnel_url}")

    # 3. Iniciar el servidor MCP StreamableHTTP en segundo plano
    print(f"[*] Levantando servidor FastMCP StreamableHTTP en 0.0.0.0:{port}...")
    server_thread = threading.Thread(
        target=run_mcp_server,
        kwargs={"host": "0.0.0.0", "port": port, "public_url": tunnel_url},
        daemon=True,
    )
    server_thread.start()

    retries = 30
    while retries > 0 and not is_port_open("127.0.0.1", port):
        time.sleep(0.2)
        retries -= 1

    if retries == 0:
        print(f"[!] Error: El servidor MCP no pudo iniciar en el puerto {port}.")
        if tunnel_obj and hasattr(tunnel_obj, "stop"):
            tunnel_obj.stop()
        sys.exit(1)

    print(f" [✓] Servidor web MCP escuchando localmente en puerto {port}")

    mcp_endpoint = f"{tunnel_url.rstrip('/')}/mcp"

    print("\n" + "=" * 72)
    print(" 🎉 SERVIDOR MCP STREAMABLE-HTTP EXPUESTO EXITOSAMENTE")
    print("=" * 72)
    print("\n Ingresa exactamente la siguiente URL en Gemini Spark:")
    print(f"\n 👉 URL MCP:  {mcp_endpoint}\n")
    print(" Características activas:")
    print("  • Transporte: StreamableHTTP nativo (soporte JSON-RPC initialize POST y GET)")
    print("  • Túnel: Transparente (sin Cloudflare Managed Challenge ni captchas)")
    print("  • CORS: Access-Control-Allow-Origin: * en todas las respuestas")
    print("  • Registro de peticiones en tiempo real activado abajo")
    print("\n Esperando peticiones de Gemini Spark...")
    print("=" * 72 + "\n")
    sys.stdout.flush()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Cerrando túnel y apagando servidor...")
        if tunnel_obj and hasattr(tunnel_obj, "stop"):
            tunnel_obj.stop()
        print("[✓] Servidor detenido.")


if __name__ == "__main__":
    main()
