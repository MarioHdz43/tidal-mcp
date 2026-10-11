"""
Servidor MCP para TIDAL (FastMCP).

Proporciona herramientas de búsqueda de música, gestión de playlists,
consulta de favoritos y metadatos avanzados (incluyendo créditos e ISRC)
utilizando la sesión persistente de TIDAL.
"""

import datetime
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import tidalapi

# Redirigir logs exclusivamente a stderr para no interferir con el protocolo JSON-RPC en stdout
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("tidal_mcp")

# Rutas de configuración y sesión
BASE_DIR = Path(__file__).resolve().parent
SESSION_FILE = BASE_DIR / "tidal_session.json"

# Importación compatible de FastMCP (soporte para mcp 1.x y mcp 2.x)
try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except (ImportError, ModuleNotFoundError):
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        from fastmcp import FastMCP

# Instanciar el servidor FastMCP
mcp = FastMCP("Tidal Assistant")

# Cache global de sesión
_session_instance: Optional[tidalapi.Session] = None
_cached_access_token: Optional[str] = None


def _load_session_data() -> dict:
    """
    Carga los datos de sesión de TIDAL con enfoque híbrido para la nube:
    1. Si existe la variable de entorno TIDAL_SESSION_DATA, la decodifica desde memoria.
    2. Si no existe, recurre al archivo local tidal_session.json como fallback.
    """
    env_session = os.environ.get("TIDAL_SESSION_DATA", "").strip()
    if env_session:
        try:
            logger.info("Cargando sesión de TIDAL desde la variable de entorno TIDAL_SESSION_DATA.")
            return json.loads(env_session)
        except Exception as e:
            logger.error(f"Error al decodificar la variable TIDAL_SESSION_DATA: {e}")
            raise ValueError(f"La variable TIDAL_SESSION_DATA no contiene un JSON válido: {e}")

    if not SESSION_FILE.exists():
        raise FileNotFoundError(
            f"No se encontró sesión de TIDAL. No existe la variable TIDAL_SESSION_DATA "
            f"ni el archivo local {SESSION_FILE}. Por favor, autentica tu cuenta primero con 'python auth.py'."
        )

    with open(SESSION_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_session_file(session_data: dict) -> None:
    """Guarda de forma persistente los tokens actualizados en disco si el archivo es accesible."""
    try:
        with open(SESSION_FILE, "w", encoding="utf-8") as f:
            json.dump(session_data, f, indent=4, ensure_ascii=False)
        logger.info("Archivo tidal_session.json actualizado correctamente en disco.")
    except Exception as e:
        # En contenedores sin volumen persistente solo se emite una advertencia
        logger.warning(f"No se pudo escribir actualización de sesión en disco (esperado en contenedor efímero): {e}")


def _sync_session_tokens(session: tidalapi.Session, current_data: Optional[dict] = None) -> None:
    """Sincroniza los tokens en disco si el access_token fue refrescado en memoria."""
    global _cached_access_token
    if session.access_token and session.access_token != _cached_access_token:
        logger.info("Detectado nuevo access_token tras refresco de sesión.")
        data = current_data or _load_session_data()
        data["access_token"] = session.access_token
        data["token_type"] = getattr(session, "token_type", data.get("token_type", "Bearer"))
        data["session_id"] = getattr(session, "session_id", data.get("session_id"))
        if getattr(session, "expiry_time", None):
            data["expiry_time"] = session.expiry_time.isoformat()
        if getattr(session, "refresh_token", None):
            data["refresh_token"] = session.refresh_token
        _save_session_file(data)
        _cached_access_token = session.access_token


def get_tidal_session() -> tidalapi.Session:
    """
    Obtiene una sesión autenticada y activa de TIDAL.
    Maneja la carga del archivo o variable de entorno, validación y refresco automático de tokens.
    """
    global _session_instance, _cached_access_token

    # Si ya existe una sesión en memoria y sigue siendo válida
    if _session_instance is not None:
        try:
            if _session_instance.check_login():
                _sync_session_tokens(_session_instance)
                return _session_instance
        except Exception as e:
            logger.warning(f"Comprobación de sesión en memoria falló: {e}. Reintentando carga...")

    data = _load_session_data()
    required = ["token_type", "access_token"]
    missing = [k for k in required if not data.get(k)]
    if missing:
        raise ValueError(f"El archivo de sesión no contiene las claves requeridas: {missing}")

    session = tidalapi.Session()
    expiry_dt = None
    if data.get("expiry_time"):
        try:
            expiry_dt = datetime.datetime.fromisoformat(data["expiry_time"])
        except Exception:
            pass

    refresh_token = data.get("refresh_token")
    is_pkce = data.get("is_pkce", False)

    # Cargar sesión inicial
    session.load_oauth_session(
        token_type=data["token_type"],
        access_token=data["access_token"],
        refresh_token=refresh_token,
        expiry_time=expiry_dt,
        is_pkce=is_pkce,
    )

    # Verificar si el token expiró o la sesión no pasa el check_login
    is_valid = False
    try:
        is_valid = session.check_login()
    except Exception:
        is_valid = False

    if not is_valid and refresh_token:
        logger.info("El token de acceso expiró o no es válido. Refrescando token con TIDAL...")
        try:
            refreshed = session.token_refresh(refresh_token)
            if refreshed and session.check_login():
                _sync_session_tokens(session, data)
                logger.info("Token de sesión refrescado con éxito.")
            else:
                logger.error("No se pudo refrescar el token de sesión.")
        except Exception as err:
            logger.error(f"Error al ejecutar token_refresh: {err}")
            raise RuntimeError(
                f"La sesión de TIDAL ha expirado y no pudo ser refrescada ({err}). "
                "Por favor, ejecuta 'python auth.py --force' para volver a iniciar sesión."
            )

    _session_instance = session
    _cached_access_token = session.access_token
    return session


def _extract_track_formats(track: tidalapi.media.Track) -> List[str]:
    """Determina los formatos de audio disponibles para una canción."""
    formats = []
    tags = getattr(track, "media_metadata_tags", []) or []
    audio_modes = getattr(track, "audio_modes", []) or []

    if getattr(track, "is_hi_res_lossless", False) or "HIRES_LOSSLESS" in tags:
        formats.append("Hi-Res Lossless")
    if getattr(track, "is_lossless", False) or "LOSSLESS" in tags:
        formats.append("FLAC / Lossless")
    if getattr(track, "is_dolby_atmos", False) or "DOLBY_ATMOS" in tags or "DOLBY_ATMOS" in audio_modes:
        formats.append("Dolby Atmos")
    if "MQA" in tags:
        formats.append("MQA")

    if not formats:
        quality = getattr(track, "audio_quality", None)
        formats.append(quality if quality else "STANDARD")

    return list(dict.fromkeys(formats))


# ==============================================================================
# HERRAMIENTAS MCP (@mcp.tool)
# ==============================================================================

@mcp.tool()
def search_tracks(query: str, limit: int = 10) -> List[Dict[str, Any]]:
    """
    Busca canciones en el catálogo de TIDAL.

    Parámetros:
        query: Término de búsqueda (título de canción, artista o palabras clave).
        limit: Cantidad máxima de resultados a retornar (por defecto 10).

    Retorna:
        Lista de diccionarios con:
        - id: Identificador único de la canción.
        - title: Título del tema.
        - artist: Nombre del artista principal.
        - album: Nombre del álbum al que pertenece.
        - duration_seconds: Duración de la pista en segundos.
        - available_formats: Formatos de audio disponibles (Hi-Res, FLAC, Dolby Atmos, etc.).
    """
    session = get_tidal_session()
    search_res = session.search(query, models=[tidalapi.media.Track], limit=limit)
    tracks = search_res.get("tracks", [])

    results = []
    for t in tracks:
        results.append({
            "id": str(t.id),
            "title": t.name or getattr(t, "title", "Sin título"),
            "artist": t.artist.name if getattr(t, "artist", None) else "Artista Desconocido",
            "album": t.album.name if getattr(t, "album", None) else "Álbum Desconocido",
            "duration_seconds": getattr(t, "duration", None),
            "available_formats": _extract_track_formats(t),
        })
    _sync_session_tokens(session)
    return results


@mcp.tool()
def search_albums(query: str, limit: int = 5) -> List[Dict[str, Any]]:
    """
    Busca álbumes en el catálogo de TIDAL.

    Parámetros:
        query: Término de búsqueda (nombre del álbum o artista).
        limit: Cantidad máxima de resultados a retornar (por defecto 5).

    Retorna:
        Lista de diccionarios con:
        - id: Identificador único del álbum.
        - title: Nombre del álbum.
        - artist: Nombre del artista.
        - year: Año de lanzamiento.
        - number_of_tracks: Cantidad de pistas incluidas (si está disponible).
    """
    session = get_tidal_session()
    search_res = session.search(query, models=[tidalapi.album.Album], limit=limit)
    albums = search_res.get("albums", [])

    results = []
    for alb in albums:
        results.append({
            "id": str(alb.id),
            "title": alb.name or "Sin título",
            "artist": alb.artist.name if getattr(alb, "artist", None) else "Artista Desconocido",
            "year": getattr(alb, "year", None),
            "number_of_tracks": getattr(alb, "num_tracks", None),
        })
    _sync_session_tokens(session)
    return results


@mcp.tool()
def get_my_playlists() -> List[Dict[str, Any]]:
    """
    Lista las playlists del usuario autenticado en TIDAL (tanto las creadas como las guardadas en favoritos).

    Retorna:
        Lista de diccionarios con:
        - id: Identificador único de la playlist.
        - title: Nombre de la playlist.
        - number_of_tracks: Número de canciones en la playlist.
        - type: Tipo ('created' para creadas por el usuario o 'favorite' para guardadas).
    """
    session = get_tidal_session()
    seen_ids = set()
    playlists = []

    # 1. Playlists creadas por el usuario
    try:
        user_playlists = session.user.playlists()
        for p in user_playlists:
            pid = str(p.id)
            if pid not in seen_ids:
                seen_ids.add(pid)
                playlists.append({
                    "id": pid,
                    "title": getattr(p, "name", "Sin título"),
                    "number_of_tracks": getattr(p, "num_tracks", 0),
                    "type": "created",
                })
    except Exception as e:
        logger.warning(f"Error al obtener playlists creadas: {e}")

    # 2. Playlists marcadas como favoritas
    try:
        fav_playlists = session.user.favorites.playlists()
        for p in fav_playlists:
            pid = str(p.id)
            if pid not in seen_ids:
                seen_ids.add(pid)
                playlists.append({
                    "id": pid,
                    "title": getattr(p, "name", "Sin título"),
                    "number_of_tracks": getattr(p, "num_tracks", 0),
                    "type": "favorite",
                })
    except Exception as e:
        logger.warning(f"Error al obtener playlists favoritas: {e}")

    _sync_session_tokens(session)
    return playlists


@mcp.tool()
def create_playlist(name: str, description: str = "") -> Dict[str, Any]:
    """
    Crea una nueva playlist en la cuenta de TIDAL del usuario.

    Parámetros:
        name: Nombre o título de la nueva playlist.
        description: Descripción opcional para la playlist.

    Retorna:
        Diccionario con confirmación del estado, ID de la playlist creada y mensaje descriptivo.
    """
    session = get_tidal_session()
    new_pl = session.user.create_playlist(title=name, description=description)
    _sync_session_tokens(session)
    return {
        "status": "success",
        "playlist_id": str(new_pl.id),
        "title": str(new_pl.name),
        "description": description,
        "message": f"Playlist '{name}' creada exitosamente en TIDAL.",
    }


@mcp.tool()
def add_tracks_to_playlist(playlist_id: str, track_ids: List[str]) -> Dict[str, Any]:
    """
    Agrega una lista de IDs de canciones a una playlist existente del usuario.

    Parámetros:
        playlist_id: ID de la playlist destino.
        track_ids: Lista de identificadores de canciones (ej: ["1550546", "121069660"]).

    Retorna:
        Diccionario con el resultado de la operación, cantidad de temas agregados y estado.
    """
    session = get_tidal_session()
    cleaned_ids = [str(tid).strip() for tid in track_ids if str(tid).strip()]
    if not cleaned_ids:
        return {
            "status": "error",
            "message": "La lista de 'track_ids' está vacía o no contiene IDs válidos.",
        }

    target_playlist = session.playlist(playlist_id)
    added = target_playlist.add(cleaned_ids)
    _sync_session_tokens(session)

    added_count = len(added) if added else len(cleaned_ids)
    playlist_name = getattr(target_playlist, "name", playlist_id)

    return {
        "status": "success",
        "playlist_id": str(playlist_id),
        "playlist_name": str(playlist_name),
        "added_count": added_count,
        "added_tracks": added or cleaned_ids,
        "message": f"Se agregaron {added_count} canciones a la playlist '{playlist_name}'.",
    }


@mcp.tool()
def get_track_details(track_id: str) -> Dict[str, Any]:
    """
    Obtiene metadatos profundos de una pista en TIDAL, incluyendo créditos completos
    (productores, ingenieros de mezcla/masterización, compositores), calidad máxima e ISRC.

    Parámetros:
        track_id: ID de la canción en TIDAL.

    Retorna:
        Diccionario detallado con:
        - id: Identificador de la pista.
        - title: Título del tema.
        - artist: Artista principal.
        - album: Nombre del álbum.
        - isrc: Código internacional estándar de grabación (ISRC).
        - max_quality: Máxima fidelidad de audio disponible (Hi-Res Lossless, FLAC, etc.).
        - audio_modes: Modos de audio (STEREO, DOLBY_ATMOS).
        - available_formats: Formatos de audio disponibles.
        - duration_seconds: Duración en segundos.
        - producers: Lista de productores.
        - engineers: Lista de ingenieros (mezcla, masterización, sonido).
        - writers_and_composers: Lista de compositores y letristas.
        - all_credits: Lista completa y categorizada de todos los créditos registrados.
    """
    session = get_tidal_session()
    track = session.track(track_id)

    # Consultar créditos detallados
    credits_endpoint = f"tracks/{track_id}/credits"
    credits_data = []
    try:
        credits_resp = session.request.request("GET", credits_endpoint)
        if credits_resp.ok:
            credits_data = credits_resp.json()
    except Exception as e:
        logger.warning(f"No fue posible consultar créditos para track {track_id}: {e}")

    producers = []
    engineers = []
    writers = []
    all_credits = []

    for item in credits_data:
        role = item.get("type", "Colaborador")
        contributors = [c.get("name") for c in item.get("contributors", []) if c.get("name")]
        all_credits.append({
            "role": role,
            "contributors": contributors,
        })
        role_lower = role.lower()
        if "producer" in role_lower:
            producers.extend(contributors)
        elif any(k in role_lower for k in ["engineer", "mastering", "mix", "sound", "recording"]):
            engineers.extend(contributors)
        elif any(k in role_lower for k in ["writer", "composer", "lyricist", "author"]):
            writers.extend(contributors)

    # Determinar calidad máxima
    if getattr(track, "is_hi_res_lossless", False):
        max_quality = "Hi-Res Lossless (hasta 24-bit/192kHz)"
    elif getattr(track, "is_lossless", False):
        max_quality = "FLAC / Lossless (16-bit/44.1kHz)"
    elif getattr(track, "is_dolby_atmos", False):
        max_quality = "Dolby Atmos Spatial Audio"
    else:
        max_quality = getattr(track, "audio_quality", "STANDARD")

    result = {
        "id": str(track.id),
        "title": track.name or getattr(track, "title", "Sin título"),
        "artist": track.artist.name if getattr(track, "artist", None) else "Artista Desconocido",
        "album": track.album.name if getattr(track, "album", None) else "Álbum Desconocido",
        "isrc": getattr(track, "isrc", None),
        "max_quality": max_quality,
        "audio_modes": getattr(track, "audio_modes", []),
        "available_formats": _extract_track_formats(track),
        "duration_seconds": getattr(track, "duration", None),
        "producers": list(dict.fromkeys(producers)),
        "engineers": list(dict.fromkeys(engineers)),
        "writers_and_composers": list(dict.fromkeys(writers)),
        "all_credits": all_credits,
    }
    _sync_session_tokens(session)
    return result


@mcp.tool()
def get_my_favorite_tracks(limit: int = 20) -> List[Dict[str, Any]]:
    """
    Lista las canciones favoritas más recientes guardadas en la cuenta del usuario en TIDAL.

    Parámetros:
        limit: Cantidad máxima de pistas a devolver (por defecto 20).

    Retorna:
        Lista de canciones favoritas con ID, título, artista, álbum, duración y formatos disponibles.
    """
    session = get_tidal_session()
    fav_tracks = session.user.favorites.tracks(limit=limit)

    results = []
    for t in fav_tracks:
        results.append({
            "id": str(t.id),
            "title": t.name or getattr(t, "title", "Sin título"),
            "artist": t.artist.name if getattr(t, "artist", None) else "Artista Desconocido",
            "album": t.album.name if getattr(t, "album", None) else "Álbum Desconocido",
            "duration_seconds": getattr(t, "duration", None),
            "available_formats": _extract_track_formats(t),
        })
    _sync_session_tokens(session)
    return results


# ==============================================================================
# TRANSPORTE STREAMABLE-HTTP Y SSE (APLICACIÓN WEB ASGI)
# ==============================================================================

import os
from typing import Any
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.types import Receive, Scope, Send
from mcp.server.transport_security import TransportSecuritySettings


class RequestLoggingAndCorsMiddleware:
    """
    Middleware ASGI que:
    1. Registra en consola cada petición HTTP entrante y su respuesta en tiempo real.
    2. Responde inmediatamente a preflights OPTIONS con status 200 y cabeceras CORS permisivas.
    3. Asegura que las cabeceras CORS estén presentes en todas las respuestas para Gemini Spark.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        query = scope.get("query_string", b"").decode("latin1")
        full_path = f"{path}?{query}" if query else path

        headers = dict(scope.get("headers", []))
        host = headers.get(b"host", b"").decode("latin1")
        proto = headers.get(b"x-forwarded-proto", b"https").decode("latin1")
        origin = headers.get(b"origin", b"").decode("latin1")
        accept = headers.get(b"accept", b"").decode("latin1")
        content_type = headers.get(b"content-type", b"").decode("latin1")
        user_agent = headers.get(b"user-agent", b"").decode("latin1")

        print(f"\n[HTTP IN] {method} {full_path}")
        print(f"  Host:         {host or 'N/A'}")
        if proto:
            print(f"  Proto:        {proto}")
        if origin:
            print(f"  Origin:       {origin}")
        if content_type:
            print(f"  Content-Type: {content_type}")
        if accept:
            print(f"  Accept:       {accept}")
        if user_agent:
            print(f"  User-Agent:   {user_agent}")
        sys.stdout.flush()

        # Interceptar preflight OPTIONS inmediatamente con cabeceras CORS abiertas
        if method == "OPTIONS":
            cors_headers = [
                (b"access-control-allow-origin", b"*"),
                (b"access-control-allow-methods", b"GET, POST, OPTIONS, HEAD, PUT, DELETE"),
                (b"access-control-allow-headers", b"*"),
                (b"access-control-expose-headers", b"*"),
                (b"access-control-max-age", b"86400"),
                (b"content-length", b"0"),
            ]
            print(f"[HTTP OUT] OPTIONS {path} -> Status 200 (Preflight CORS OK)")
            sys.stdout.flush()
            await send({"type": "http.response.start", "status": 200, "headers": cors_headers})
            await send({"type": "http.response.body", "body": b""})
            return

        # Para GET /mcp que no sea streaming SSE (sondas de validación de Google Spark)
        if method == "GET" and path in ("/mcp", "/mcp/"):
            if "text/event-stream" not in accept:
                resp = JSONResponse({
                    "name": "Tidal Assistant",
                    "protocol": "mcp",
                    "version": "1.0",
                    "transport": "streamable-http",
                    "status": "ready",
                    "message": "Servidor MCP de TIDAL activo con transporte StreamableHTTP.",
                }, headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS, HEAD",
                    "Access-Control-Allow-Headers": "*",
                })
                print(f"[HTTP OUT] GET {path} -> Status 200 (Sonda StreamableHTTP OK)")
                sys.stdout.flush()
                await resp(scope, receive, send)
                return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status = message.get("status", 200)
                # Inyectar cabecera CORS en la respuesta si no está presente
                msg_headers = list(message.get("headers", []))
                has_cors = any(h[0].lower() == b"access-control-allow-origin" for h in msg_headers)
                if not has_cors:
                    msg_headers.append((b"access-control-allow-origin", b"*"))
                    msg_headers.append((b"access-control-allow-methods", b"GET, POST, OPTIONS, HEAD, PUT, DELETE"))
                    msg_headers.append((b"access-control-allow-headers", b"*"))
                    message["headers"] = msg_headers
                print(f"[HTTP OUT] {method} {path} -> Status {status}")
                sys.stdout.flush()
            await send(message)

        await self.app(scope, receive, send_wrapper)


def create_app(public_url: str = "") -> Starlette:
    """
    Crea la aplicación web ASGI para el servidor MCP con:
    - Transporte nativo StreamableHTTP en /mcp (compatible con JSON-RPC initialize POST y GET)
    - Respuestas inmediatas a sondas GET en / y /mcp sin dar 400 ni 404
    - Soporte CORS completo para Google Spark
    """
    if public_url:
        os.environ["PUBLIC_URL"] = public_url

    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
        allowed_hosts=["*"],
        allowed_origins=["*"],
    )

    # 1. Instanciar la app oficial de StreamableHTTP de MCPServer
    streamable_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=security,
        host="0.0.0.0",
    )

    # 2. Rutas adicionales para la raíz y compatibilidad
    async def root_probe(request):
        pub = os.environ.get("PUBLIC_URL", str(request.base_url).rstrip("/"))
        return JSONResponse({
            "name": "Tidal Assistant",
            "protocol": "mcp",
            "version": "1.0",
            "transport": "streamable-http",
            "status": "ready",
            "endpoint": f"{pub}/mcp",
            "message": "Servidor MCP de TIDAL activo y listo para conexiones de Gemini Spark.",
        }, headers={"Access-Control-Allow-Origin": "*"})

    routes = [
        Route("/", endpoint=root_probe, methods=["GET", "HEAD"]),
        # Montar la aplicación StreamableHTTP directamente
        Mount("", app=streamable_app),
    ]

    # Usar el lifespan del session_manager de StreamableHTTP
    app = Starlette(
        debug=False,
        routes=routes,
        lifespan=streamable_app.router.lifespan_context,
    )

    # Middleware ASGI de registro y cabeceras CORS
    app.add_middleware(RequestLoggingAndCorsMiddleware)

    # Middleware CORS de Starlette
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["*"],
    )

    return app


def run_server(host: str = "0.0.0.0", port: Optional[int] = None, public_url: str = ""):
    """Ejecuta el servidor web MCP en el host y puerto indicados (o variable de entorno PORT)."""
    import uvicorn
    effective_port = port if port is not None else int(os.environ.get("PORT", "8000"))
    app = create_app(public_url=public_url)
    logger.info(f"Servidor MCP StreamableHTTP activo en http://{host}:{effective_port}/mcp")
    uvicorn.run(app, host=host, port=effective_port, log_level="warning")


# ==============================================================================
# PUNTO DE ENTRADA
# ==============================================================================

if __name__ == "__main__":
    import argparse
    default_port = int(os.environ.get("PORT", "8000"))
    parser = argparse.ArgumentParser(description="TIDAL MCP Server")
    parser.add_argument("--transport", default="streamable-http", choices=["streamable-http", "stdio"], help="Modo de transporte")
    parser.add_argument("--host", default="0.0.0.0", help="Host a escuchar (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=default_port, help=f"Puerto a escuchar (default: {default_port} desde variable PORT)")
    parser.add_argument("--public-url", default="", help="URL pública HTTPS asignada por el túnel o nube")
    args = parser.parse_args()

    if args.transport == "stdio":
        logger.info("Iniciando servidor MCP de TIDAL a través de transporte stdio...")
        mcp.run(transport="stdio")
    else:
        logger.info(f"Iniciando servidor MCP de TIDAL en {args.host}:{args.port}/mcp...")
        run_server(host=args.host, port=args.port, public_url=args.public_url)
