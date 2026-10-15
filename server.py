"""
Servidor MCP para TIDAL (FastMCP).

Suite completa de herramientas de gestión, exploración y biblioteca musical
para TIDAL utilizando la sesión persistente del usuario y transportes FastMCP.
"""

import argparse
import datetime
import json
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import requests
import tidalapi
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import Receive, Scope, Send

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


# ==============================================================================
# LÓGICA DE AUTENTICACIÓN Y GESTIÓN DE SESIÓN
# ==============================================================================

def _load_session_data() -> dict:
    """
    Carga los datos de sesión de TIDAL con enfoque híbrido para la nube:
    1. Si existe la variable de entorno TIDAL_SESSION_DATA, la decodifica desde memoria RAM.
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


# Alias para compatibilidad de nomenclatura interna
get_session = get_tidal_session


# ==============================================================================
# FUNCIONES AUXILIARES DE FORMATEO Y EXTRACCIÓN
# ==============================================================================

def _extract_audio_quality(track: Any) -> str:
    """Determina la calidad de audio simplificada de una pista."""
    if getattr(track, "is_hi_res_lossless", False):
        return "HI_RES_LOSSLESS"
    if getattr(track, "is_lossless", False):
        return "LOSSLESS"
    if getattr(track, "is_dolby_atmos", False):
        return "DOLBY_ATMOS"
    quality = getattr(track, "audio_quality", None)
    return str(quality) if quality else "STANDARD"


def _extract_track_formats(track: tidalapi.media.Track) -> List[str]:
    """Determina los formatos de audio detallados disponibles para una canción."""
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


def _format_date(val: Any) -> Optional[str]:
    """Formatea fechas o datetimes a cadena ISO de forma segura."""
    if val is None:
        return None
    if hasattr(val, "isoformat"):
        return val.isoformat()
    return str(val)


def _clean_playlist_id(playlist_id: str) -> str:
    """
    Limpia y extrae únicamente el UUID de una playlist si llega como una URL completa de TIDAL
    (ej: https://tidal.com/browse/playlist/UUID o https://tidal.com/playlist/UUID) o con query params.
    """
    if not playlist_id:
        return ""
    val = str(playlist_id).strip()
    match = re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", val)
    if match:
        return match.group(0)
    if "/" in val:
        return val.split("?")[0].rstrip("/").split("/")[-1]
    return val


# ==============================================================================
# HERRAMIENTAS MCP: [BÚSQUEDA Y METADATOS]
# ==============================================================================

@mcp.tool()
def search_tracks(query: str, limit: int = 10) -> Dict[str, Any]:
    """
    Busca canciones en el catálogo de TIDAL.

    Parámetros:
        query: Término de búsqueda (título, artista o palabras clave).
        limit: Cantidad máxima de pistas a devolver (por defecto 10).

    Retorna:
        Diccionario con 'tracks' (lista de canciones con id, title, artist, album, duration, audio_quality y formatos) y 'count'.
    """
    try:
        session = get_tidal_session()
        search_res = session.search(query, models=[tidalapi.media.Track], limit=limit)
        tracks = search_res.get("tracks", []) or []

        results = []
        for t in tracks:
            results.append({
                "id": int(t.id) if str(t.id).isdigit() else t.id,
                "title": t.name or getattr(t, "title", "Sin título"),
                "artist": t.artist.name if getattr(t, "artist", None) else "Artista Desconocido",
                "album": t.album.name if getattr(t, "album", None) else "Álbum Desconocido",
                "duration": getattr(t, "duration", None),
                "audio_quality": _extract_audio_quality(t),
                "available_formats": _extract_track_formats(t),
            })
        _sync_session_tokens(session)
        return {
            "tracks": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en search_tracks('{query}'): {e}", exc_info=True)
        return {"tracks": [], "count": 0, "error": str(e)}


@mcp.tool()
def search_albums(query: str, limit: int = 5) -> Dict[str, Any]:
    """
    Busca álbumes en el catálogo de TIDAL.

    Parámetros:
        query: Término de búsqueda (nombre del álbum o artista).
        limit: Cantidad máxima de resultados a retornar (por defecto 5).

    Retorna:
        Diccionario con 'albums' (lista de álbumes con id, title, artist, release_date y num_tracks) y 'count'.
    """
    try:
        session = get_tidal_session()
        search_res = session.search(query, models=[tidalapi.album.Album], limit=limit)
        albums = search_res.get("albums", []) or []

        results = []
        for alb in albums:
            results.append({
                "id": int(alb.id) if str(alb.id).isdigit() else alb.id,
                "title": alb.name or "Sin título",
                "artist": alb.artist.name if getattr(alb, "artist", None) else "Artista Desconocido",
                "release_date": _format_date(getattr(alb, "release_date", None)),
                "num_tracks": getattr(alb, "num_tracks", None),
            })
        _sync_session_tokens(session)
        return {
            "albums": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en search_albums('{query}'): {e}", exc_info=True)
        return {"albums": [], "count": 0, "error": str(e)}


@mcp.tool()
def search_artists(query: str, limit: int = 5) -> Dict[str, Any]:
    """
    Busca artistas en el catálogo de TIDAL.

    Parámetros:
        query: Nombre del artista o banda.
        limit: Cantidad máxima de artistas a devolver (por defecto 5).

    Retorna:
        Diccionario con 'artists' (lista de artistas con id y name) y 'count'.
    """
    try:
        session = get_tidal_session()
        search_res = session.search(query, models=[tidalapi.artist.Artist], limit=limit)
        artists = search_res.get("artists", []) or []

        results = []
        for art in artists:
            results.append({
                "id": int(art.id) if str(art.id).isdigit() else art.id,
                "name": getattr(art, "name", "Desconocido"),
            })
        _sync_session_tokens(session)
        return {
            "artists": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en search_artists('{query}'): {e}", exc_info=True)
        return {"artists": [], "count": 0, "error": str(e)}


@mcp.tool()
def get_track_details(track_id: int) -> Dict[str, Any]:
    """
    Obtiene metadatos profundos de una pista en TIDAL, incluyendo artista, álbum,
    calidad de audio, ISRC, modos de audio y créditos completos (productores, ingenieros, compositores).

    Parámetros:
        track_id: ID numérico de la canción en TIDAL.

    Retorna:
        Diccionario detallado con todos los metadatos y créditos registrados.
    """
    try:
        session = get_tidal_session()
        tid_str = str(track_id)
        track = session.track(tid_str)

        # Consultar créditos detallados desde la API interna
        credits_endpoint = f"tracks/{tid_str}/credits"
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

        # Determinar calidad máxima descriptiva
        if getattr(track, "is_hi_res_lossless", False):
            max_quality = "Hi-Res Lossless (hasta 24-bit/192kHz)"
        elif getattr(track, "is_lossless", False):
            max_quality = "FLAC / Lossless (16-bit/44.1kHz)"
        elif getattr(track, "is_dolby_atmos", False):
            max_quality = "Dolby Atmos Spatial Audio"
        else:
            max_quality = getattr(track, "audio_quality", "STANDARD")

        result = {
            "id": int(track.id) if str(track.id).isdigit() else track.id,
            "title": track.name or getattr(track, "title", "Sin título"),
            "artist": track.artist.name if getattr(track, "artist", None) else "Artista Desconocido",
            "album": track.album.name if getattr(track, "album", None) else "Álbum Desconocido",
            "duration": getattr(track, "duration", None),
            "audio_quality": _extract_audio_quality(track),
            "isrc": getattr(track, "isrc", None),
            "max_quality": max_quality,
            "audio_modes": getattr(track, "audio_modes", []),
            "available_formats": _extract_track_formats(track),
            "producers": list(dict.fromkeys(producers)),
            "engineers": list(dict.fromkeys(engineers)),
            "writers_and_composers": list(dict.fromkeys(writers)),
            "all_credits": all_credits,
        }
        _sync_session_tokens(session)
        return result
    except Exception as e:
        logger.error(f"Error en get_track_details({track_id}): {e}", exc_info=True)
        return {
            "error": str(e),
            "track_id": track_id,
            "message": f"No se pudieron obtener los detalles de la pista {track_id}.",
        }


@mcp.tool()
def get_album_tracks(album_id: int) -> Dict[str, Any]:
    """
    Obtiene la lista de pistas incluidas en un álbum con su número de pista (track_num).

    Parámetros:
        album_id: ID numérico del álbum en TIDAL.

    Retorna:
        Diccionario con 'tracks' (lista de pistas con id, track_num, volume_num, title, artist, duration y audio_quality) y 'count'.
    """
    try:
        session = get_tidal_session()
        alb = session.album(str(album_id))
        tracks = alb.tracks() or []

        results = []
        for t in tracks:
            results.append({
                "id": int(t.id) if str(t.id).isdigit() else t.id,
                "track_num": getattr(t, "track_num", None),
                "volume_num": getattr(t, "volume_num", 1),
                "title": t.name or getattr(t, "title", "Sin título"),
                "artist": t.artist.name if getattr(t, "artist", None) else getattr(alb.artist, "name", "Desconocido"),
                "duration": getattr(t, "duration", None),
                "audio_quality": _extract_audio_quality(t),
            })
        _sync_session_tokens(session)
        return {
            "tracks": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_album_tracks({album_id}): {e}", exc_info=True)
        return {"tracks": [], "count": 0, "error": str(e)}


@mcp.tool()
def get_artist_details(artist_id: int) -> Dict[str, Any]:
    """
    Obtiene información completa de un artista, incluyendo biografía, canciones más populares
    (top_tracks) y artistas similares recomendados por TIDAL.

    Parámetros:
        artist_id: ID numérico del artista en TIDAL.

    Retorna:
        Diccionario con id, name, bio, top_tracks y similar_artists.
    """
    try:
        session = get_tidal_session()
        art = session.artist(str(artist_id))

        # Biografía
        bio = None
        try:
            bio = art.get_bio()
        except Exception:
            bio = getattr(art, "bio", None)

        # Canciones más populares del artista
        top_tracks = []
        try:
            for t in art.get_top_tracks(limit=10) or []:
                top_tracks.append({
                    "id": int(t.id) if str(t.id).isdigit() else t.id,
                    "title": t.name or getattr(t, "title", "Sin título"),
                    "duration": getattr(t, "duration", None),
                    "audio_quality": _extract_audio_quality(t),
                })
        except Exception as e_top:
            logger.warning(f"Error al obtener top tracks para artista {artist_id}: {e_top}")

        # Artistas similares recomendados
        similar_artists = []
        try:
            for sim in art.get_similar() or []:
                similar_artists.append({
                    "id": int(sim.id) if str(sim.id).isdigit() else sim.id,
                    "name": getattr(sim, "name", "Desconocido"),
                })
        except Exception as e_sim:
            logger.warning(f"Error al obtener artistas similares para artista {artist_id}: {e_sim}")

        result = {
            "id": int(art.id) if str(art.id).isdigit() else art.id,
            "name": getattr(art, "name", "Desconocido"),
            "bio": bio,
            "top_tracks": top_tracks,
            "similar_artists": similar_artists,
        }
        _sync_session_tokens(session)
        return result
    except Exception as e:
        logger.error(f"Error en get_artist_details({artist_id}): {e}", exc_info=True)
        return {
            "error": str(e),
            "artist_id": artist_id,
            "message": f"No se pudieron obtener los detalles del artista {artist_id}.",
        }


@mcp.tool()
def get_artist_albums(artist_id: int, limit: int = 10) -> Dict[str, Any]:
    """
    Consulta la discografía de un artista (álbumes, EPs y lanzamientos).

    Parámetros:
        artist_id: ID numérico del artista en TIDAL.
        limit: Cantidad máxima de álbumes a retornar (por defecto 10).

    Retorna:
        Diccionario con 'albums' (lista de álbumes con id, title, artist, release_date, year, num_tracks y type) y 'count'.
    """
    try:
        session = get_tidal_session()
        art = session.artist(str(artist_id))
        albums = art.get_albums(limit=limit) or []

        results = []
        for alb in albums:
            results.append({
                "id": int(alb.id) if str(alb.id).isdigit() else alb.id,
                "title": getattr(alb, "name", "Sin título"),
                "artist": getattr(getattr(alb, "artist", None), "name", getattr(art, "name", "Desconocido")),
                "release_date": _format_date(getattr(alb, "release_date", None)),
                "year": getattr(alb, "year", None),
                "num_tracks": getattr(alb, "num_tracks", None),
                "type": getattr(alb, "type", "ALBUM"),
            })
        _sync_session_tokens(session)
        return {
            "albums": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_artist_albums({artist_id}): {e}", exc_info=True)
        return {"albums": [], "count": 0, "error": str(e)}


# ==============================================================================
# HERRAMIENTAS MCP: [DESCUBRIMIENTO Y RECOMENDACIÓN]
# ==============================================================================

@mcp.tool()
def get_similar_tracks(track_id: int, limit: int = 15) -> Dict[str, Any]:
    """
    Genera una lista de recomendaciones algorítmicas nativas de TIDAL (radio del tema)
    a partir de una canción base.

    Parámetros:
        track_id: ID numérico de la canción de referencia.
        limit: Cantidad de recomendaciones a devolver (por defecto 15).

    Retorna:
        Diccionario con 'tracks' (lista de pistas similares con id, title, artist, album, duration y audio_quality) y 'count'.
    """
    try:
        session = get_tidal_session()
        track = session.track(str(track_id))
        radio_tracks = track.get_track_radio(limit=limit) or []

        results = []
        for t in radio_tracks:
            results.append({
                "id": int(t.id) if str(t.id).isdigit() else t.id,
                "title": t.name or getattr(t, "title", "Sin título"),
                "artist": t.artist.name if getattr(t, "artist", None) else "Artista Desconocido",
                "album": t.album.name if getattr(t, "album", None) else "Álbum Desconocido",
                "duration": getattr(t, "duration", None),
                "audio_quality": _extract_audio_quality(t),
            })
        _sync_session_tokens(session)
        return {
            "tracks": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_similar_tracks({track_id}): {e}", exc_info=True)
        return {"tracks": [], "count": 0, "error": str(e)}


@mcp.tool()
def get_genres_and_moods() -> Dict[str, Any]:
    """
    Lista los géneros musicales y estados de ánimo (moods) editoriales oficiales disponibles en TIDAL.

    Retorna:
        Diccionario con las listas 'genres' y 'moods'.
    """
    genres = []
    moods = []
    try:
        session = get_tidal_session()

        # Géneros editoriales
        try:
            g_page = session.genres()
            for cat in getattr(g_page, "categories", []) or []:
                for item in getattr(cat, "items", []) or []:
                    name = getattr(item, "name", getattr(item, "title", None))
                    if name:
                        genres.append({
                            "name": name,
                            "api_path": getattr(item, "api_path", None),
                        })
        except Exception as eg:
            logger.warning(f"Error al obtener géneros de TIDAL: {eg}")

        # Estados de ánimo (Moods)
        try:
            m_page = session.moods()
            for cat in getattr(m_page, "categories", []) or []:
                for item in getattr(cat, "items", []) or []:
                    name = getattr(item, "name", getattr(item, "title", None))
                    if name:
                        moods.append({
                            "name": name,
                            "api_path": getattr(item, "api_path", None),
                        })
        except Exception as em:
            logger.warning(f"Error al obtener moods de TIDAL: {em}")

        _sync_session_tokens(session)
    except Exception as e:
        logger.error(f"Error en get_genres_and_moods(): {e}", exc_info=True)

    return {
        "genres": genres,
        "moods": moods,
    }


@mcp.tool()
def get_my_mixes() -> Dict[str, Any]:
    """
    Consulta los mixes personalizados y la selección 'My Daily Discovery'
    generados por el algoritmo de TIDAL exclusivamente para el usuario autenticado.

    Retorna:
        Diccionario con 'mixes' (lista de mixes con id, title, sub_title y mix_type) y 'count'.
    """
    try:
        session = get_tidal_session()
        mix_page = session.mixes()
        mixes = []

        for cat in getattr(mix_page, "categories", []) or []:
            for item in getattr(cat, "items", []) or []:
                mixes.append({
                    "id": getattr(item, "id", None),
                    "title": getattr(item, "title", "Sin título"),
                    "sub_title": getattr(item, "sub_title", ""),
                    "mix_type": getattr(item, "mix_type", None),
                })
        _sync_session_tokens(session)
        return {
            "mixes": mixes,
            "count": len(mixes),
        }
    except Exception as e:
        logger.error(f"Error en get_my_mixes(): {e}", exc_info=True)
        return {"mixes": [], "count": 0, "error": str(e)}


@mcp.tool()
def get_mix_tracks(mix_id: str, limit: int = 100) -> Dict[str, Any]:
    """
    Inspecciona las pistas de un mix algorítmico o personalizado de TIDAL (ej. My Daily Discovery, My Mix, etc.).

    Parámetros:
        mix_id: ID del mix (obtenido con get_my_mixes).
        limit: Cantidad máxima de pistas a devolver (por defecto 100).

    Retorna:
        Diccionario con 'tracks' (lista de canciones con id, title, artist, album, year, release_date, duration y audio_quality), 'count' y 'mix_id'.
    """
    result = []
    clean_id = str(mix_id).split("/")[-1].split("?")[0].strip()
    try:
        s = get_session()
        mix = s.mix(clean_id)
        raw_items = mix.items() or []
        items = raw_items[:limit]

        for t in items:
            try:
                tid = getattr(t, "id", None)
                title = getattr(t, "name", getattr(t, "title", "Sin título")) or "Sin título"

                # Artista seguro
                art_obj = getattr(t, "artist", None)
                artist_name = getattr(art_obj, "name", "Artista Desconocido") if art_obj else "Artista Desconocido"

                # Álbum seguro
                alb_obj = getattr(t, "album", None)
                album_name = getattr(alb_obj, "name", "Álbum Desconocido") if alb_obj else "Álbum Desconocido"

                # Duración segura
                duration = getattr(t, "duration", None)

                # Año y fecha de lanzamiento
                year = None
                release_date_str = None

                # 1. Si t.album tiene year, úsalo
                if alb_obj:
                    alb_year = getattr(alb_obj, "year", None)
                    if alb_year:
                        year = alb_year
                    alb_rel = getattr(alb_obj, "release_date", None)
                    if alb_rel:
                        release_date_str = _format_date(alb_rel)

                # 2. Si t.release_date existe, extrae .year si es datetime o los primeros 4 dígitos si es string
                t_rel = getattr(t, "release_date", None) or getattr(t, "tidal_release_date", None) or getattr(t, "stream_start_date", None)
                if t_rel:
                    if hasattr(t_rel, "year"):
                        if not year:
                            year = t_rel.year
                    elif isinstance(t_rel, str) and len(t_rel) >= 4 and t_rel[:4].isdigit():
                        if not year:
                            year = int(t_rel[:4])
                    if not release_date_str:
                        release_date_str = _format_date(t_rel)

                result.append({
                    "id": int(tid) if str(tid).isdigit() else (str(tid) if tid is not None else None),
                    "title": str(title),
                    "artist": str(artist_name),
                    "album": str(album_name),
                    "year": year,
                    "release_date": release_date_str,
                    "duration": duration,
                    "audio_quality": _extract_audio_quality(t),
                })
            except Exception as e_trk:
                logger.warning(f"Error procesando track de mix {clean_id}: {e_trk}")
                continue

        _sync_session_tokens(s)
        return {
            "tracks": result,
            "count": len(result),
            "mix_id": clean_id,
        }
    except Exception as e:
        logger.error(f"Error en get_mix_tracks('{mix_id}'): {e}", exc_info=True)
        return {"tracks": result, "count": len(result), "mix_id": clean_id, "error": str(e)}


# ==============================================================================
# HERRAMIENTAS MCP: [GESTIÓN DE PLAYLISTS]
# ==============================================================================

@mcp.tool()
def get_my_playlists() -> Dict[str, Any]:
    """
    Lista las playlists de la cuenta del usuario en TIDAL consultando tanto las creadas
    por el usuario (s.user.playlists()) como las guardadas en favoritos (s.user.favorites.playlists()),
    unificándolas y eliminando duplicados por su ID.

    Retorna:
        Diccionario con 'playlists' (lista de playlists con id, title, num_tracks, type ('created' o 'favorite') y description) y 'count'.
    """
    playlists = []
    seen_ids = set()
    try:
        s = get_session()

        # 1. Playlists creadas por el usuario
        try:
            created_pls = s.user.playlists() or []
        except Exception as e_user:
            logger.warning(f"Error al obtener playlists creadas: {e_user}")
            created_pls = []

        for pl in created_pls:
            try:
                pid = str(getattr(pl, "id", "") or "").strip()
                if not pid or pid in seen_ids:
                    continue
                seen_ids.add(pid)
                title = getattr(pl, "name", getattr(pl, "title", "Sin título")) or "Sin título"
                num_tracks = getattr(pl, "num_tracks", getattr(pl, "number_of_tracks", 0)) or 0
                desc = getattr(pl, "description", "") or ""
                playlists.append({
                    "id": pid,
                    "title": str(title),
                    "name": str(title),
                    "num_tracks": int(num_tracks) if str(num_tracks).isdigit() else 0,
                    "number_of_tracks": int(num_tracks) if str(num_tracks).isdigit() else 0,
                    "type": "created",
                    "description": str(desc),
                })
            except Exception as e_pl:
                logger.warning(f"Error al procesar playlist creada individual: {e_pl}")
                continue

        # 2. Playlists marcadas como favoritas
        try:
            fav_pls = s.user.favorites.playlists() or []
        except Exception as e_fav:
            logger.warning(f"Error al obtener playlists favoritas: {e_fav}")
            fav_pls = []

        for pl in fav_pls:
            try:
                pid = str(getattr(pl, "id", "") or "").strip()
                if not pid or pid in seen_ids:
                    continue
                seen_ids.add(pid)
                title = getattr(pl, "name", getattr(pl, "title", "Sin título")) or "Sin título"
                num_tracks = getattr(pl, "num_tracks", getattr(pl, "number_of_tracks", 0)) or 0
                desc = getattr(pl, "description", "") or ""
                playlists.append({
                    "id": pid,
                    "title": str(title),
                    "name": str(title),
                    "num_tracks": int(num_tracks) if str(num_tracks).isdigit() else 0,
                    "number_of_tracks": int(num_tracks) if str(num_tracks).isdigit() else 0,
                    "type": "favorite",
                    "description": str(desc),
                })
            except Exception as e_pl:
                logger.warning(f"Error al procesar playlist favorita individual: {e_pl}")
                continue

        _sync_session_tokens(s)
        return {
            "playlists": playlists,
            "count": len(playlists),
        }
    except Exception as e:
        logger.error(f"Error general en get_my_playlists(): {e}", exc_info=True)
        return {"playlists": playlists, "count": len(playlists), "error": str(e)}


@mcp.tool()
def search_playlists(query: str, limit: int = 10) -> Dict[str, Any]:
    """
    Busca playlists en el catálogo público o editorial de TIDAL por texto en caso de que una
    lista no esté en favoritos pero se quiera consultar.

    Parámetros:
        query: Término de búsqueda (ej. 'Rock Classics', 'Workout', etc.).
        limit: Cantidad máxima de playlists a retornar (por defecto 10).

    Retorna:
        Diccionario con 'playlists' (lista de playlists encontradas con id, title, num_tracks, creator y description) y 'count'.
    """
    try:
        session = get_session()
        search_res = session.search(query, models=[tidalapi.playlist.Playlist], limit=limit)
        playlists = search_res.get("playlists", []) or []

        results = []
        for p in playlists:
            creator_name = getattr(getattr(p, "creator", None), "name", None) or "TIDAL"
            title = getattr(p, "name", "Sin título") or "Sin título"
            num_tracks = getattr(p, "num_tracks", 0) or 0
            desc = getattr(p, "description", "") or ""
            results.append({
                "id": str(p.id),
                "title": title,
                "name": title,
                "num_tracks": num_tracks,
                "number_of_tracks": num_tracks,
                "creator": creator_name,
                "description": desc,
            })
        _sync_session_tokens(session)
        return {
            "playlists": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en search_playlists('{query}'): {e}", exc_info=True)
        return {"playlists": [], "count": 0, "error": str(e)}


@mcp.tool()
def get_playlist_tracks(playlist_id: str, limit: int = 150, offset: int = 0) -> Dict[str, Any]:
    """
    Inspecciona el contenido interno de una playlist de TIDAL por su ID o URL completa.

    Parámetros:
        playlist_id: ID (UUID) o URL completa de TIDAL (ej: https://tidal.com/browse/playlist/UUID o https://tidal.com/playlist/UUID).
        limit: Cantidad de canciones a obtener (por defecto 150).
        offset: Desplazamiento inicial para paginación (por defecto 0).

    Retorna:
        Diccionario con 'tracks' (lista de canciones con id, title, artist, album, duration, year, release_date y audio_quality) y 'count'.
    """
    result = []
    try:
        clean_id = _clean_playlist_id(playlist_id)
        s = get_session()
        pl = s.playlist(clean_id)
        tracks = pl.tracks(limit=limit, offset=offset) or []

        for t in tracks:
            try:
                tid = getattr(t, "id", None)
                title = getattr(t, "name", getattr(t, "title", "Sin título")) or "Sin título"

                # Artista seguro
                art_obj = getattr(t, "artist", None)
                artist_name = getattr(art_obj, "name", "Artista Desconocido") if art_obj else "Artista Desconocido"

                # Álbum seguro
                alb_obj = getattr(t, "album", None)
                album_name = getattr(alb_obj, "name", "Álbum Desconocido") if alb_obj else "Álbum Desconocido"

                # Duración segura
                duration = getattr(t, "duration", None)

                # Año y fecha de lanzamiento
                year = None
                release_date_str = None

                # 1. Si t.album tiene year, úsalo
                if alb_obj:
                    alb_year = getattr(alb_obj, "year", None)
                    if alb_year:
                        year = alb_year
                    alb_rel = getattr(alb_obj, "release_date", None)
                    if alb_rel:
                        release_date_str = _format_date(alb_rel)

                # 2. Si t.release_date existe, extrae .year si es datetime o los primeros 4 dígitos si es string
                t_rel = getattr(t, "release_date", None) or getattr(t, "tidal_release_date", None) or getattr(t, "stream_start_date", None)
                if t_rel:
                    if hasattr(t_rel, "year"):
                        if not year:
                            year = t_rel.year
                    elif isinstance(t_rel, str) and len(t_rel) >= 4 and t_rel[:4].isdigit():
                        if not year:
                            year = int(t_rel[:4])
                    if not release_date_str:
                        release_date_str = _format_date(t_rel)

                result.append({
                    "id": int(tid) if str(tid).isdigit() else (str(tid) if tid is not None else None),
                    "title": str(title),
                    "artist": str(artist_name),
                    "album": str(album_name),
                    "duration": duration,
                    "year": year,
                    "release_date": release_date_str,
                    "audio_quality": _extract_audio_quality(t),
                })
            except Exception as e_trk:
                logger.warning(f"Error procesando track de playlist {clean_id}: {e_trk}")
                continue

        _sync_session_tokens(s)
        return {
            "tracks": result,
            "count": len(result),
        }
    except Exception as e:
        logger.error(f"Error general en get_playlist_tracks('{playlist_id}'): {e}", exc_info=True)
        return {"tracks": result, "count": len(result), "error": str(e)}


@mcp.tool()
def create_playlist(title: str, description: str = "") -> Dict[str, Any]:
    """
    Crea una nueva playlist en la cuenta de TIDAL del usuario.

    Parámetros:
        title: Nombre o título de la nueva playlist.
        description: Descripción opcional para la playlist.

    Retorna:
        Diccionario con status, playlist_id, title, description y mensaje descriptivo.
    """
    try:
        session = get_tidal_session()
        new_pl = session.user.create_playlist(title=title, description=description)
        _sync_session_tokens(session)
        return {
            "status": "success",
            "playlist_id": str(new_pl.id),
            "title": str(new_pl.name),
            "description": description,
            "message": f"Playlist '{title}' creada exitosamente en TIDAL.",
        }
    except Exception as e:
        logger.error(f"Error en create_playlist('{title}'): {e}", exc_info=True)
        return {
            "status": "error",
            "message": f"No se pudo crear la playlist: {e}",
        }


@mcp.tool()
def add_tracks_to_playlist(playlist_id: str, track_ids: List[int]) -> Dict[str, Any]:
    """
    Agrega una lista de pistas a una playlist existente del usuario.

    Parámetros:
        playlist_id: ID o URL completa de la playlist destino.
        track_ids: Lista de IDs numéricos de canciones a agregar.

    Retorna:
        Diccionario con el resultado de la operación, cantidad de temas agregados y estado.
    """
    try:
        clean_id = _clean_playlist_id(playlist_id)
        session = get_tidal_session()
        cleaned_ids = [str(tid).strip() for tid in track_ids if str(tid).strip()]
        if not cleaned_ids:
            return {
                "status": "error",
                "playlist_id": clean_id,
                "message": "La lista de track_ids está vacía o no contiene IDs válidos.",
            }

        target_playlist = session.playlist(clean_id)
        added = target_playlist.add(cleaned_ids)
        _sync_session_tokens(session)

        added_count = len(added) if added else len(cleaned_ids)
        playlist_name = getattr(target_playlist, "name", clean_id)

        return {
            "status": "success",
            "playlist_id": str(clean_id),
            "playlist_name": str(playlist_name),
            "added_count": added_count,
            "added_tracks": added or cleaned_ids,
            "message": f"Se agregaron {added_count} canciones a la playlist '{playlist_name}'.",
        }
    except Exception as e:
        logger.error(f"Error en add_tracks_to_playlist('{playlist_id}'): {e}", exc_info=True)
        return {
            "status": "error",
            "playlist_id": playlist_id,
            "message": f"Error al agregar canciones a la playlist: {e}",
        }


@mcp.tool()
def add_tracks_by_queries(playlist_id: str, queries: List[str]) -> Dict[str, Any]:
    """
    Busca y añade múltiples canciones por título/artista en un solo lote a una playlist.
    Ideal para importar listas masivas reduciendo autorizaciones.

    Parámetros:
        playlist_id: ID (UUID) o URL completa de la playlist destino.
        queries: Lista de términos de búsqueda (título y/o artista por cada elemento).

    Retorna:
        Diccionario con 'success', 'playlist_id', 'added_count', 'not_found_count' y 'not_found'.
    """
    try:
        s = get_session()
        clean_id = _clean_playlist_id(playlist_id)
        pl = s.playlist(clean_id)

        found_ids = []
        not_found = []

        for q in queries:
            query_str = str(q).strip()
            if not query_str:
                continue
            try:
                res = s.search(query_str, models=[tidalapi.Track], limit=1)
                tracks = res.get("tracks", []) if isinstance(res, dict) else getattr(res, "tracks", [])
                if tracks:
                    found_ids.append(tracks[0].id)
                else:
                    not_found.append(query_str)
            except Exception as e:
                logger.warning(f"Error buscando '{query_str}': {e}")
                not_found.append(query_str)

        if found_ids:
            # Añadir en bloques si es necesario o directo (hasta 100 items por request en API de TIDAL)
            try:
                for i in range(0, len(found_ids), 100):
                    chunk = found_ids[i : i + 100]
                    pl.add(chunk)
                _sync_session_tokens(s)
            except Exception as e:
                logger.error(f"Error añadiendo IDs a la playlist: {e}")
                return {
                    "success": False,
                    "playlist_id": clean_id,
                    "error": f"Error al agregar a la playlist: {e}",
                    "added_count": 0,
                    "found_count": len(found_ids),
                    "not_found_count": len(not_found),
                    "not_found": not_found,
                }

        return {
            "success": True,
            "playlist_id": clean_id,
            "added_count": len(found_ids),
            "not_found_count": len(not_found),
            "not_found": not_found,
        }
    except Exception as e:
        logger.error(f"Error general en add_tracks_by_queries('{playlist_id}'): {e}", exc_info=True)
        return {
            "success": False,
            "playlist_id": _clean_playlist_id(playlist_id) if playlist_id else "",
            "error": f"Error procesando lote de canciones: {e}",
            "added_count": 0,
            "not_found_count": len(queries) if isinstance(queries, list) else 0,
            "not_found": list(queries) if isinstance(queries, list) else [],
        }


@mcp.tool()
def remove_tracks_from_playlist(playlist_id: str, track_ids: List[int]) -> Dict[str, Any]:
    """
    Elimina pistas de una playlist propia por ID utilizando pl.remove_by_id().

    Parámetros:
        playlist_id: ID o URL completa de la playlist.
        track_ids: Lista de IDs numéricos de canciones a remover.

    Retorna:
        Diccionario con status, removed_count, removed_tracks y failed_tracks.
    """
    try:
        clean_id = _clean_playlist_id(playlist_id)
        session = get_tidal_session()
        cleaned_ids = [str(tid).strip() for tid in track_ids if str(tid).strip()]
        if not cleaned_ids:
            return {
                "status": "error",
                "playlist_id": clean_id,
                "message": "La lista track_ids está vacía.",
            }

        # Instanciar como UserPlaylist para invocar remove_by_id
        target_playlist = tidalapi.UserPlaylist(session, clean_id)
        removed = []
        failed = []

        for tid in cleaned_ids:
            try:
                ok = target_playlist.remove_by_id(tid)
                if ok:
                    removed.append(int(tid) if tid.isdigit() else tid)
                else:
                    failed.append(int(tid) if tid.isdigit() else tid)
            except Exception as e_track:
                logger.warning(f"Error al remover pista {tid} de playlist {clean_id}: {e_track}")
                failed.append(int(tid) if tid.isdigit() else tid)

        _sync_session_tokens(session)
        status = "success" if removed and not failed else ("partial" if removed else "error")
        return {
            "status": status,
            "playlist_id": clean_id,
            "removed_count": len(removed),
            "removed_tracks": removed,
            "failed_tracks": failed,
            "message": f"Se eliminaron {len(removed)} canciones de la playlist {clean_id}.",
        }
    except Exception as e:
        logger.error(f"Error en remove_tracks_from_playlist('{playlist_id}'): {e}", exc_info=True)
        return {
            "status": "error",
            "playlist_id": playlist_id,
            "message": f"Error al remover canciones de la playlist: {e}",
        }


@mcp.tool()
def delete_playlist(playlist_id: str) -> Dict[str, Any]:
    """
    Borra permanentemente una playlist creada por el usuario utilizando pl.delete().

    Parámetros:
        playlist_id: ID o URL completa de la playlist a eliminar.

    Retorna:
        Diccionario con status y confirmación de eliminación.
    """
    try:
        clean_id = _clean_playlist_id(playlist_id)
        session = get_tidal_session()
        pl = tidalapi.UserPlaylist(session, clean_id)
        ok = pl.delete()
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "playlist_id": clean_id,
            "message": f"Playlist {clean_id} eliminada exitosamente de TIDAL." if ok else f"No se pudo eliminar la playlist {clean_id}.",
        }
    except Exception as e:
        logger.error(f"Error en delete_playlist('{playlist_id}'): {e}", exc_info=True)
        return {
            "status": "error",
            "playlist_id": playlist_id,
            "message": f"Error al eliminar la playlist: {e}",
        }


@mcp.tool()
def edit_playlist_info(playlist_id: str, title: Optional[str] = None, description: Optional[str] = None) -> Dict[str, Any]:
    """
    Edita el título y/o la descripción de una playlist creada por el usuario.

    Parámetros:
        playlist_id: ID o URL completa de la playlist.
        title: Nuevo título (opcional).
        description: Nueva descripción (opcional).

    Retorna:
        Diccionario con status, título y descripción actualizados.
    """
    try:
        clean_id = _clean_playlist_id(playlist_id)
        session = get_tidal_session()
        pl = tidalapi.UserPlaylist(session, clean_id)
        ok = pl.edit(title=title, description=description)
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "playlist_id": clean_id,
            "title": title or getattr(pl, "name", ""),
            "description": description or getattr(pl, "description", ""),
            "message": f"Playlist {clean_id} actualizada exitosamente." if ok else f"No se pudo editar la playlist {clean_id}.",
        }
    except Exception as e:
        logger.error(f"Error en edit_playlist_info('{playlist_id}'): {e}", exc_info=True)
        return {
            "status": "error",
            "playlist_id": playlist_id,
            "message": f"Error al editar la información de la playlist: {e}",
        }


# ==============================================================================
# HERRAMIENTAS MCP: [BIBLIOTECA Y FAVORITOS]
# ==============================================================================

@mcp.tool()
def get_my_favorite_tracks(limit: int = 20) -> Dict[str, Any]:
    """
    Lista las canciones favoritas más recientes guardadas en la biblioteca del usuario en TIDAL.

    Parámetros:
        limit: Cantidad máxima de pistas a devolver (por defecto 20).

    Retorna:
        Diccionario con 'tracks' (lista de canciones favoritas con id, title, artist, album, duration, audio_quality y available_formats) y 'count'.
    """
    try:
        session = get_tidal_session()
        fav_tracks = session.user.favorites.tracks(limit=limit) or []

        results = []
        for t in fav_tracks:
            results.append({
                "id": int(t.id) if str(t.id).isdigit() else t.id,
                "title": t.name or getattr(t, "title", "Sin título"),
                "artist": t.artist.name if getattr(t, "artist", None) else "Artista Desconocido",
                "album": t.album.name if getattr(t, "album", None) else "Álbum Desconocido",
                "duration": getattr(t, "duration", None),
                "audio_quality": _extract_audio_quality(t),
                "available_formats": _extract_track_formats(t),
            })
        _sync_session_tokens(session)
        return {
            "tracks": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_my_favorite_tracks(): {e}", exc_info=True)
        return {"tracks": [], "count": 0, "error": str(e)}


@mcp.tool()
def add_favorite_track(track_id: int) -> Dict[str, Any]:
    """
    Agrega una canción a los favoritos de la biblioteca del usuario.

    Parámetros:
        track_id: ID numérico de la canción.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.add_track(str(track_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "track_id": track_id,
            "message": f"Pista {track_id} agregada exitosamente a favoritos." if ok else f"No se pudo agregar la pista {track_id} a favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en add_favorite_track({track_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "track_id": track_id,
            "message": f"Error al agregar pista a favoritos: {e}",
        }


@mcp.tool()
def remove_favorite_track(track_id: int) -> Dict[str, Any]:
    """
    Elimina una canción de los favoritos de la biblioteca del usuario.

    Parámetros:
        track_id: ID numérico de la canción.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.remove_track(str(track_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "track_id": track_id,
            "message": f"Pista {track_id} eliminada exitosamente de favoritos." if ok else f"No se pudo remover la pista {track_id} de favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en remove_favorite_track({track_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "track_id": track_id,
            "message": f"Error al eliminar pista de favoritos: {e}",
        }


@mcp.tool()
def get_my_favorite_albums(limit: int = 20) -> Dict[str, Any]:
    """
    Lista los álbumes guardados como favoritos en la biblioteca del usuario.

    Parámetros:
        limit: Cantidad máxima de álbumes a retornar (por defecto 20).

    Retorna:
        Diccionario con 'albums' (lista de álbumes con id, title, artist, release_date y num_tracks) y 'count'.
    """
    try:
        session = get_tidal_session()
        fav_albums = session.user.favorites.albums(limit=limit) or []

        results = []
        for alb in fav_albums:
            results.append({
                "id": int(alb.id) if str(alb.id).isdigit() else alb.id,
                "title": getattr(alb, "name", "Sin título"),
                "artist": alb.artist.name if getattr(alb, "artist", None) else "Artista Desconocido",
                "release_date": _format_date(getattr(alb, "release_date", None)),
                "num_tracks": getattr(alb, "num_tracks", None),
            })
        _sync_session_tokens(session)
        return {
            "albums": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_my_favorite_albums(): {e}", exc_info=True)
        return {"albums": [], "count": 0, "error": str(e)}


@mcp.tool()
def add_favorite_album(album_id: int) -> Dict[str, Any]:
    """
    Agrega un álbum a los favoritos de la biblioteca del usuario.

    Parámetros:
        album_id: ID numérico del álbum.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.add_album(str(album_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "album_id": album_id,
            "message": f"Álbum {album_id} agregado exitosamente a favoritos." if ok else f"No se pudo agregar el álbum {album_id} a favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en add_favorite_album({album_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "album_id": album_id,
            "message": f"Error al agregar álbum a favoritos: {e}",
        }


@mcp.tool()
def remove_favorite_album(album_id: int) -> Dict[str, Any]:
    """
    Elimina un álbum de los favoritos de la biblioteca del usuario.

    Parámetros:
        album_id: ID numérico del álbum.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.remove_album(str(album_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "album_id": album_id,
            "message": f"Álbum {album_id} eliminado exitosamente de favoritos." if ok else f"No se pudo remover el álbum {album_id} de favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en remove_favorite_album({album_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "album_id": album_id,
            "message": f"Error al eliminar álbum de favoritos: {e}",
        }


@mcp.tool()
def get_my_favorite_artists(limit: int = 20) -> Dict[str, Any]:
    """
    Lista los artistas guardados como favoritos en la biblioteca del usuario.

    Parámetros:
        limit: Cantidad máxima de artistas a retornar (por defecto 20).

    Retorna:
        Diccionario con 'artists' (lista de artistas con id y name) y 'count'.
    """
    try:
        session = get_tidal_session()
        fav_artists = session.user.favorites.artists(limit=limit) or []

        results = []
        for art in fav_artists:
            results.append({
                "id": int(art.id) if str(art.id).isdigit() else art.id,
                "name": getattr(art, "name", "Desconocido"),
            })
        _sync_session_tokens(session)
        return {
            "artists": results,
            "count": len(results),
        }
    except Exception as e:
        logger.error(f"Error en get_my_favorite_artists(): {e}", exc_info=True)
        return {"artists": [], "count": 0, "error": str(e)}


@mcp.tool()
def add_favorite_artist(artist_id: int) -> Dict[str, Any]:
    """
    Agrega un artista a los favoritos de la biblioteca del usuario.

    Parámetros:
        artist_id: ID numérico del artista.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.add_artist(str(artist_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "artist_id": artist_id,
            "message": f"Artista {artist_id} agregado exitosamente a favoritos." if ok else f"No se pudo agregar el artista {artist_id} a favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en add_favorite_artist({artist_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "artist_id": artist_id,
            "message": f"Error al agregar artista a favoritos: {e}",
        }


@mcp.tool()
def remove_favorite_artist(artist_id: int) -> Dict[str, Any]:
    """
    Elimina un artista de los favoritos de la biblioteca del usuario.

    Parámetros:
        artist_id: ID numérico del artista.

    Retorna:
        Diccionario con status y confirmación.
    """
    try:
        session = get_tidal_session()
        ok = session.user.favorites.remove_artist(str(artist_id))
        _sync_session_tokens(session)
        return {
            "status": "success" if ok else "error",
            "artist_id": artist_id,
            "message": f"Artista {artist_id} eliminado exitosamente de favoritos." if ok else f"No se pudo remover el artista {artist_id} de favoritos.",
        }
    except Exception as e:
        logger.error(f"Error en remove_favorite_artist({artist_id}): {e}", exc_info=True)
        return {
            "status": "error",
            "artist_id": artist_id,
            "message": f"Error al eliminar artista de favoritos: {e}",
        }


# ==============================================================================
# HERRAMIENTAS MCP: [ESTADÍSTICAS E HISTORIAL CON LAST.FM]
# ==============================================================================

LASTFM_API_URL = "http://ws.audioscrobbler.com/2.0/"
VALID_LASTFM_PERIODS = {"7day", "1month", "3month", "6month", "12month", "overall"}


def _get_lastfm_credentials() -> tuple[Optional[str], Optional[str]]:
    """Obtiene la clave de API y el nombre de usuario de Last.fm desde variables de entorno."""
    api_key = os.environ.get("LASTFM_API_KEY", "").strip()
    username = os.environ.get("LASTFM_USERNAME", "").strip()
    if not api_key or not username:
        return None, None
    return api_key, username


@mcp.tool()
def get_listening_history(limit: int = 30) -> Dict[str, Any]:
    """
    Consulta el método 'user.getrecenttracks' de Last.fm para obtener las últimas canciones reproducidas por el usuario.
    Detecta si la primera pista tiene el atributo '@attr': {'nowplaying': 'true'} para indicar que se está reproduciendo en vivo.

    Parámetros:
        limit: Cantidad máxima de pistas a devolver (por defecto 30).

    Retorna:
        Diccionario con 'tracks', 'count' y 'now_playing' (la pista que suena en vivo o None).
    """
    api_key, username = _get_lastfm_credentials()
    if not api_key or not username:
        return {
            "error": "Faltan variables LASTFM_API_KEY o LASTFM_USERNAME en el servidor",
            "count": 0,
            "tracks": [],
            "now_playing": None,
        }

    result = []
    now_playing_track = None
    try:
        params = {
            "method": "user.getrecenttracks",
            "user": username,
            "api_key": api_key,
            "format": "json",
            "limit": limit,
        }
        resp = requests.get(LASTFM_API_URL, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json()

        recent_tracks = data.get("recenttracks", {}).get("track", [])
        if isinstance(recent_tracks, dict):
            recent_tracks = [recent_tracks]

        for t in recent_tracks:
            try:
                title = t.get("name", "Sin título") or "Sin título"

                # Artista seguro
                art_data = t.get("artist")
                if isinstance(art_data, dict):
                    artist_name = art_data.get("#text", art_data.get("name", "Artista Desconocido"))
                elif isinstance(art_data, str):
                    artist_name = art_data
                else:
                    artist_name = "Artista Desconocido"

                # Álbum seguro
                alb_data = t.get("album")
                if isinstance(alb_data, dict):
                    album_name = alb_data.get("#text", alb_data.get("title", "Álbum Desconocido"))
                elif isinstance(alb_data, str):
                    album_name = alb_data
                else:
                    album_name = "Álbum Desconocido"

                # En reproducción activa
                attr = t.get("@attr", {}) or {}
                is_now_playing = str(attr.get("nowplaying", "")).lower() == "true"

                if is_now_playing:
                    played_at = "reproduciendo ahora"
                else:
                    date_info = t.get("date", {}) or {}
                    played_at = date_info.get("#text", "")

                track_entry = {
                    "title": str(title),
                    "artist": str(artist_name),
                    "album": str(album_name),
                    "is_now_playing": is_now_playing,
                    "played_at": str(played_at),
                }
                result.append(track_entry)

                if is_now_playing and now_playing_track is None:
                    now_playing_track = track_entry
            except Exception as e_trk:
                logger.warning(f"Error procesando track de Last.fm getrecenttracks: {e_trk}")
                continue

        return {
            "tracks": result,
            "count": len(result),
            "now_playing": now_playing_track,
        }
    except Exception as e:
        logger.error(f"Error en get_listening_history(): {e}", exc_info=True)
        return {
            "error": f"Error al consultar historial de Last.fm: {e}",
            "count": len(result),
            "tracks": result,
            "now_playing": now_playing_track,
        }


@mcp.tool()
def get_top_tracks_stats(period: str = "7day", limit: int = 30) -> Dict[str, Any]:
    """
    Consulta el método 'user.gettoptracks' de Last.fm para obtener las canciones más escuchadas del usuario.

    Parámetros:
        period: Intervalo de tiempo ("7day", "1month", "3month", "6month", "12month", "overall"). Default "7day".
        limit: Cantidad máxima de canciones a retornar (por defecto 30).

    Retorna:
        Diccionario con 'tracks' (cada una con rank, title, artist, playcount), 'count' y 'period'.
    """
    api_key, username = _get_lastfm_credentials()
    valid_period = period if period in VALID_LASTFM_PERIODS else "7day"

    if not api_key or not username:
        return {
            "error": "Faltan variables LASTFM_API_KEY o LASTFM_USERNAME en el servidor",
            "count": 0,
            "tracks": [],
            "period": valid_period,
        }

    result = []
    try:
        params = {
            "method": "user.gettoptracks",
            "user": username,
            "api_key": api_key,
            "format": "json",
            "period": valid_period,
            "limit": limit,
        }
        resp = requests.get(LASTFM_API_URL, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json()

        top_tracks = data.get("toptracks", {}).get("track", [])
        if isinstance(top_tracks, dict):
            top_tracks = [top_tracks]

        for idx, t in enumerate(top_tracks):
            try:
                title = t.get("name", "Sin título") or "Sin título"

                art_data = t.get("artist")
                if isinstance(art_data, dict):
                    artist_name = art_data.get("name", art_data.get("#text", "Artista Desconocido"))
                elif isinstance(art_data, str):
                    artist_name = art_data
                else:
                    artist_name = "Artista Desconocido"

                attr = t.get("@attr", {}) or {}
                rank_val = attr.get("rank", idx + 1)
                try:
                    rank_int = int(rank_val)
                except (ValueError, TypeError):
                    rank_int = idx + 1

                playcount_val = t.get("playcount", 0)
                try:
                    playcount_int = int(playcount_val)
                except (ValueError, TypeError):
                    playcount_int = 0

                result.append({
                    "rank": rank_int,
                    "title": str(title),
                    "artist": str(artist_name),
                    "playcount": playcount_int,
                })
            except Exception as e_trk:
                logger.warning(f"Error procesando top track de Last.fm: {e_trk}")
                continue

        return {
            "tracks": result,
            "count": len(result),
            "period": valid_period,
        }
    except Exception as e:
        logger.error(f"Error en get_top_tracks_stats(): {e}", exc_info=True)
        return {
            "error": f"Error al consultar top tracks de Last.fm: {e}",
            "count": len(result),
            "tracks": result,
            "period": valid_period,
        }


@mcp.tool()
def get_top_artists_stats(period: str = "7day", limit: int = 20) -> Dict[str, Any]:
    """
    Consulta el método 'user.gettopartists' de Last.fm para obtener los artistas más escuchados del usuario.

    Parámetros:
        period: Intervalo de tiempo ("7day", "1month", "3month", "6month", "12month", "overall"). Default "7day".
        limit: Cantidad máxima de artistas a retornar (por defecto 20).

    Retorna:
        Diccionario con 'artists' (cada uno con rank, name, playcount), 'count' y 'period'.
    """
    api_key, username = _get_lastfm_credentials()
    valid_period = period if period in VALID_LASTFM_PERIODS else "7day"

    if not api_key or not username:
        return {
            "error": "Faltan variables LASTFM_API_KEY o LASTFM_USERNAME en el servidor",
            "count": 0,
            "artists": [],
            "period": valid_period,
        }

    result = []
    try:
        params = {
            "method": "user.gettopartists",
            "user": username,
            "api_key": api_key,
            "format": "json",
            "period": valid_period,
            "limit": limit,
        }
        resp = requests.get(LASTFM_API_URL, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json()

        top_artists = data.get("topartists", {}).get("artist", [])
        if isinstance(top_artists, dict):
            top_artists = [top_artists]

        for idx, a in enumerate(top_artists):
            try:
                name = a.get("name", "Desconocido") or "Desconocido"

                attr = a.get("@attr", {}) or {}
                rank_val = attr.get("rank", idx + 1)
                try:
                    rank_int = int(rank_val)
                except (ValueError, TypeError):
                    rank_int = idx + 1

                playcount_val = a.get("playcount", 0)
                try:
                    playcount_int = int(playcount_val)
                except (ValueError, TypeError):
                    playcount_int = 0

                result.append({
                    "rank": rank_int,
                    "name": str(name),
                    "playcount": playcount_int,
                })
            except Exception as e_art:
                logger.warning(f"Error procesando top artist de Last.fm: {e_art}")
                continue

        return {
            "artists": result,
            "count": len(result),
            "period": valid_period,
        }
    except Exception as e:
        logger.error(f"Error en get_top_artists_stats(): {e}", exc_info=True)
        return {
            "error": f"Error al consultar top artists de Last.fm: {e}",
            "count": len(result),
            "artists": result,
            "period": valid_period,
        }


# ==============================================================================
# TRANSPORTE WEB ASGI (SSE Y STREAMABLE-HTTP CON SOPORTE CORS COMPLETO)
# ==============================================================================

class RequestLoggingAndCorsMiddleware:
    """
    Middleware ASGI que:
    1. Registra en consola cada petición HTTP entrante y su respuesta en tiempo real.
    2. Responde inmediatamente a preflights OPTIONS con status 200 y cabeceras CORS permisivas.
    3. Asegura que las cabeceras CORS estén presentes en todas las respuestas para Gemini Spark y otros clientes.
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

        # Para GET /mcp que no sea streaming SSE (sondas de inspección)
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
    Crea la aplicación web ASGI completa soportando:
    - Transporte StreamableHTTP en /mcp
    - Transporte SSE en /sse y /messages
    - Sonda de salud y respuesta en raíz /
    - CORS permisivo para Gemini Spark y web clients
    """
    if public_url:
        os.environ["PUBLIC_URL"] = public_url

    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
        allowed_hosts=["*"],
        allowed_origins=["*"],
    )

    streamable_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=security,
        host="0.0.0.0",
    )

    sse_app = mcp.sse_app(
        sse_path="/sse",
        message_path="/messages/",
        transport_security=security,
        host="0.0.0.0",
    )

    async def root_probe(request):
        pub = os.environ.get("PUBLIC_URL", str(request.base_url).rstrip("/"))
        return JSONResponse({
            "name": "Tidal Assistant",
            "protocol": "mcp",
            "version": "1.0",
            "status": "ready",
            "transports": {
                "sse": f"{pub}/sse",
                "streamable-http": f"{pub}/mcp",
            },
            "message": "Servidor FastMCP de TIDAL activo y listo con 26 herramientas.",
        }, headers={"Access-Control-Allow-Origin": "*"})

    routes = [
        Route("/", endpoint=root_probe, methods=["GET", "HEAD"]),
        Mount("/sse", app=sse_app),
        Mount("/messages", app=sse_app),
        Mount("", app=streamable_app),
    ]

    app = Starlette(
        debug=False,
        routes=routes,
        lifespan=streamable_app.router.lifespan_context,
    )

    app.add_middleware(RequestLoggingAndCorsMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["*"],
    )

    return app


def run_sse(host: str = "0.0.0.0", port: Optional[int] = None):
    """Ejecuta el servidor FastMCP exclusivamente con transporte SSE en host y puerto configurados."""
    import uvicorn
    effective_port = port if port is not None else int(os.environ.get("PORT", "8000"))
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
        allowed_hosts=["*"],
        allowed_origins=["*"],
    )
    app = mcp.sse_app(
        sse_path="/sse",
        message_path="/messages/",
        transport_security=security,
        host=host,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["*"],
    )
    logger.info(f"Servidor FastMCP SSE activo en http://{host}:{effective_port}/sse")
    uvicorn.run(app, host=host, port=effective_port, log_level="warning")


def run_streamable_http(host: str = "0.0.0.0", port: Optional[int] = None, public_url: str = ""):
    """Ejecuta la aplicación web ASGI completa con transporte StreamableHTTP y SSE unificados."""
    import uvicorn
    effective_port = port if port is not None else int(os.environ.get("PORT", "8000"))
    app = create_app(public_url=public_url)
    logger.info(f"Servidor FastMCP unificado activo en http://{host}:{effective_port}/mcp y /sse")
    uvicorn.run(app, host=host, port=effective_port, log_level="warning")


# ==============================================================================
# PUNTO DE ENTRADA PRINCIPAL
# ==============================================================================

if __name__ == "__main__":
    default_port = int(os.environ.get("PORT", "8000"))
    default_transport = os.environ.get("MCP_TRANSPORT", "sse")

    parser = argparse.ArgumentParser(description="TIDAL FastMCP Server - Suite Completa")
    parser.add_argument(
        "--transport",
        default=default_transport,
        choices=["sse", "streamable-http", "stdio"],
        help=f"Modo de transporte (default: {default_transport})",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Host a escuchar (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help=f"Puerto a escuchar (default: {default_port} desde variable PORT)",
    )
    parser.add_argument(
        "--public-url",
        default="",
        help="URL pública HTTPS asignada por el túnel o entorno de nube",
    )
    args = parser.parse_args()

    if args.transport == "stdio":
        logger.info("Iniciando servidor MCP de TIDAL a través de transporte stdio...")
        mcp.run(transport="stdio")
    elif args.transport == "sse":
        logger.info(f"Iniciando servidor FastMCP SSE en {args.host}:{args.port}/sse...")
        run_sse(host=args.host, port=args.port)
    else:
        logger.info(f"Iniciando servidor FastMCP StreamableHTTP en {args.host}:{args.port}/mcp...")
        run_streamable_http(host=args.host, port=args.port, public_url=args.public_url)
