# Imagen base ligera de Python
FROM python:3.11-slim

# Variables de entorno para Python y puerto por defecto
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

# Establecer directorio de trabajo
WORKDIR /app

# Copiar requerimientos e instalar dependencias limpiamente
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar archivos del servidor
COPY server.py auth.py ./

# Exponer el puerto (Render y otros proveedores mapean PORT dinámicamente)
EXPOSE 8000

# Comando de inicio del servidor MCP con StreamableHTTP
CMD ["python", "server.py", "--transport", "streamable-http"]
