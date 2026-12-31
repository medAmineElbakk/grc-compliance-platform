# Image de base contenant Python
FROM python:3.12-slim

# Configuration de Python
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Répertoire de travail dans le container
WORKDIR /app

# Copier et installer les dépendances
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Créer un utilisateur non-root
RUN useradd --create-home appuser

# Copier le code source
COPY --chown=appuser:appuser . .

# Exécuter l'application sans privilèges root
USER appuser

# Port de l'API
EXPOSE 8000

# Appliquer les migrations de la base puis démarrer l'API
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn main:app --host 0.0.0.0 --port 8000"]