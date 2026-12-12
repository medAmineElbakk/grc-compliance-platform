# Image de base Python
FROM python:3.12-slim

# Configuration de Python
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Répertoire de travail
WORKDIR /app

# Installation des dépendances
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Création d'un utilisateur non-root
RUN useradd --create-home appuser

# Copier le code source
COPY --chown=appuser:appuser . .

# Exécution sans privilèges root
USER appuser

# Port Streamlit
EXPOSE 8501

# Démarrer le dashboard
CMD ["streamlit", "run", "dashboard.py", "--server.address=0.0.0.0", "--server.port=8501"]