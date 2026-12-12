from fastapi import FastAPI

# Initialisation de l'API
app = FastAPI(
    title="GRC Platform API",
    description="Automated Governance, Risk and Compliance Platform",
    version="0.1.0"
)


# Route principale
@app.get("/")
def root():
    return {
        "message": "GRC Platform API"
    }


# Vérification de l'état du service
@app.get("/health")
def health_check():
    return {
        "service": "grc-backend",
        "status": "healthy"
    }