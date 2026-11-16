FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml ./
COPY passkeyhub_service ./passkeyhub_service
RUN pip install --no-cache-dir .

# Settings come from the environment (see .env.example). In production mount
# the signing key and set PASSKEYHUB_ENV=production.
ENV PASSKEYHUB_ENV=production \
    PASSKEYHUB_SIGNING_KEY_FILE=/run/secrets/passkeyhub-signing-key.pem

EXPOSE 8100
RUN useradd --create-home passkeyhub
USER passkeyhub
CMD ["uvicorn", "passkeyhub_service.api:app", "--host", "0.0.0.0", "--port", "8100"]
