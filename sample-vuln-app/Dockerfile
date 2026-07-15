# IaC Demo — intentionally misconfigured Dockerfile.
# DO NOT use this in production.

# CKV_DOCKER_7: No image digest pinned — mutable tag allows supply-chain attack
# CKV_DOCKER_3: Old base image with known CVEs
FROM python:3.6

# CKV_DOCKER_3: Running as root (no USER instruction anywhere)
WORKDIR /app

# CWE-798 / CKV_DOCKER_6: Hardcoded secrets baked into image layers
ENV DB_PASSWORD=admin123
ENV SECRET_KEY=hardcoded-jwt-secret-do-not-use
ENV AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# CKV_DOCKER_9: apt-get upgrade — makes builds non-reproducible
RUN apt-get update && apt-get upgrade -y && apt-get install -y \
    curl \
    wget \
    netcat \
    openssh-server \
    sudo

COPY requirements.txt .

# CKV_DOCKER_2: pip install with --trusted-host disables TLS verification
RUN pip install --trusted-host pypi.org --trusted-host files.pythonhosted.org -r requirements.txt

COPY . .

# CKV_DOCKER_4: ADD used instead of COPY (can pull remote URLs or auto-extract)
ADD https://example.com/config.tar.gz /app/config/

# CKV_DOCKER_2: No HEALTHCHECK defined
# CKV_DOCKER_5: Unnecessary port exposed (SSH inside app container)
EXPOSE 8080
EXPOSE 22
EXPOSE 3306

# Create a non-root user and switch to it
RUN useradd -m -u 10001 appuser && chown -R appuser:appuser /app
USER appuser

CMD ["python", "app/api.py"]