# Intentionally misconfigured Dockerfile for IaC scanning demo
FROM python:3.8

# CKV_DOCKER_2: No healthcheck defined
# CKV_DOCKER_3: Running as root (no USER instruction)
# CKV_DOCKER_7: Not using specific image digest

WORKDIR /app

# Hardcoded secret in ENV
ENV DB_PASSWORD=admin123
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# CKV_DOCKER_4: Using ADD instead of COPY for non-archive
ADD app/ /app/

EXPOSE 8080
EXPOSE 22

RUN useradd -m -u 1000 appuser
USER appuser

CMD ["python", "app/main.py"]