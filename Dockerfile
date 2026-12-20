FROM python:3.11-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MIRAGE_AI_MODE=mock

COPY requirements-cloud.txt .
RUN pip install --no-cache-dir -r requirements-cloud.txt

COPY . .

EXPOSE 8000
CMD ["sh", "-c", "python -m dashboard --host 0.0.0.0 --port ${PORT:-8000} --frontend-dist frontend/dist"]
