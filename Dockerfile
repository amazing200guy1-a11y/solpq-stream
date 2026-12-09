FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cpp_engine ./cpp_engine
RUN g++ -O3 -std=c++17 cpp_engine/main.cpp -o cpp_engine/solpq_opt

COPY backend ./backend
COPY frontend ./frontend

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
