FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY hmi/hmi.py .
CMD ["python", "-u", "hmi.py"]
