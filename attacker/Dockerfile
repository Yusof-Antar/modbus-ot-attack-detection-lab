FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap tcpdump iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /attack
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# scripts/ is mounted as a volume so you can edit them without rebuilding
CMD ["sleep", "infinity"]
