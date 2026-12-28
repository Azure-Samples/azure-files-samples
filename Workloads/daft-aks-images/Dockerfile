FROM python:3.12-slim-bookworm
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt && python -m pip check
COPY smoke.py jobs.py ./
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp DAFT_PROGRESS_BAR=0
USER 1000:1000
ENTRYPOINT ["python", "/app/jobs.py"]
