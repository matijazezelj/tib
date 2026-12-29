FROM python:3.15-alpine

ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./

# A new volume takes over the owner of /data. For a volume from before TIB ran without root, see
# tib-data-owner in docker-compose.yml.
RUN adduser -D -H -u 10001 tib && install -d -o tib -g tib /data
USER 10001:10001

CMD ["python", "collector.py"]
