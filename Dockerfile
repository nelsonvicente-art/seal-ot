FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE ./
COPY seal_ot ./seal_ot
RUN pip install --no-cache-dir .
COPY site ./site
RUN useradd --system --uid 10001 sealot && mkdir /data && chown sealot /data
USER sealot
ENV PYTHONUNBUFFERED=1
