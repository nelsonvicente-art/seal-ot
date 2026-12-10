FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE NOTICE ./
COPY seal_ot ./seal_ot
RUN pip install --no-cache-dir .
COPY site ./site
RUN useradd --system --uid 10001 sealot && mkdir /data && chown sealot /data
USER sealot
ARG SEAL_OT_COMMIT=unknown
ENV PYTHONUNBUFFERED=1 SEAL_OT_COMMIT=$SEAL_OT_COMMIT
