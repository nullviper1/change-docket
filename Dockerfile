FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DOCKET_DB_PATH=/data/service.db
WORKDIR /service
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && mkdir /data && chown 10001:10001 /data && chmod 0700 /data
COPY app/ app/
COPY engine/ engine/
COPY schemas/oscal_assessment-results_schema.json schemas/
COPY schemas/NIST-LICENSE.md schemas/
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=4s --start-period=10s CMD ["python","-c","import http.client as h; c=h.HTTPConnection('127.0.0.1',8000,timeout=2); c.request('GET','/healthz'); exit(c.getresponse().status!=200)"]
CMD ["uvicorn","app.main:build_default_app","--factory","--host","0.0.0.0","--port","8000","--no-access-log"]
