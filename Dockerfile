# FORENSIX — Digital Forensics Management System
FROM python:3.12-slim


WORKDIR /app

# Pillow 13.0.0 ships a cp312 manylinux wheel, so no apt build
# dependencies (libjpeg-dev / zlib1g-dev) are needed.
COPY requirements.txt .
# Dependencies install OFFLINE from a vendored wheelhouse (vendor/*.whl),
# built on the host with `python3 -m pip wheel -w vendor -r requirements.txt`.
# Why offline: this VM cannot give build containers a network — dockerd
# runs --bridge=none (the VM has no NET_ADMIN, so no bridge and no
# --network host), so pip inside a build cannot reach PyPI. The wheelhouse
# is built by the Jenkins Test stage (and by hand before `docker build`);
# it is git-ignored and never committed. Same packages, same versions —
# only the download step moves out of the image build.
COPY vendor/ /tmp/vendor/
RUN pip install --no-cache-dir --no-index --find-links=/tmp/vendor -r requirements.txt

COPY app.py schema.sql seed.py migrate.py README.md ./
COPY templates/ ./templates/
COPY static/ ./static/
RUN mkdir -p /app/uploads

# The app reads FORENSICS_SECRET_KEY from the environment; if unset it
# generates one and persists it in .secret_key next to app.py (ephemeral
# inside the container unless a volume is mounted — set the variable for
# stable sessions across restarts).
ENV PYTHONUNBUFFERED=1

EXPOSE 5007

# NOTE: the app only creates its SQLite tables in init_db(), which runs
# under `python3 app.py` (__main__) — NOT under gunicorn. A fresh
# container therefore has no forensics.db until you seed it once:
#   docker exec <container> python3 seed.py
# (see "Run with Docker" in README.md). The image deliberately ships
# without a database file; seed.py recreates it from schema.sql.
CMD ["gunicorn", "--bind", "0.0.0.0:5007", "--workers", "1", "app:app"]
