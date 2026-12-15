# RootkitDetector development and test image.
# Host-kernel inspection still requires an explicitly configured, trusted host
# integration; this unprivileged image does not claim to inspect the host kernel.
FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="RootkitDetector"

ARG UID=10001
ARG GID=10001

RUN groupadd --gid "${GID}" analyst \
    && useradd --uid "${UID}" --gid "${GID}" --create-home \
       --shell /usr/sbin/nologin analyst \
    && install -d -o "${UID}" -g "${GID}" /workspace

WORKDIR /workspace
COPY --chown=analyst:analyst . /workspace/

RUN python -m compileall -q /workspace

USER analyst
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/workspace

CMD ["python3", "-c", "print('RootkitDetector development image ready. Run: python3 rootkit_detector.py --help')"]
