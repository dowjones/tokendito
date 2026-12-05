FROM python:3-alpine AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1
ENV PIP_ROOT_USER_ACTION=ignore

# Install pip requirements first, so this layer is cached until requirements.txt changes
COPY requirements.txt /app/requirements.txt
RUN python3 -m pip install --no-cache-dir --target=/deps -r /app/requirements.txt

FROM alpine:latest

# Keeps Python from generating .pyc files in the container
ENV PYTHONDONTWRITEBYTECODE=1

# Turns off buffering for easier container logging
ENV PYTHONUNBUFFERED=1

ENV PYTHONPATH=/deps

# Install Python, bring in the dependencies, and shrink everything in a single layer:
# - prune stdlib parts a CLI never uses
# - ship only .pyc files (compiled by this image's Python, so the magic number always matches)
RUN --mount=type=bind,from=builder,source=/deps,target=/src-deps \
    apk add --no-cache python3 && \
    cp -r /src-deps /deps && \
    cd /usr/lib/python3* && \
    rm -rf ensurepip idlelib pydoc_data test tkinter turtledemo turtle.py lib2to3 \
           config-* site-packages/* sqlite3 unittest \
           lib-dynload/_sqlite3* lib-dynload/_tkinter* lib-dynload/_curses* \
           lib-dynload/_dbm* lib-dynload/_gdbm* && \
    find /usr/lib/python3* /deps -name __pycache__ -prune -exec rm -rf {} + && \
    python3 -OO -m compileall -q -b /usr/lib/python3* /deps && \
    find /usr/lib/python3* /deps -name '*.py' -delete && \
    find /usr/lib/python3* /deps -name __pycache__ -prune -exec rm -rf {} + && \
    rm -f /usr/bin/pydoc* /usr/bin/idle* /usr/lib/libsqlite3.so* && \
    rm -rf /usr/include /usr/share/man

# Copy the application code last, so code changes do not invalidate the layers above
COPY src/tokendito/ /app/src/tokendito/
COPY LICENSE.txt /app/

WORKDIR /app

# Creates a non-root user with an explicit UID and adds permission to access the /app folder
RUN adduser -D -u 5678 -h /app -H tokendito && \
    chown -R tokendito:tokendito /app

USER tokendito

ENTRYPOINT ["python3", "src/tokendito/tokendito.py"]
