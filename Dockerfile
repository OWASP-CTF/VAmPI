# A03/A08: the base image is pinned by digest, so rebuilding this commit cannot
# silently pull different bytes under the same moving `3.11-alpine` tag.
FROM python:3.11-alpine@sha256:25976e9d34a0fab1f278cae931f34c8303d97bf0c0d7f85b6b4dcf641d7702a4 AS builder
# g++ is needed to compile pyrsistent; bash and nano were only ever there for
# poking around inside the image.
RUN apk --no-cache add g++
COPY ./requirements.txt /vampi/requirements.txt
WORKDIR /vampi
RUN pip install --no-cache-dir -r requirements.txt

# Build a fresh container, copying across files & compiled parts
FROM python:3.11-alpine@sha256:25976e9d34a0fab1f278cae931f34c8303d97bf0c0d7f85b6b4dcf641d7702a4
COPY . /vampi
WORKDIR /vampi
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /usr/local/bin /usr/local/bin
ENV vulnerable=1
ENV tokentimetolive=60

# A02: drop root. `database/` stays writable because GET /createdb rebuilds the
# SQLite file at runtime; nothing else in the image needs to be.
RUN adduser -D -H -u 10001 vampi && chown -R vampi:vampi /vampi/database
USER vampi

ENTRYPOINT ["python"]
CMD ["app.py"]
