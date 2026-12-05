# Built inside the Guest by trust_test.go with a plain `docker build`, no
# flags: the curl and pip RUN steps reach an Inspect host through the boxe
# egress gateway and trust its MITM root only because boxe-runc gives the
# step the Guest's trust bundle and variables.
#
# A glibc base: musl's resolver (Alpine's) fails a whole lookup when the
# AAAA query gets SERVFAIL, as some resolvers answer for CDN names, while
# glibc uses the A answer.
FROM python:3.13-slim
# apt fetches Debian's signed packages over cleartext HTTP.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl >/dev/null
RUN curl -fsS -o /dev/null -w 'curl in RUN: %{http_code}\n' https://example.com/
RUN pip install -q --no-cache-dir six==1.17.0 && python3 -c 'import six; print("pip in RUN:", six.__version__)'
