# Built inside the Guest by trust_test.go with a plain `docker build`, no
# flags: every RUN step below reaches an Inspect host through the boxe egress
# gateway and trusts its MITM root only because boxe-runc gives the step the
# Guest's trust bundle and variables.
FROM alpine:3.22
RUN apk add --no-cache curl py3-pip
RUN curl -fsS -o /dev/null -w 'curl in RUN: %{http_code}\n' https://example.com/
RUN pip install -q --break-system-packages --no-cache-dir six==1.17.0 && python3 -c 'import six; print("pip in RUN:", six.__version__)'
