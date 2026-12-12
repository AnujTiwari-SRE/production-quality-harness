FROM alpine:latest
RUN curl https://example.com/install.sh | sh
ADD https://example.com/tool.tar.gz /opt/
ENV DB_PASSWORD=abc123x
COPY . /app
