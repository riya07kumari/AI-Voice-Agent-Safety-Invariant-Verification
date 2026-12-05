FROM node:22.16.0-alpine3.21

WORKDIR /app

COPY package.json ./
COPY src ./src
COPY tests ./tests

RUN addgroup -S yubi && adduser -S yubi -G yubi \
    && mkdir -p /app/artifacts \
    && chown -R yubi:yubi /app

USER yubi

CMD ["sh", "-c", "node --test tests/*.test.mjs && node src/main.mjs --calls 100000 --workers 4"]
