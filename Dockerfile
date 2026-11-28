# Shield image: Bun runtime, no build step, no dependencies to install.
FROM oven/bun:1
WORKDIR /app
COPY shield ./shield
COPY dashboard ./dashboard
COPY package.json ./
ENV SHIELD_PORT=8080 DASHBOARD_PORT=8000 DB_PATH=/data/shield.db MODEL_PATH=/data/model.json LOG_DIR=/data/logs
VOLUME /data
EXPOSE 8080 8000
USER bun
CMD ["bun", "shield/src/index.js"]
