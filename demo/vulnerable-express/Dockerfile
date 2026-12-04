# Deliberately insecure Dockerfile for FlawX tests.
FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
# FX-CT-003: secrets baked into the image (fake demo values).
ENV JWT_SECRET=flawx-demo-fake-jwt-secret
ARG NPM_TOKEN=flawx-demo-fake-npm-token
EXPOSE 3000
CMD ["node", "server.js"]
