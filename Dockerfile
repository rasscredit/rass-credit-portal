FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm install --omit=dev

COPY . .

ENV NODE_ENV=production
ENV DATA_DIR=/var/data
RUN mkdir -p /var/data

EXPOSE 3000
CMD ["npm", "start"]
