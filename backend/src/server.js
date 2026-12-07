import app from './app.js';
import { env } from './config/env.js';
import { connectDatabase } from './config/db.js';
import { logger } from './utils/logger.js';

async function startServer() {
  const server = app.listen(env.port, () => {
    logger.info(
      `ScamLens AI backend listening on http://localhost:${env.port} (${env.nodeEnv})`
    );
  });

  // Connect asynchronously so API health and dev startup are never blocked
  await connectDatabase();

  const shutdown = (signal) => {
    logger.info(`Received ${signal}. Shutting down gracefully...`);
    server.close(() => {
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

startServer();
