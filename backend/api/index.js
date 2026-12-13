import app from '../src/app.js';
import { connectDatabase, getDatabaseStatus } from '../src/config/db.js';

// Vercel runs this as a serverless function, so connect to MongoDB on demand
// (and reuse the connection between requests) instead of in server.js.
export default async function handler(req, res) {
  if (getDatabaseStatus() !== 'connected') {
    await connectDatabase();
  }
  return app(req, res);
}
