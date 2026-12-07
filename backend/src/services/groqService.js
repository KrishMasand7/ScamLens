import { createGroqClient } from '../config/ai.js';
import { env } from '../config/env.js';

export function isGroqConfigured() {
  return Boolean(env.groqApiKey);
}

export function getGroqClient() {
  return createGroqClient();
}
