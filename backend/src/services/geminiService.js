import { createGeminiClient } from '../config/ai.js';
import { env } from '../config/env.js';

export function isGeminiConfigured() {
  return Boolean(env.geminiApiKey);
}

export function getGeminiClient() {
  return createGeminiClient();
}
