import { GoogleGenAI } from '@google/genai';
import Groq from 'groq-sdk';
import { env } from './env.js';

export function createGeminiClient() {
  if (!env.geminiApiKey) return null;
  return new GoogleGenAI({ apiKey: env.geminiApiKey });
}

export function createGroqClient() {
  if (!env.groqApiKey) return null;
  return new Groq({ apiKey: env.groqApiKey });
}

export function getAiProviderStatus() {
  return {
    gemini: Boolean(env.geminiApiKey),
    groq: Boolean(env.groqApiKey),
  };
}
