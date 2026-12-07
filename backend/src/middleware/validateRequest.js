import { ZodError } from 'zod';
import { ApiError } from '../utils/ApiError.js';

/**
 * Validates req.body, req.query, and req.params against Zod schemas.
 */
export function validateRequest({ body, query, params } = {}) {
  return (req, _res, next) => {
    try {
      if (body) {
        req.body = body.parse(req.body);
      }
      if (query) {
        req.query = query.parse(req.query);
      }
      if (params) {
        req.params = params.parse(req.params);
      }
      return next();
    } catch (err) {
      if (err instanceof ZodError) {
        const formattedErrors = err.errors.map((issue) => ({
          field: issue.path.join('.') || 'request',
          message: issue.message,
        }));
        return next(
          new ApiError(400, 'Request validation failed', formattedErrors)
        );
      }
      return next(err);
    }
  };
}
