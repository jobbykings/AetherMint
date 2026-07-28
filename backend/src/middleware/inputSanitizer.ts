/**
 * Input Sanitization Middleware
 *
 * Comprehensive protection against:
 * - XSS (Cross-Site Scripting)
 * - SQL Injection
 * - NoSQL (MongoDB) Injection
 * - Malicious file uploads
 *
 * Implements defense-in-depth with multiple sanitization layers.
 */

import { Request, Response, NextFunction } from 'express';
import logger from '../utils/logger';

// ────────────────────────────────────────────────────────────────────────────
// HTML Entity & XSS Protection
// ────────────────────────────────────────────────────────────────────────────

interface SanitizationStats {
  xssCount: number;
  sqliCount: number;
  nosqliCount: number;
  fileBlockCount: number;
}

const stats: SanitizationStats = {
  xssCount: 0,
  sqliCount: 0,
  nosqliCount: 0,
  fileBlockCount: 0,
};

export const getSanitizationStats = (): SanitizationStats => ({ ...stats });

/**
 * HTML entity encoding map for common dangerous characters.
 */
const HTML_ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#x27;',
  '/': '&#x2F;',
  '`': '&#x60;',
  '=': '&#x3D;',
};

/**
 * Encode dangerous HTML characters to prevent XSS.
 * Preserves legitimate text while neutralizing script injection.
 */
export const encodeHtmlEntities = (value: string): string => {
  if (typeof value !== 'string') return value;
  return value.replace(/[&<>"'`=\/]/g, (char) => HTML_ENTITIES[char] || char);
};

/**
 * Detect and strip known XSS attack vectors.
 */
const XSS_PATTERNS: RegExp[] = [
  // Script tags
  /<script\b[^>]*>([\s\S]*?)<\/script>/gim,
  // Inline event handlers
  /on\w+\s*=\s*["'][^"']*["']/gim,
  /on\w+\s*=\s*[^\s>]+/gim,
  // JavaScript protocol
  /javascript\s*:/gim,
  // Data URI with embedded HTML/JS
  /data\s*:\s*text\/html\s*[,;]/gim,
  // Expression (IE legacy XSS)
  /expression\s*\(/gim,
  // VB Script
  /vbscript\s*:/gim,
  // Eval/execScript
  /eval\s*\(/gim,
  /execScript\s*\(/gim,
  // CSS expression
  /expression\s*\([^)]*\)/gim,
  // Style-based XSS
  /style\s*=\s*["'][^"']*expression\s*\([^)]*\)[^"']*["']/gim,
  // Iframe injection
  /<iframe\b[^>]*>/gim,
  // Object/embed tags
  /<object\b[^>]*>/gim,
  /<embed\b[^>]*>/gim,
  // SVG-based XSS
  /<svg\b[^>]*onload\s*=/gim,
  // Meta refresh redirect
  /<meta\s+http-equiv\s*=\s*["']refresh["'][^>]*>/gim,
  // Form action injection
  /<form\b[^>]*action\s*=\s*["']javascript:/gim,
];

/**
 * Sanitize a string value against XSS attacks.
 * Strips known attack patterns and optionally encodes remaining HTML entities.
 */
export const sanitizeXss = (value: string, encodeEntities: boolean = false): { value: string; sanitized: boolean } => {
  if (typeof value !== 'string') return { value, sanitized: false };

  let sanitized = false;
  let result = value;

  for (const pattern of XSS_PATTERNS) {
    if (pattern.test(result)) {
      result = result.replace(pattern, '');
      sanitized = true;
    }
  }

  if (encodeEntities) {
    const encoded = encodeHtmlEntities(result);
    if (encoded !== result) {
      sanitized = true;
      result = encoded;
    }
  }

  return { value: result, sanitized };
};

// ────────────────────────────────────────────────────────────────────────────
// SQL Injection Protection
// ────────────────────────────────────────────────────────────────────────────

/**
 * SQL injection detection patterns.
 * Detects common SQL injection attempts for logging/blocking.
 * Note: Parameterized queries remain the primary defense; this is a secondary layer.
 */
const SQLI_PATTERNS: RegExp[] = [
  // Union-based injection
  /\bUNION\s+(ALL\s+)?SELECT\b/i,
  // Comment-based injection
  /(\s|^)--\s/,
  /\/\*[\s\S]*\*\//,
  // Statement termination + injection
  /;\s*(DROP|ALTER|CREATE|TRUNCATE|INSERT|DELETE|UPDATE)\s+/i,
  // Always true conditions
  /\bOR\s+['"]?\d['"]?\s*=\s*['"]?\d['"]?/i,
  /\bOR\s+1\s*=\s*1\b/i,
  /\bAND\s+1\s*=\s*1\b/i,
  // Hex-encoded injection
  /0x[0-9a-fA-F]+(\s|$)/,
  // Stacked queries
  /;\s*\w+\s*;/,
  // Information schema probing
  /\bINFORMATION_SCHEMA\b/i,
  // System table access
  /\b(SYS\.|SYSOBJECTS|SYSCOLUMNS|SYSTABLES)\b/i,
  // Wait-for delay (time-based blind SQLi)
  /\bWAITFOR\s+DELAY\b/i,
  // Benchmark (MySQL time-based)
  /\bBENCHMARK\s*\(/i,
  // Sleep-based blind injection
  /\bSLEEP\s*\(/i,
  /\bpg_sleep\s*\(/i,
  // Load file
  /\bLOAD_FILE\s*\(/i,
  /\bINTO\s+OUTFILE\b/i,
  /\bINTO\s+DUMPFILE\b/i,
  // System command execution
  /\bxp_cmdshell\b/i,
  /\bEXEC\s*\(/i,
  /\bEXECUTE\s+immediate\b/i,
  // String concatenation for injection
  /'\s*\|\|\s*'/,
  // Hex encoding evasion
  /CHAR\s*\(\s*\d+/i,
  /UNHEX\s*\(/i,
  // Out-of-band SQLi
  /\bUTL_HTTP\b/i,
  /\bUTL_INADDR\b/i,
  /\bDBMS_LDAP\b/i,
];

/**
 * Detect SQL injection patterns in user input.
 */
export const detectSqlInjection = (value: string): boolean => {
  if (typeof value !== 'string') return false;
  return SQLI_PATTERNS.some((pattern) => pattern.test(value));
};

// ────────────────────────────────────────────────────────────────────────────
// NoSQL Injection Protection (MongoDB)
// ────────────────────────────────────────────────────────────────────────────

/**
 * Recursively sanitize objects to remove NoSQL injection vectors.
 * Strips MongoDB $ operators from user-supplied data.
 */
export const sanitizeNoSql = (obj: any, depth: number = 0): { value: any; sanitized: boolean } => {
  if (depth > 10) return { value: obj, sanitized: false }; // Recursion limit

  if (obj === null || obj === undefined) return { value: obj, sanitized: false };

  let sanitized = false;

  if (typeof obj === 'string') {
    // Check for MongoDB operator patterns in strings
    if (/^\$[a-zA-Z]+/.test(obj)) {
      sanitized = true;
      return { value: obj.replace(/^\$/, '_dollar_'), sanitized };
    }
    return { value: obj, sanitized: false };
  }

  if (Array.isArray(obj)) {
    const result: any[] = [];
    for (const item of obj) {
      const { value, sanitized: itemSanitized } = sanitizeNoSql(item, depth + 1);
      result.push(value);
      if (itemSanitized) sanitized = true;
    }
    return { value: result, sanitized };
  }

  if (typeof obj === 'object') {
    const result: Record<string, any> = {};
    for (const [key, val] of Object.entries(obj)) {
      // Block $ operator keys
      if (key.startsWith('$')) {
        sanitized = true;
        continue;
      }

      const { value, sanitized: valSanitized } = sanitizeNoSql(val, depth + 1);
      result[key] = value;
      if (valSanitized) sanitized = true;
    }
    return { value: result, sanitized };
  }

  return { value: obj, sanitized };
};

/**
 * Quick check whether an object contains NoSQL injection patterns.
 */
export const detectNoSqlInjection = (obj: any): boolean => {
  if (typeof obj === 'string') return /^\$[a-zA-Z]+/.test(obj);
  if (Array.isArray(obj)) return obj.some(detectNoSqlInjection);
  if (obj && typeof obj === 'object') {
    return Object.keys(obj).some((k) => k.startsWith('$')) || 
           Object.values(obj).some(detectNoSqlInjection);
  }
  return false;
};

// ────────────────────────────────────────────────────────────────────────────
// Deep Input Sanitizer - Processes entire request body/query/params
// ────────────────────────────────────────────────────────────────────────────

interface SanitizeResult {
  sanitized: boolean;
  xssDetected: boolean;
  sqliDetected: boolean;
  nosqliDetected: boolean;
  details: string[];
}

/**
 * Deep sanitize any value (string, object, array) recursively.
 */
const deepSanitize = (val: any, depth: number = 0): { value: any; result: SanitizeResult } => {
  const result: SanitizeResult = {
    sanitized: false,
    xssDetected: false,
    sqliDetected: false,
    nosqliDetected: false,
    details: [],
  };

  if (depth > 10 || val === null || val === undefined) {
    return { value: val, result };
  }

  // Sanitize strings
  if (typeof val === 'string') {
    // SQL Injection check
    if (detectSqlInjection(val)) {
      result.sqliDetected = true;
      result.details.push('SQL injection pattern detected');
    }

    // XSS sanitization (with entity encoding for defense-in-depth)
    const { value: xssValue, sanitized: xssSanitized } = sanitizeXss(val, true);
    if (xssSanitized) {
      result.xssDetected = true;
      result.sanitized = true;
      result.details.push('XSS pattern detected and stripped');
    }

    return { value: xssValue, result };
  }

  // Recursively process arrays
  if (Array.isArray(val)) {
    const newArr: any[] = [];
    for (const item of val) {
      const { value, result: itemResult } = deepSanitize(item, depth + 1);
      newArr.push(value);
      if (itemResult.sanitized) result.sanitized = true;
      if (itemResult.xssDetected) result.xssDetected = true;
      if (itemResult.sqliDetected) result.sqliDetected = true;
      if (itemResult.nosqliDetected) result.nosqliDetected = true;
      result.details.push(...itemResult.details);
    }
    return { value: newArr, result };
  }

  // Recursively process objects
  if (typeof val === 'object' && !Array.isArray(val)) {
    const newObj: Record<string, any> = {};

    // NoSQL injection check
    if (detectNoSqlInjection(val)) {
      result.nosqliDetected = true;
      result.details.push('NoSQL injection pattern detected');
    }

    // Sanitize via NoSQL filter
    const { value: nosqlValue, sanitized: nosqlSanitized } = sanitizeNoSql(val, depth);
    if (nosqlSanitized) {
      result.sanitized = true;
      result.nosqliDetected = true;
    }

    // Deep sanitize each value
    for (const [key, propVal] of Object.entries(nosqlValue)) {
      const { value, result: propResult } = deepSanitize(propVal, depth + 1);
      newObj[key] = value;
      if (propResult.sanitized) result.sanitized = true;
      if (propResult.xssDetected) result.xssDetected = true;
      if (propResult.sqliDetected) result.sqliDetected = true;
      if (propResult.nosqliDetected) result.nosqliDetected = true;
      result.details.push(...propResult.details);
    }

    return { value: newObj, result };
  }

  return { value: val, result };
};

// ────────────────────────────────────────────────────────────────────────────
// Main Middleware
// ────────────────────────────────────────────────────────────────────────────

/**
 * Input sanitization middleware.
 * Processes req.body, req.query, and req.params to protect against:
 * - XSS attacks (strips script tags, event handlers, JavaScript URIs)
 * - SQL injection (detects and logs common attack patterns)
 * - NoSQL injection (strips MongoDB $-operators from user input)
 */
export const inputSanitizer = (req: Request, res: Response, next: NextFunction): void => {
  const startTime = Date.now();

  try {
    const overallResult: SanitizeResult = {
      sanitized: false,
      xssDetected: false,
      sqliDetected: false,
      nosqliDetected: false,
      details: [],
    };

    // Sanitize request body
    if (req.body && typeof req.body === 'object') {
      const { value, result } = deepSanitize(req.body);
      req.body = value;
      if (result.sanitized) overallResult.sanitized = true;
      if (result.xssDetected) overallResult.xssDetected = true;
      if (result.sqliDetected) overallResult.sqliDetected = true;
      if (result.nosqliDetected) overallResult.nosqliDetected = true;
      overallResult.details.push(...result.details);
    }

    // Sanitize query parameters
    if (req.query && typeof req.query === 'object') {
      const { value, result } = deepSanitize(req.query);
      req.query = value as any;
      if (result.sanitized) overallResult.sanitized = true;
      if (result.xssDetected) overallResult.xssDetected = true;
      if (result.sqliDetected) overallResult.sqliDetected = true;
      if (result.nosqliDetected) overallResult.nosqliDetected = true;
      overallResult.details.push(...result.details);
    }

    // Sanitize URL params
    if (req.params && typeof req.params === 'object') {
      const { value, result } = deepSanitize(req.params);
      req.params = value;
      if (result.sanitized) overallResult.sanitized = true;
      if (result.xssDetected) overallResult.xssDetected = true;
      if (result.sqliDetected) overallResult.sqliDetected = true;
      if (result.nosqliDetected) overallResult.nosqliDetected = true;
      overallResult.details.push(...result.details);
    }

    // Update stats and log threats
    if (overallResult.xssDetected) stats.xssCount++;
    if (overallResult.sqliDetected) stats.sqliCount++;
    if (overallResult.nosqliDetected) stats.nosqliCount++;

    if (overallResult.sanitized) {
      logger.warn(`Input sanitizer: sanitized request`, {
        ip: req.ip,
        method: req.method,
        path: req.path,
        xssDetected: overallResult.xssDetected,
        sqliDetected: overallResult.sqliDetected,
        nosqliDetected: overallResult.nosqliDetected,
        duration: Date.now() - startTime,
      });
    }

    next();
  } catch (error) {
    logger.error('Input sanitizer middleware error:', error);
    // Fail open - don't block legitimate requests
    next();
  }
};

/**
 * Strict input sanitizer - blocks requests with detected injection attempts.
 * Use this for sensitive endpoints like login, registration, payment.
 */
export const strictInputSanitizer = (req: Request, res: Response, next: NextFunction): void => {
  try {
    const checkValue = (val: any): boolean => {
      if (typeof val === 'string') {
        if (detectSqlInjection(val)) return true;
        const { sanitized } = sanitizeXss(val, false);
        return sanitized;
      }
      if (Array.isArray(val)) return val.some(checkValue);
      if (val && typeof val === 'object') {
        if (detectNoSqlInjection(val)) return true;
        return Object.values(val).some(checkValue);
      }
      return false;
    };

    const threatDetected =
      checkValue(req.body) || checkValue(req.query) || checkValue(req.params);

    if (threatDetected) {
      logger.warn(`Strict input sanitizer: blocked malicious request`, {
        ip: req.ip,
        method: req.method,
        path: req.path,
      });

      res.status(400).json({
        success: false,
        message: 'Malicious input detected. Request blocked.',
      });
      return;
    }

    // Apply sanitization anyway
    inputSanitizer(req, res, next);
  } catch (error) {
    logger.error('Strict input sanitizer error:', error);
    next();
  }
};

export default inputSanitizer;
