import { createHmac, timingSafeEqual } from 'crypto';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** Supported webhook provider presets. */
export type WebhookProvider = 'stripe' | 'github' | 'slack' | 'shopify' | 'custom';

/** Algorithm used for HMAC signing. */
export type HmacAlgorithm = 'sha256' | 'sha1' | 'sha512';

/** Options for constructing a WebhookSigner. */
export interface WebhookSignerOptions {
  /** Shared secret used for signing and verification. */
  secret: string;
  /** HMAC algorithm (default: 'sha256'). */
  algorithm?: HmacAlgorithm;
  /** Provider preset – overrides algorithm and signature format. */
  provider?: WebhookProvider;
  /** Maximum allowed age in milliseconds for timestamp-based signatures (default: 300000 / 5 min). */
  toleranceMs?: number;
  /** Custom header name to read the signature from (overrides provider default). */
  signatureHeader?: string;
}

/** Result of a signature verification. */
export interface VerifyResult {
  /** Whether the signature is valid. */
  valid: boolean;
  /** Human-readable reason when invalid. */
  reason?: string;
}

// ---------------------------------------------------------------------------
// Provider defaults
// ---------------------------------------------------------------------------

interface ProviderConfig {
  algorithm: HmacAlgorithm;
  signatureHeader: string;
  timestamped: boolean;
}

const PROVIDER_DEFAULTS: Record<Exclude<WebhookProvider, 'custom'>, ProviderConfig> = {
  stripe: { algorithm: 'sha256', signatureHeader: 'stripe-signature', timestamped: true },
  github: { algorithm: 'sha1', signatureHeader: 'x-hub-signature-256', timestamped: false },
  slack: { algorithm: 'sha256', signatureHeader: 'x-slack-signature', timestamped: true },
  shopify: { algorithm: 'sha256', signatureHeader: 'x-shopify-hmac-sha256', timestamped: false },
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function constantTimeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Still perform a comparison to avoid leaking length via timing
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function computeHmac(algorithm: HmacAlgorithm, secret: string, payload: string): string {
  return createHmac(algorithm, secret).update(payload, 'utf8').digest('hex');
}

function extractStripeSignatureParts(headerValue: string): { timestamp: string; signatures: string[] } | null {
  const parts = headerValue.split(',');
  let timestamp = '';
  const signatures: string[] = [];
  for (const part of parts) {
    const [key, ...rest] = part.split('=');
    const value = rest.join('=');
    if (key.trim() === 't') {
      timestamp = value.trim();
    } else if (key.trim() === 'v1') {
      signatures.push(value.trim());
    }
  }
  if (!timestamp || signatures.length === 0) return null;
  return { timestamp, signatures };
}

// ---------------------------------------------------------------------------
// WebhookSigner class
// ---------------------------------------------------------------------------

/**
 * Utility class for generating and verifying HMAC webhook signatures
 * with timing-safe comparison and multi-provider support.
 */
export class WebhookSigner {
  private readonly secret: string;
  private readonly algorithm: HmacAlgorithm;
  private readonly provider: WebhookProvider;
  private readonly toleranceMs: number;
  private readonly signatureHeader: string;

  constructor(options: WebhookSignerOptions) {
    if (!options.secret) {
      throw new Error('A non-empty secret is required');
    }
    this.secret = options.secret;
    this.provider = options.provider ?? 'custom';
    this.toleranceMs = options.toleranceMs ?? 300_000;

    const defaults = PROVIDER_DEFAULTS[this.provider as keyof typeof PROVIDER_DEFAULTS];
    this.algorithm = options.algorithm ?? defaults?.algorithm ?? 'sha256';
    this.signatureHeader = options.signatureHeader ?? defaults?.signatureHeader ?? 'x-signature';
  }

  // -----------------------------------------------------------------------
  // Signing
  // -----------------------------------------------------------------------

  /**
   * Sign a raw payload string and return the hex digest.
   */
  sign(payload: string): string {
    return computeHmac(this.algorithm, this.secret, payload);
  }

  /**
   * Sign a payload with a prefixed scheme (e.g. `sha256=<hex>`).
   */
  signWithPrefix(payload: string): string {
    return `${this.algorithm}=${this.sign(payload)}`;
  }

  /**
   * Sign a payload with a timestamp, returning the compound signature
   * in Stripe-style format: `t=<timestamp>,v1=<signature>`.
   */
  signWithTimestamp(payload: string, timestampMs?: number): string {
    const ts = timestampMs ?? Date.now();
    const tsSeconds = Math.floor(ts / 1000).toString();
    const signature = computeHmac(this.algorithm, this.secret, `${tsSeconds}.${payload}`);
    return `t=${tsSeconds},v1=${signature}`;
  }

  // -----------------------------------------------------------------------
  // Verification
  // -----------------------------------------------------------------------

  /**
   * Verify a simple signature against a payload.
   */
  verify(payload: string, signature: string): VerifyResult {
    const expected = this.sign(payload);
    const cleaned = signature.replace(/^sha(256|1|512)=/i, '');
    if (constantTimeCompare(expected, cleaned)) {
      return { valid: true };
    }
    return { valid: false, reason: 'Signature mismatch' };
  }

  /**
   * Verify a Stripe-style timestamped signature.
   * Checks both signature match and timestamp freshness.
   */
  verifyStripeSignature(payload: string, headerValue: string): VerifyResult {
    const parts = extractStripeSignatureParts(headerValue);
    if (!parts) {
      return { valid: false, reason: 'Could not parse stripe-signature header' };
    }

    // Check timestamp freshness
    const timestampSec = parseInt(parts.timestamp, 10);
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - timestampSec) > this.toleranceMs / 1000) {
      return { valid: false, reason: 'Timestamp outside tolerance window' };
    }

    // Compute expected signature
    const signedPayload = `${parts.timestamp}.${payload}`;
    const expected = computeHmac(this.algorithm, this.secret, signedPayload);

    for (const candidate of parts.signatures) {
      if (constantTimeCompare(expected, candidate)) {
        return { valid: true };
      }
    }

    return { valid: false, reason: 'Signature mismatch' };
  }

  /**
   * Verify a Slack-style timestamped signature (v0=<hex>).
   */
  verifySlackSignature(payload: string, headerValue: string, requestTimestamp: string): VerifyResult {
    const nowSec = Math.floor(Date.now() / 1000);
    const tsSec = parseInt(requestTimestamp, 10);
    if (isNaN(tsSec) || Math.abs(nowSec - tsSec) > this.toleranceMs / 1000) {
      return { valid: false, reason: 'Timestamp outside tolerance window' };
    }

    const baseString = `v0:${requestTimestamp}:${payload}`;
    const expected = `v0=${computeHmac(this.algorithm, this.secret, baseString)}`;
    if (constantTimeCompare(expected, headerValue)) {
      return { valid: true };
    }
    return { valid: false, reason: 'Signature mismatch' };
  }

  // -----------------------------------------------------------------------
  // Accessors
  // -----------------------------------------------------------------------

  /** Get the configured signature header name. */
  getSignatureHeader(): string {
    return this.signatureHeader;
  }

  /** Get the configured provider. */
  getProvider(): WebhookProvider {
    return this.provider;
  }

  /** Get the configured HMAC algorithm. */
  getAlgorithm(): HmacAlgorithm {
    return this.algorithm;
  }
}
