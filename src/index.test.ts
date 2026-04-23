import { WebhookSigner } from './index';

describe('WebhookSigner', () => {
  const secret = 'my-webhook-secret';

  describe('constructor', () => {
    it('throws if secret is empty', () => {
      expect(() => new WebhookSigner({ secret: '' })).toThrow('A non-empty secret is required');
    });

    it('uses sha256 by default for custom provider', () => {
      const signer = new WebhookSigner({ secret });
      expect(signer.getAlgorithm()).toBe('sha256');
    });

    it('uses provider defaults for github', () => {
      const signer = new WebhookSigner({ secret, provider: 'github' });
      expect(signer.getAlgorithm()).toBe('sha1');
      expect(signer.getSignatureHeader()).toBe('x-hub-signature-256');
    });

    it('uses provider defaults for slack', () => {
      const signer = new WebhookSigner({ secret, provider: 'slack' });
      expect(signer.getAlgorithm()).toBe('sha256');
      expect(signer.getSignatureHeader()).toBe('x-slack-signature');
    });

    it('allows custom algorithm override', () => {
      const signer = new WebhookSigner({ secret, provider: 'github', algorithm: 'sha256' });
      expect(signer.getAlgorithm()).toBe('sha256');
    });

    it('allows custom signature header', () => {
      const signer = new WebhookSigner({ secret, signatureHeader: 'x-my-sig' });
      expect(signer.getSignatureHeader()).toBe('x-my-sig');
    });
  });

  describe('sign', () => {
    it('produces a deterministic hex signature', () => {
      const signer = new WebhookSigner({ secret });
      const sig1 = signer.sign('hello world');
      const sig2 = signer.sign('hello world');
      expect(sig1).toBe(sig2);
      expect(sig1).toMatch(/^[0-9a-f]{64}$/); // sha256 hex length
    });

    it('produces different signatures for different payloads', () => {
      const signer = new WebhookSigner({ secret });
      expect(signer.sign('foo')).not.toBe(signer.sign('bar'));
    });
  });

  describe('signWithPrefix', () => {
    it('includes the algorithm prefix', () => {
      const signer = new WebhookSigner({ secret });
      const prefixed = signer.signWithPrefix('test');
      expect(prefixed).toMatch(/^sha256=[0-9a-f]{64}$/);
    });

    it('uses sha1 prefix for github provider', () => {
      const signer = new WebhookSigner({ secret, provider: 'github' });
      const prefixed = signer.signWithPrefix('test');
      expect(prefixed).toMatch(/^sha1=[0-9a-f]{40}$/);
    });
  });

  describe('signWithTimestamp', () => {
    it('produces a stripe-style timestamped signature', () => {
      const signer = new WebhookSigner({ secret });
      const sig = signer.signWithTimestamp('payload', 1700000000000);
      expect(sig).toMatch(/^t=1700000000,v1=[0-9a-f]{64}$/);
    });
  });

  describe('verify', () => {
    it('returns valid for a correct signature', () => {
      const signer = new WebhookSigner({ secret });
      const sig = signer.sign('test payload');
      const result = signer.verify('test payload', sig);
      expect(result.valid).toBe(true);
    });

    it('returns invalid for an incorrect signature', () => {
      const signer = new WebhookSigner({ secret });
      const result = signer.verify('test payload', 'badsignature');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Signature mismatch');
    });

    it('handles prefixed signatures (sha256=...)', () => {
      const signer = new WebhookSigner({ secret });
      const sig = signer.signWithPrefix('test payload');
      const result = signer.verify('test payload', sig);
      expect(result.valid).toBe(true);
    });
  });

  describe('verifyStripeSignature', () => {
    it('verifies a valid stripe-style signature', () => {
      const signer = new WebhookSigner({ secret, provider: 'stripe' });
      const now = Date.now();
      const sig = signer.signWithTimestamp('test payload', now);
      const result = signer.verifyStripeSignature('test payload', sig);
      expect(result.valid).toBe(true);
    });

    it('rejects expired timestamps', () => {
      const signer = new WebhookSigner({ secret, provider: 'stripe' });
      const oldTimestamp = Date.now() - 600_000; // 10 minutes ago
      const sig = signer.signWithTimestamp('test payload', oldTimestamp);
      const result = signer.verifyStripeSignature('test payload', sig);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Timestamp outside tolerance window');
    });

    it('rejects malformed header', () => {
      const signer = new WebhookSigner({ secret, provider: 'stripe' });
      const result = signer.verifyStripeSignature('test payload', 'garbage');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Could not parse stripe-signature header');
    });

    it('rejects wrong signature', () => {
      const signer = new WebhookSigner({ secret, provider: 'stripe' });
      const now = Date.now();
      const result = signer.verifyStripeSignature('test payload', `t=${Math.floor(now / 1000)},v1=badhex`);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Signature mismatch');
    });
  });

  describe('verifySlackSignature', () => {
    it('verifies a valid slack-style signature', () => {
      const signer = new WebhookSigner({ secret, provider: 'slack' });
      const tsSec = Math.floor(Date.now() / 1000).toString();
      const crypto = require('crypto');
      const baseString = `v0:${tsSec}:test payload`;
      const sig = `v0=${crypto.createHmac('sha256', secret).update(baseString).digest('hex')}`;
      const result = signer.verifySlackSignature('test payload', sig, tsSec);
      expect(result.valid).toBe(true);
    });

    it('rejects expired timestamps', () => {
      const signer = new WebhookSigner({ secret, provider: 'slack' });
      const oldTs = Math.floor((Date.now() - 600_000) / 1000).toString();
      const crypto = require('crypto');
      const baseString = `v0:${oldTs}:test payload`;
      const sig = `v0=${crypto.createHmac('sha256', secret).update(baseString).digest('hex')}`;
      const result = signer.verifySlackSignature('test payload', sig, oldTs);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Timestamp outside tolerance window');
    });

    it('rejects wrong signature', () => {
      const signer = new WebhookSigner({ secret, provider: 'slack' });
      const tsSec = Math.floor(Date.now() / 1000).toString();
      const result = signer.verifySlackSignature('test payload', 'v0=badsig', tsSec);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Signature mismatch');
    });
  });

  describe('getProvider', () => {
    it('returns the configured provider', () => {
      expect(new WebhookSigner({ secret }).getProvider()).toBe('custom');
      expect(new WebhookSigner({ secret, provider: 'stripe' }).getProvider()).toBe('stripe');
    });
  });
});
