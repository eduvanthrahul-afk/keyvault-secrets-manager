-- Delivery format per webhook: 'json' = signed KeyVault payload, 'slack' = Slack incoming-webhook message.
ALTER TABLE webhooks ADD COLUMN format VARCHAR(8) NOT NULL DEFAULT 'json' CHECK (format IN ('json','slack'));
