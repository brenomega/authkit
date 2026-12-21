ALTER TABLE oauth_authorization_transactions ADD COLUMN prompt VARCHAR(64);
ALTER TABLE oauth_authorization_transactions ADD COLUMN max_age_seconds BIGINT CHECK (max_age_seconds >= 0);
ALTER TABLE oauth_authorization_transactions ADD COLUMN hint_subject UUID;
ALTER TABLE oauth_authorization_codes ADD COLUMN authentication_time TIMESTAMP WITH TIME ZONE;
ALTER TABLE oauth_authorization_codes ADD COLUMN issued_access_jti VARCHAR(36);
ALTER TABLE oauth_authorization_codes ADD COLUMN issued_access_expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE oauth_authorization_codes ADD COLUMN issued_refresh_family_id UUID;
