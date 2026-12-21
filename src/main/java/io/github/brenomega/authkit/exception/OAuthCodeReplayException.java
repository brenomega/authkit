package io.github.brenomega.authkit.exception;

/** Indicates a consumed authorization code whose issued tokens were revoked. */
public class OAuthCodeReplayException extends OAuthProtocolException {
    public OAuthCodeReplayException() {
        super("invalid_grant", "Authorization code reuse detected");
    }
}
