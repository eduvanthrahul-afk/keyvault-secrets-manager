package dev.keyvault.webhook;

/** Exposes SlackMessage's package-private helpers to tests in other packages. */
public final class SlackTestAccess {
    private SlackTestAccess() {}

    public static String esc(String s) { return SlackMessage.esc(s); }

    public static boolean isSlackUrl(String url) { return SlackMessage.isSlackUrl(url); }

    public static boolean isInternal(java.net.InetAddress a) { return WebhookService.isInternal(a); }

    public static java.util.Map<String, Object> render(tools.jackson.databind.JsonNode payload) {
        return SlackMessage.render(payload, "Payments", null, "https://kv.example.com");
    }
}
