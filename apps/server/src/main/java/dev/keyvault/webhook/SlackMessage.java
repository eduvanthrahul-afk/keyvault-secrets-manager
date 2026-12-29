package dev.keyvault.webhook;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;

/**
 * Turns a stored webhook payload into a Slack incoming-webhook message (also accepted by
 * Mattermost and other Slack-compatible endpoints). Like the JSON payload it carries metadata
 * only: project and environment names, who acted, and how many secrets, never a secret's name or value.
 */
final class SlackMessage {
    private SlackMessage() {}

    /** Slack incoming webhooks live on this host; such URLs default to the Slack format. */
    static boolean isSlackUrl(String url) {
        try {
            String host = URI.create(url.trim()).getHost();
            return host != null && host.toLowerCase(Locale.ROOT).equals("hooks.slack.com");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * @param payload     the stored delivery body (id, event, projectId, environmentId, data …)
     * @param project     project name, or null if it no longer exists
     * @param environment environment name, or null for project-wide events
     * @param appOrigin   public origin of the web app, for the "Open in KeyVault" link; blank to omit it
     */
    static Map<String, Object> render(JsonNode payload, String project, String environment, String appOrigin) {
        String event = payload.path("event").asText("");
        JsonNode d = payload.path("data");
        String headline = headline(event, d);
        String where = "*" + esc(project == null ? "Deleted project" : project) + "*"
                + (environment == null ? "" : " · `" + esc(environment) + "`");
        String text = emoji(event) + " " + where + "\n" + headline;

        String link = null;
        String projectId = payload.path("projectId").asText("");
        if (appOrigin != null && !appOrigin.isBlank() && !projectId.isEmpty()) {
            String tab = event.startsWith("change_request.") ? "changes" : event.startsWith("tripwire.") ? "tripwires" : "secrets";
            link = appOrigin.replaceAll("/+$", "") + "/app/p/" + projectId + "/" + tab;
        }
        String context = "`" + event + "`" + (link == null ? "" : " · <" + link + "|Open in KeyVault>");

        return Map.of(
                // "text" is the notification / fallback; blocks are what the channel shows
                "text", stripMarkup(where) + ": " + stripMarkup(headline),
                "blocks", List.of(
                        Map.of("type", "section", "text", Map.of("type", "mrkdwn", "text", text)),
                        Map.of("type", "context", "elements", List.of(Map.of("type", "mrkdwn", "text", context)))));
    }

    private static String headline(String event, JsonNode d) {
        String actor = esc(d.path("actor").asText("Someone"));
        int count = d.path("secretIds").size();
        String version = d.has("version") ? " (now v" + d.path("version").asInt() + ")" : "";
        return switch (event) {
            case "ping" -> "KeyVault is connected. Notifications for this project will appear here.";
            case "secret.created" -> actor + " added " + plural(count, "secret");
            case "secret.updated" -> actor + " updated a secret" + version;
            case "secret.deleted" -> actor + " deleted " + plural(Math.max(count, 1), "secret");
            case "secret.rolled_back" -> actor + " rolled a secret back to an earlier value" + version;
            case "environment.key_rotated" -> {
                int revoked = d.path("tokensRevoked").asInt(0);
                yield actor + " rotated the environment key (key v" + d.path("keyVersion").asInt() + ")"
                        + (revoked > 0 ? "; " + plural(revoked, "access token") + " revoked" : "");
            }
            case "change_request.opened" -> esc(d.path("author").asText("Someone")) + " opened a change request with "
                    + plural(d.path("items").asInt(0), "change") + ". It needs an admin's review.";
            case "change_request.applied" -> esc(d.path("approvedBy").asText("Someone")) + " approved and applied a change request ("
                    + plural(count, "secret") + ")";
            case "change_request.rejected" -> esc(d.path("rejectedBy").asText("Someone")) + " rejected a change request";
            case "tripwire.triggered" -> tripwire(d);
            default -> "Event `" + esc(event) + "`";
        };
    }

    private static String emoji(String event) {
        return switch (event) {
            case "ping" -> ":white_check_mark:";
            case "secret.created" -> ":heavy_plus_sign:";
            case "secret.updated", "secret.rolled_back" -> ":pencil2:";
            case "secret.deleted" -> ":wastebasket:";
            case "environment.key_rotated" -> ":arrows_counterclockwise:";
            case "change_request.opened" -> ":eyes:";
            case "change_request.applied" -> ":white_check_mark:";
            case "change_request.rejected" -> ":x:";
            case "tripwire.triggered" -> ":rotating_light:";
            default -> ":key:";
        };
    }

    /** The user agent is chosen by the attacker: it goes inside a code span so Slack never turns it into a link. */
    private static String tripwire(JsonNode d) {
        String placement = d.path("placement").asText("");
        String agent = code(d.path("userAgent").asText(""));
        return "*Someone is using stolen credentials.* The decoy token \"" + esc(d.path("name").asText("")) + "\""
                + (placement.isBlank() ? "" : " (planted in: " + esc(placement) + ")") + " was used "
                + plural(d.path("hits").asInt(1), "time") + ".\nLast seen from `" + code(d.path("ip").asText("unknown address")) + "`"
                + (agent.isBlank() ? "" : " with `" + agent + "`")
                + ". Assume everything stored in the same place has leaked, and replace it.";
    }

    private static String code(String s) {
        return esc(s.replaceAll("[`\\p{Cntrl}]", " ")).strip();
    }

    private static String plural(int n, String noun) {
        return n + " " + noun + (n == 1 ? "" : "s");
    }

    /**
     * Slack's mrkdwn treats &lt; &gt; &amp; as control characters: escaping them stops a project
     * name like "&lt;!channel&gt;" from pinging everyone or smuggling in a link.
     */
    static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String stripMarkup(String s) {
        return s.replace("*", "").replace("`", "");
    }
}
