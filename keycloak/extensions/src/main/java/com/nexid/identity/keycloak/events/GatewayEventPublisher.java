package com.nexid.identity.keycloak.events;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.util.JsonSerialization;

/** Pushes Keycloak authentication/admin events to the Identity Gateway over HMAC-signed HTTPS. */
public final class GatewayEventPublisher implements EventListenerProvider {

    private static final Logger LOG = Logger.getLogger(GatewayEventPublisher.class);

    private final String gatewayUrl;
    private final String secret;
    private final HttpClient http;

    public GatewayEventPublisher(String gatewayUrl, String secret) {
        this.gatewayUrl = gatewayUrl == null ? "" : gatewayUrl.replaceAll("/+$", "");
        this.secret = secret == null ? "" : secret;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Override
    public void onEvent(Event event) {
        publish("user", event.getType() == null ? null : event.getType().name(),
                event.getRealmId(), event.getUserId(), event.getClientId(), event.getIpAddress(), event.getTime());
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        String ip = event.getAuthDetails() == null ? null : event.getAuthDetails().getIpAddress();
        publish("admin", event.getOperationType() == null ? null : event.getOperationType().name(),
                event.getRealmId(), null, event.getResourceTypeAsString(), ip, event.getTime());
    }

    private void publish(String kind, String type, String realmId, String userId, String clientId, String ip, long time) {
        if (gatewayUrl.isEmpty() || secret.length() < 32) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("kind", kind);
        payload.put("type", type);
        payload.put("realmId", realmId);
        payload.put("userId", userId);
        payload.put("clientId", clientId);
        payload.put("ipAddress", ip);
        payload.put("time", time);
        try {
            String body = JsonSerialization.writeValueAsString(payload);
            String timestamp = Long.toString(System.currentTimeMillis() / 1000);
            String signature = com.nexid.identity.keycloak.sms.GatewaySmsSender.sign(secret, timestamp, body);
            HttpRequest request = HttpRequest.newBuilder(URI.create(gatewayUrl + "/api/identity/internal/events"))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("X-Nexid-Timestamp", timestamp)
                    .header("X-Nexid-Signature", signature)
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                    .build();
            http.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        } catch (Exception e) {
            LOG.warnf("Could not publish event to gateway: %s", e.getMessage());
        }
    }

    @Override
    public void close() { }
}
