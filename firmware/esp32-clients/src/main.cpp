
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>

#include "secrets.h"
#include "mqtt_ca.h"

// MQTT topics
constexpr char TOPIC_PING[] = "smarthome/esp32c6/buzzer/ping";
constexpr char TOPIC_PONG[] = "smarthome/esp32c6/buzzer/pong";

WiFiClientSecure tlsClient;
PubSubClient mqtt(tlsClient);

bool ready = false;
unsigned long lastMqttAttempt = 0;

// Called when an MQTT message arrives
void onMessage(char* topic, byte* payload, unsigned int length) {

    Serial.printf("[MQTT] Message on %s\n", topic);

    if (strcmp(topic, TOPIC_PING) != 0) {
        return;
    }

    // Exact match: PING
    if (length == 4 &&
        memcmp(payload, "PING", 4) == 0) {

        Serial.println("[MQTT] Received PING");

        bool sent = mqtt.publish(TOPIC_PONG, "PONG");

        Serial.println(sent
            ? "[MQTT] PONG published"
            : "[MQTT] PONG publish failed");
    }
}

void setup() {
    Serial.begin(115200);
    delay(2000);

    // Wi-Fi Configuration
    Serial.println("[WiFi] Connecting...");
    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    unsigned long start = millis();

    while (WiFi.status() != WL_CONNECTED &&
           millis() - start < 20000) {
        delay(500);
    }

    if (WiFi.status() != WL_CONNECTED) {
        Serial.println("[WiFi] Connection failed");
        return;
    }

    Serial.print("[WiFi] Connected, IP: ");
    Serial.println(WiFi.localIP());

    // Synchronize time for TLS
    Serial.println("[TLS] Synchronizing time...");

    configTime(0, 0, "pool.ntp.org", "time.google.com");

    struct tm timeInfo;
    if (!getLocalTime(&timeInfo, 15000)) {
        Serial.println("[TLS] Time sync failed");
        return;
    }

    Serial.println("[TLS] Time synchronized");

    // Trust Root CA
    tlsClient.setCACert(MQTT_CA_CERT);

    // Configure MQTT
    mqtt.setServer(MQTT_HOST, MQTT_PORT);
    mqtt.setCallback(onMessage);

    ready = true;
}

void loop() {
    if (!ready) {
        delay(3000);
        return;
    }

    if (WiFi.status() != WL_CONNECTED) {
        Serial.println("[WiFi] Reconnecting...");
        WiFi.reconnect();
        delay(2000);
        return;
    }

    // Connect to MQTT broker
    if (!mqtt.connected()) {

        if (lastMqttAttempt == 0 ||
            millis() - lastMqttAttempt >= 5000) {

            lastMqttAttempt = millis();

            String clientId = "esp32c6-";
            String mac = WiFi.macAddress();
            mac.replace(":", "");
            clientId += mac;

            Serial.println("[MQTT] Connecting...");

            if (mqtt.connect(clientId.c_str(), MQTT_BUZZER_USERNAME, MQTT_BUZZER_PASSWORD)) {
                Serial.println("[MQTT] Connected!");

                bool subscribed = mqtt.subscribe(TOPIC_PING);
                Serial.println(subscribed ? "[MQTT] Subscription sent" : "[MQTT] Subscribe failed");

            } else {
                Serial.printf("[MQTT] Failed, state=%d\n", mqtt.state());
            }
        }
        return;
    }

    // Step 6: Process incoming MQTT messages
    mqtt.loop();
    delay(10);
}
