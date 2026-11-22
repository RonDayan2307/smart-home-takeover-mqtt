
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>

#include <cstring>
#include <time.h>

#include "mqtt_service.h"
#include "device_profile.h"
#include "mqtt_ca.h"
#include "secrets.h"

namespace {

constexpr uint32_t MQTT_RETRY_MS = 5000;

// Reject an uninitialized clock (1970).
// Certificate validity is still checked by TLS.
constexpr time_t MIN_VALID_TIME = 1767225600;

constexpr bool MQTT_LOG_PAYLOADS = false;

WiFiClientSecure tlsClient;
PubSubClient mqtt(tlsClient);

bool wasConnected = false;
bool ntpStarted = false;

uint32_t lastMqttAttempt = 0;

// Create a unique client ID for each ESP32.
String makeClientId() {
    String mac = WiFi.macAddress();
    mac.replace(":", "");

    return String(DEVICE.clientIdPrefix) + "-" + mac;
}

// Notify device exactly once per connection loss.
void notifyDisconnected() {
    if (!wasConnected) {
        return;
    }

    wasConnected = false;

    Serial.println("[MQTT] Disconnected");

    if (DEVICE.onDisconnected) {
        DEVICE.onDisconnected();
    }
}

// Forward incoming messages to device implementation.
void onMqttMessage(char* topic, uint8_t* payload, unsigned int length) {
    if (DEVICE.onMessage) {
        DEVICE.onMessage(topic, payload, length);
    }
}

void connectMqtt() {
    String clientId = makeClientId();

    Serial.printf("[MQTT] Connecting as %s\n", clientId.c_str());

    if (!mqtt.connect(clientId.c_str(), DEVICE.mqttUsername, DEVICE.mqttPassword)) {
        Serial.printf("[MQTT] Connection failed: %d\n", mqtt.state());
        return;
    }

    Serial.println("[MQTT] Connected");

    // Restore subscriptions after each connection.
    bool allSubscribed = true;

    for (size_t i = 0; i < DEVICE.subscribeCount; i++) {
        const char* topic = DEVICE.subscribeTopics[i];

        if (mqtt.subscribe(topic)) {
            Serial.printf("[MQTT] Subscribe sent: %s\n", topic);
        }
        else {
            Serial.printf("[MQTT] Subscribe failed: %s\n", topic);
            allSubscribed = false;
        }
    }

    if (!allSubscribed) {
        mqtt.disconnect();
        return;
    }

    wasConnected = true;

    if (DEVICE.onConnected) {
        DEVICE.onConnected();
    }
}

} // namespace

void mqttSetup() {
    Serial.println("[WiFi] Connecting...");

    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    // Verify the broker using our public Root CA.
    tlsClient.setCACert(MQTT_CA_CERT);

    mqtt.setServer(MQTT_HOST, MQTT_PORT);
    mqtt.setCallback(onMqttMessage);

    mqtt.setKeepAlive(10);
    mqtt.setSocketTimeout(5);
    mqtt.setBufferSize(512);
}

void mqttLoop() {
    uint32_t now = millis();

    // 1. Handle Wi-Fi disconnection.
    if (WiFi.status() != WL_CONNECTED) {
    notifyDisconnected();

    if (mqtt.connected()) {
        mqtt.disconnect();
    }

    return;
}

    // 2. Initialize time synchronization for TLS.
    if (!ntpStarted) {
        Serial.print("[WiFi] Connected, IP: ");
        Serial.println(WiFi.localIP());

        configTime(0, 0, "pool.ntp.org", "time.google.com");

        ntpStarted = true;
    }

    if (time(nullptr) < MIN_VALID_TIME) {
        return;
    }

    // 3. Handle MQTT disconnection/reconnection.
    if (!mqtt.connected()) {
        notifyDisconnected();

        if (lastMqttAttempt == 0 ||
            now - lastMqttAttempt >= MQTT_RETRY_MS) {

            lastMqttAttempt = now;
            connectMqtt();
        }

        return;
    }

    // 4. Process incoming messages and keepalive.
    if (!mqtt.loop()) {
        notifyDisconnected();
    }
}

bool mqttIsConnected() {
    return wasConnected && WiFi.status() == WL_CONNECTED && mqtt.connected();
}


bool mqttPublish(const char* topic, const char* payload) {
    if (!mqttIsConnected()) {
        Serial.printf("[MQTT] Publish skipped: disconnected (topic=%s)\n", topic);
        return false;
    }

    bool success = mqtt.publish(topic, payload);

    if (success) {
        Serial.printf("[MQTT] Publish sent: %s\n", topic);

        if (MQTT_LOG_PAYLOADS) {
            Serial.printf("[MQTT] Payload: %s\n", payload);
        }
    }
    else {
        Serial.printf("[MQTT] Publish failed: topic=%s, state=%d\n", topic, mqtt.state());
    }

    return success;
}
