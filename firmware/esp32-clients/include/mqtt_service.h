#pragma once

// Initialize Wi-Fi, TLS and the MQTT client. Call once from setup().
void mqttSetup();

// Maintain Wi-Fi/NTP/MQTT connections and process messages. Call every loop().
void mqttLoop();

// True only when Wi-Fi and the MQTT session are both up and subscriptions are restored.
bool mqttIsConnected();

// Publish a payload to a topic. Returns false if disconnected or the publish failed.
bool mqttPublish(const char* topic, const char* payload);
