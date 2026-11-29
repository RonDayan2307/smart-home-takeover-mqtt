#include <Arduino.h>

#include "device_profile.h"
#include "secrets.h"

namespace {

// TODO: define topics, e.g. "home/buzzer/cmd"
constexpr const char* SUBSCRIBE_TOPICS[] = {};
constexpr const char* PUBLISH_TOPICS[] = {};

void onMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    // TODO: handle incoming MQTT messages
}

void onSetup() {
    // TODO: initialize buzzer hardware
}

void onLoop() {
    // TODO: timeouts / fail-safe behavior
}

} // namespace

const DeviceProfile DEVICE = {
    .clientIdPrefix = "buzzer",
    .mqttUsername = MQTT_BUZZER_USERNAME,
    .mqttPassword = MQTT_BUZZER_PASSWORD,
    .subscribeTopics = SUBSCRIBE_TOPICS,
    .subscribeCount = 0,
    .publishTopics = PUBLISH_TOPICS,
    .publishCount = 0,
    .onMessage = onMessage,
    .onSetup = onSetup,
    .onLoop = onLoop,
    .onConnected = nullptr,
    .onDisconnected = nullptr,
};
